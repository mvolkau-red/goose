// Stage 53C (`53C-COMPTIME-DX-SINGULARITY`): Comprehensive verification for:
//   1. Tier-2 CI `emit_static_dispatch` (`N > 24`, `case_insensitive = true`) + Tier-0/1/2 exact & CI
//   2. `emit_escaped_str_lit` interpolation (`${` -> `$${`) & control-char (`\0`, `\n`, `\"`, `\\`) round-trip
//   3. `ct_note_arg` (even backslash parity, nested `()[]{}`, `key: val` ignoring `::`) & fail-closed `ct_note_check_keys`
//   4. Flat CSR `DeclIndex` (`decl_index_build`, reuse `.clear()`, O(1) struct/fn/field/param/ret/note queries) & `ct_sanitize_ident`
//   5. Typed `GFTBLv1` row views (`gftbl_row_count` + `gftbl_read_*` valid & fail-closed OOB)
//   6. Generic `emit_const_val<T>` across `u8`, `i16`, `u32`, `i64`, `bool`, `f64`
//   7. 1-line `app::auto(BUILD_MODE, ...)` standalone + `#platform web` composition + `extra` override + fail-closed duplicate-key compile-fail + `//#line` attribution

import std, os, fs, proc, comptime;

#insert #run {
    var out: u8[>..] = [];
    // 1a. Tier-2 CI (`N = 30 > 24`, `case_insensitive = true`)
    let ci_keys: (const u8[:])[30] = [
        "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language", "Authorization",
        "Cache-Control", "Connection", "Content-Disposition", "Content-Encoding", "Content-Language",
        "Content-Length", "Content-Location", "Content-Type", "Cookie", "Date",
        "Expect", "Forwarded", "From", "Host", "If-Match",
        "If-Modified-Since", "If-None-Match", "Origin", "Pragma", "Range",
        "Referer", "TE", "Upgrade", "User-Agent", "X-Request-Id",
    ];
    assert(emit_static_dispatch(out, "disp_t2_ci", ci_keys[..], true));
    assert(emit_static_dispatch(out, "disp_t2_exact", ci_keys[..], false));

    // 1b. Tier-0 CI (`<= 8 B`), Tier-1 CI (`N <= 24`, `max_len > 8`), Tier-1 exact with match-pattern metachars, empty, & embedded NUL
    let t0_keys: (const u8[:])[4] = ["GET", "POST", "DELETE", "OPTIONS"];
    assert(emit_static_dispatch(out, "disp_t0_ci", t0_keys[..], true));
    let t1_keys: (const u8[:])[3] = ["Content-Type", "Authorization", "X-Forwarded-For"];
    assert(emit_static_dispatch(out, "disp_t1_ci", t1_keys[..], true));
    let meta_keys: (const u8[:])[4] = ["/users/{id}/profile", "{foo_long}", "$${x}_long", "{{a}}_long"];
    assert(emit_static_dispatch(out, "disp_t1_meta", meta_keys[..], false));
    let empty_keys: (const u8[:])[0] = [];
    assert(emit_static_dispatch(out, "disp_empty", empty_keys[..], false));
    let nul_keys: (const u8[:])[2] = ["a\0b", "a\0c"];
    assert(emit_static_dispatch(out, "disp_nul", nul_keys[..], false));

    // 2. `emit_escaped_str_lit` with literal `${x}`, `\0`, `\"`, `\\`, `\n`, `\r`, `\t`
    out.append("const ESC_SAMPLE: const u8[:] = ");
    emit_escaped_str_lit(out, "a$${x}\"\\\n\r\t\0b");
    out.append(";\n");

    // 6. Generic `emit_const_val<T>`
    let a_i8:  i8[2]   = [-128, 127];
    let a_u8:  u8[3]   = [1, 42, 255];
    let a_i16: i16[3]  = [-32000, 0, 12345];
    let a_u32: u32[2]  = [7, 4000000000];
    let a_i64: i64[2]  = [-9000000000, 9000000000];
    let a_bl:  bool[3] = [true, false, true];
    let a_f32: f32[2]  = [0.5, -1.25];
    let a_f64: f64[2]  = [1.5, -2.25];
    emit_const_val<i8>(out, "CV_I8", a_i8[..]);
    emit_const_val<u8>(out, "CV_U8", a_u8[..]);
    emit_const_val<i16>(out, "CV_I16", a_i16[..]);
    emit_const_val<u32>(out, "CV_U32", a_u32[..]);
    emit_const_val<i64>(out, "CV_I64", a_i64[..]);
    emit_const_val<bool>(out, "CV_BOOL", a_bl[..]);
    emit_const_val<f32>(out, "CV_F32", a_f32[..]);
    emit_const_val<f64>(out, "CV_F64", a_f64[..]);

    emit(out[..]);
};

fn test_1_static_dispatch_tiers_and_ci() {
    let ci_keys: (const u8[:])[30] = [
        "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language", "Authorization",
        "Cache-Control", "Connection", "Content-Disposition", "Content-Encoding", "Content-Language",
        "Content-Length", "Content-Location", "Content-Type", "Cookie", "Date",
        "Expect", "Forwarded", "From", "Host", "If-Match",
        "If-Modified-Since", "If-None-Match", "Origin", "Pragma", "Range",
        "Referer", "TE", "Upgrade", "User-Agent", "X-Request-Id",
    ];
    for i in 0..ci_keys.len {
        let k = ci_keys[i];
        // Exact & original case hit
        assert(disp_t2_ci(k) == i);
        assert(disp_t2_exact(k) == i);
        // All-lowercase & ALL-UPPERCASE & alternating case hit in Tier-2 CI
        var lo: u8[>..] = [];
        var hi: u8[>..] = [];
        var alt: u8[>..] = [];
        for j in 0..k.len {
            let b = k[j];
            let lb = if b >= 'A' && b <= 'Z' { b + 32 } else { b };
            let ub = if b >= 'a' && b <= 'z' { b - 32 } else { b };
            lo.push(lb);
            hi.push(ub);
            alt.push(if (j & 1) == 0 { ub } else { lb });
        }
        assert(disp_t2_ci(lo[..]) == i);
        assert(disp_t2_ci(hi[..]) == i);
        assert(disp_t2_ci(alt[..]) == i);
        // Exact dispatcher rejects wrong case when key has mixed case
        if lo[..] != k { assert(disp_t2_exact(lo[..]) == -1); }
    }
    // Near-misses & empty string
    assert(disp_t2_ci("") == -1);
    assert(disp_t2_ci("Content-Typ") == -1);
    assert(disp_t2_ci("Content-Types") == -1);
    assert(disp_t2_ci("X-Unknown-Header") == -1);
    // Tier-0 CI & Tier-1 CI
    assert(disp_t0_ci("get") == 0 && disp_t0_ci("PoSt") == 1 && disp_t0_ci("delete") == 2 && disp_t0_ci("options") == 3);
    assert(disp_t0_ci("PUT") == -1 && disp_t0_ci("GETS") == -1);
    assert(disp_t1_ci("content-type") == 0 && disp_t1_ci("AUTHORIZATION") == 1 && disp_t1_ci("x-forwarded-for") == 2);
    assert(disp_t1_ci("content-length") == -1);
    // Tier-1 exact with Goose match-pattern metachars `{id}`, `${x}`, `{{a}}` must NOT capture wildcards!
    assert(disp_t1_meta("/users/{id}/profile") == 0);
    assert(disp_t1_meta("/users/123/profile") == -1);
    assert(disp_t1_meta("{foo_long}") == 1);
    assert(disp_t1_meta("anything_else") == -1);
    assert(disp_t1_meta("$${x}_long") == 2);
    assert(disp_t1_meta("{{a}}_long") == 3);
    // Empty & embedded-NUL dispatchers
    assert(disp_empty("") == -1 && disp_empty("x") == -1);
    assert(disp_nul("a\0b") == 0 && disp_nul("a\0c") == 1 && disp_nul("a") == -1 && disp_nul("a\0d") == -1);
    print("PASS: 1_static_dispatch_tiers_and_ci");
}

fn test_2_escaped_str_lit_and_const_val() {
    // Verify exact byte-for-byte round-trip including literal `${x}` (not interpolated!) and NUL `\0`!
    assert(ESC_SAMPLE.len == 12);
    assert(ESC_SAMPLE[0] == 'a');
    assert(ESC_SAMPLE[1] == '$');
    assert(ESC_SAMPLE[2] == '{');
    assert(ESC_SAMPLE[3] == 'x');
    assert(ESC_SAMPLE[4] == '}');
    assert(ESC_SAMPLE[5] == '"');
    assert(ESC_SAMPLE[6] == '\\');
    assert(ESC_SAMPLE[7] == '\n');
    assert(ESC_SAMPLE[8] == '\r');
    assert(ESC_SAMPLE[9] == '\t');
    assert(ESC_SAMPLE[10] == 0);
    assert(ESC_SAMPLE[11] == 'b');

    // Verify generic `emit_const_val<T>` across 8 types
    assert(CV_I8[0] == -128 && CV_I8[1] == 127);
    assert(CV_U8[0] == 1 && CV_U8[1] == 42 && CV_U8[2] == 255);
    assert(CV_I16[0] == -32000 && CV_I16[1] == 0 && CV_I16[2] == 12345);
    assert(CV_U32[0] == 7 && CV_U32[1] == 4000000000);
    assert(CV_I64[0] == -9000000000 && CV_I64[1] == 9000000000);
    assert(CV_BOOL[0] && !CV_BOOL[1] && CV_BOOL[2]);
    assert(CV_F32[0] == 0.5 && CV_F32[1] == -1.25);
    assert(CV_F64[0] == 1.5 && CV_F64[1] == -2.25);
    print("PASS: 2_escaped_str_lit_and_const_val");
}

fn test_3_note_arg_and_fail_closed_check_keys() {
    // Even backslash parity before closing quote: `"x\\"` ends the string cleanly so `b = "y"` parses!
    let a1 = "a = \"x\\\\\", b = \"y\"";
    let va, ha = ct_note_arg(a1, "a");
    let vb, hb = ct_note_arg(a1, "b");
    assert(ha && va == "x\\\\");
    assert(hb && vb == "y");

    // Odd backslash escapes quote: `"x\\\"z"` keeps quote inside value!
    let a2 = "a = \"x\\\"z\", b = 42";
    let va2, ha2 = ct_note_arg(a2, "a");
    let vb2, hb2 = ct_note_arg(a2, "b");
    assert(ha2 && va2 == "x\\\"z");
    assert(hb2 && vb2 == "42");

    // Nested `()[]{}` commas do not split key=val pairs
    let a3 = "expr = foo(1, 2), arr = [3, 4], obj = {x: 1, y: 2}, tail = \"ok\"";
    let ve, he = ct_note_arg(a3, "expr");
    let varr, harr = ct_note_arg(a3, "arr");
    let vobj, hobj = ct_note_arg(a3, "obj");
    let vt, ht = ct_note_arg(a3, "tail");
    assert(he && ve == "foo(1, 2)");
    assert(harr && varr == "[3, 4]");
    assert(hobj && vobj == "{x: 1, y: 2}");
    assert(ht && vt == "ok");

    // `key: val` syntax while ignoring `::` inside values
    let a4 = "op: sum, target: myns::helper";
    let vop, hop = ct_note_arg(a4, "op");
    let vtg, htg = ct_note_arg(a4, "target");
    assert(hop && vop == "sum");
    assert(htg && vtg == "myns::helper");

    // `ct_note_check_keys`: valid vs unknown, duplicate, bare, unclosed quote/nesting, trailing comma, empty
    let allowed: (const u8[:])[3] = ["table", "op", "field"];
    assert(ct_note_check_keys("", allowed[..]).len == 0);
    assert(ct_note_check_keys("table = \"Item\", op: \"sum\", field = \"amt\"", allowed[..]).len == 0);
    assert(ct_note_check_keys("table = \"x\\\\\", op = \"count\"", allowed[..]).len == 0);
    assert(ct_note_check_keys("table = \"Item\", bogus = 1", allowed[..]) == "bogus");
    // Duplicate key rejected fail-closed!
    assert(ct_note_check_keys("table = \"Item\", op = \"count\", op = \"sum\"", allowed[..]) == "op");
    // Malformed syntax rejected fail-closed!
    assert(ct_note_check_keys("table", allowed[..]).len > 0);
    assert(ct_note_check_keys("table = ", allowed[..]).len > 0);
    assert(ct_note_check_keys("table = \"unclosed", allowed[..]).len > 0);
    assert(ct_note_check_keys("table = fn(1, 2", allowed[..]).len > 0);
    assert(ct_note_check_keys("table = \"Item\",", allowed[..]).len == 0);
    assert(ct_note_check_keys("table = \"Item\" junk", allowed[..]).len > 0);
    assert(ct_note_check_keys("table = 'a'", allowed[..]).len == 0);
    assert(ct_note_check_keys("table = 'a' junk", allowed[..]).len > 0);
    assert(ct_note_check_keys("table = \"a\\\"b\", op = \"count\"", allowed[..]).len == 0);
    assert(ct_note_check_keys("= 1", allowed[..]).len > 0);
    assert(ct_note_check_keys("bad-key = 1", allowed[..]).len > 0);
    assert(ct_note_check_keys("ns::key = 1", allowed[..]).len > 0);
    print("PASS: 3_note_arg_and_fail_closed_check_keys");
}

fn push_pool(pool: u8[>..]&, s: const u8[:]) -> DeclStr {
    let off = pool.len;
    pool.append(s);
    return DeclStr { off: off, len: s.len };
}

fn test_4_decl_index_and_sanitize_ident() {
    var pool: u8[>..] = [];
    let f_src = push_pool(pool, "demo.goose");
    var sts: DeclStruct[>..] = [];
    sts.push(DeclStruct { name: push_pool(pool, "ns_a::Item"), file: f_src, line: 10 });
    sts.push(DeclStruct { name: push_pool(pool, "ns_b::Item"), file: f_src, line: 20 });
    sts.push(DeclStruct { name: push_pool(pool, "RootRec"),    file: f_src, line: 30 });
    sts.push(DeclStruct { name: push_pool(pool, "ns_a::RootRec"), file: f_src, line: 35 });

    var fds: DeclField[>..] = [];
    fds.push(DeclField { owner: sts[0].name, name: push_pool(pool, "id"),    ty: push_pool(pool, "i64"), file: f_src, line: 11 });
    fds.push(DeclField { owner: sts[0].name, name: push_pool(pool, "price"), ty: push_pool(pool, "i64"), file: f_src, line: 12 });
    fds.push(DeclField { owner: sts[1].name, name: push_pool(pool, "tag"),   ty: push_pool(pool, "u8[]"), file: f_src, line: 21 });

    var fns: DeclFn[>..] = [];
    fns.push(DeclFn { name: push_pool(pool, "ns_a::step"), flags: 0, file: f_src, line: 40 });
    fns.push(DeclFn { name: push_pool(pool, "ns_b::step"), flags: 0, file: f_src, line: 50 });
    fns.push(DeclFn { name: push_pool(pool, "step"),       flags: 0, file: f_src, line: 60 });

    var prms: DeclParam[>..] = [];
    prms.push(DeclParam { fn_: 0, name: push_pool(pool, "x"), ty: push_pool(pool, "i64"), isvar: 0 });
    prms.push(DeclParam { fn_: 0, name: push_pool(pool, "y"), ty: push_pool(pool, "u8"),  isvar: 1 });
    prms.push(DeclParam { fn_: 1, name: push_pool(pool, "z"), ty: push_pool(pool, "bool"), isvar: 0 });

    var rets: DeclRet[>..] = [];
    rets.push(DeclRet { fn_: 0, ty: push_pool(pool, "bool") });

    var nts: DeclNote[>..] = [];
    nts.push(DeclNote { owner: sts[0].name, name: push_pool(pool, "record"), args: push_pool(pool, ""), file: f_src, line: 9 });
    nts.push(DeclNote { owner: push_pool(pool, "ns_a::Item.id"), name: push_pool(pool, "pk"), args: push_pool(pool, ""), file: f_src, line: 11 });

    var di = DeclIndex {};
    decl_index_build(di, pool[..], sts[..], fds[..], fns[..], prms[..], rets[..], nts[..]);

    // Struct lookups: exact & namespace-aware (same-namespace MUST shadow root!)
    assert(di_find_struct_exact(di, pool[..], sts[..], "ns_a::Item") == 0);
    assert(di_find_struct_exact(di, pool[..], sts[..], "ns_b::Item") == 1);
    assert(di_find_struct_exact(di, pool[..], sts[..], "RootRec") == 2);
    assert(di_find_struct_exact(di, pool[..], sts[..], "Missing") == -1);
    assert(di_find_struct(di, pool[..], sts[..], "ns_a::View", "Item") == 0);
    assert(di_find_struct(di, pool[..], sts[..], "ns_b::View", "Item") == 1);
    assert(di_find_struct(di, pool[..], sts[..], "ns_c::View", "Item") == -1);
    assert(di_find_struct(di, pool[..], sts[..], "ns_a::View", "RootRec") == 3);
    assert(di_find_struct(di, pool[..], sts[..], "ns_c::View", "RootRec") == 2);

    // Fields CSR preserves exact struct fields
    let sf0, sf1 = di_struct_fields(di, 0);
    assert(sf1 - sf0 == 2);
    assert(decl_str(pool[..], fds[di.fld_idx[sf0]].name) == "id");
    assert(decl_str(pool[..], fds[di.fld_idx[sf0 + 1]].name) == "price");
    let sf2a, sf2b = di_struct_fields(di, 2);
    assert(sf2a == sf2b);
    let sfoob0, sfoob1 = di_struct_fields(di, 99);
    assert(sfoob0 == 0 && sfoob1 == 0);

    // Fn, param, ret CSR lookups (same-namespace MUST shadow root!)
    assert(di_find_fn_exact(di, pool[..], fns[..], "ns_a::step") == 0);
    assert(di_find_fn_in_ns(di, pool[..], fns[..], "ns_a::caller", "step") == 0);
    assert(di_find_fn_in_ns(di, pool[..], fns[..], "ns_b::caller", "step") == 1);
    assert(di_find_fn_in_ns(di, pool[..], fns[..], "ns_c::caller", "step") == 2);
    let p0, p1 = di_fn_params(di, 0);
    assert(p1 - p0 == 2 && decl_str(pool[..], prms[di.prm_idx[p0]].name) == "x" && decl_str(pool[..], prms[di.prm_idx[p0 + 1]].name) == "y");
    let r0, r1 = di_fn_rets(di, 0);
    assert(r1 - r0 == 1 && decl_str(pool[..], rets[di.ret_idx[r0]].ty) == "bool");
    let r1a, r1b = di_fn_rets(di, 1);
    assert(r1a == r1b);

    // Notes lookup
    assert(di_has_note(di, pool[..], nts[..], "ns_a::Item", "record"));
    assert(!di_has_note(di, pool[..], nts[..], "ns_b::Item", "record"));
    assert(di_has_note(di, pool[..], nts[..], "ns_a::Item.id", "pk"));
    assert(!di_has_note(di, pool[..], nts[..], "ns_a::Item.id", "cold"));

    // Rebuild reuse clears stale entries!
    decl_index_build(di, pool[..]);
    assert(di_find_struct_exact(di, pool[..], sts[..], "ns_a::Item") == -1);
    assert(di_find_fn_exact(di, pool[..], fns[..], "ns_a::step") == -1);
    assert(!di_has_note(di, pool[..], nts[..], "ns_a::Item", "record"));

    // `ct_sanitize_ident` (raw vs collapse_sep)
    var s0: u8[>..] = [];
    ct_sanitize_ident("ns_a::Foo-Bar.1", s0, false);
    assert(s0[..] == "ns_a__Foo_Bar_1");
    var s1: u8[>..] = [];
    ct_sanitize_ident("ns_a::Foo-Bar.1", s1, true);
    assert(s1[..] == "ns_a_Foo_Bar_1");
    print("PASS: 4_decl_index_and_sanitize_ident");
}

fn push_le64(buf: u8[>..]&, v: i64) {
    let u = v as! u64;
    for k in 0..8 { buf.push(((u >> ((k * 8) as! u64)) & 255) as! u8); }
}

fn test_5_gftbl_typed_row_views() {
    // Struct row (5 words)
    var st_tab: u8[>..] = [];
    push_le64(st_tab, 10); push_le64(st_tab, 4); push_le64(st_tab, 20); push_le64(st_tab, 9); push_le64(st_tab, 77);
    assert(gftbl_row_count(st_tab[..], GFTBL_W_STRUCT) == 1);
    let sr, sok = gftbl_read_struct(st_tab[..], 0);
    assert(sok && sr.name.off == 10 && sr.name.len == 4 && sr.file.off == 20 && sr.file.len == 9 && sr.line == 77);
    let _, sbad0 = gftbl_read_struct(st_tab[..], -1);
    let _, sbad1 = gftbl_read_struct(st_tab[..], 1);
    let _, sbad2 = gftbl_read_struct(st_tab[..st_tab.len - 1], 0);
    let _, sbad_ovf = gftbl_read_struct(st_tab[..], 9223372036854775807);
    assert(!sbad0 && !sbad1 && !sbad2 && !sbad_ovf);

    // Field row (9 words)
    var fd_tab: u8[>..] = [];
    for k in 1..10 { push_le64(fd_tab, k * 10); }
    let fr, fok = gftbl_read_field(fd_tab[..], 0);
    assert(fok && fr.owner.off == 10 && fr.name.off == 30 && fr.ty.off == 50 && fr.file.off == 70 && fr.line == 90);
    let _, fbad = gftbl_read_field(fd_tab[..], 1);
    assert(!fbad);

    // Fn row (6 words)
    var fn_tab: u8[>..] = [];
    push_le64(fn_tab, 1); push_le64(fn_tab, 2); push_le64(fn_tab, 3); push_le64(fn_tab, 4); push_le64(fn_tab, 5); push_le64(fn_tab, 6);
    let fnr, fnok = gftbl_read_fn(fn_tab[..], 0);
    assert(fnok && fnr.name.off == 1 && fnr.name.len == 2 && fnr.flags == 3 && fnr.file.off == 4 && fnr.file.len == 5 && fnr.line == 6);

    // Param row (6 words) + Ret row (3 words) + Note row (9 words)
    var pr_tab: u8[>..] = [];
    push_le64(pr_tab, 7); push_le64(pr_tab, 8); push_le64(pr_tab, 9); push_le64(pr_tab, 10); push_le64(pr_tab, 11); push_le64(pr_tab, 2);
    let prr, prok = gftbl_read_param(pr_tab[..], 0);
    assert(prok && prr.fn_ == 7 && prr.name.off == 8 && prr.ty.off == 10 && prr.isvar == 2);

    var rt_tab: u8[>..] = [];
    push_le64(rt_tab, 5); push_le64(rt_tab, 12); push_le64(rt_tab, 3);
    let rtr, rtok = gftbl_read_ret(rt_tab[..], 0);
    assert(rtok && rtr.fn_ == 5 && rtr.ty.off == 12 && rtr.ty.len == 3);

    var nt_tab: u8[>..] = [];
    for k in 1..10 { push_le64(nt_tab, k); }
    let ntr, ntok = gftbl_read_note(nt_tab[..], 0);
    assert(ntok && ntr.owner.off == 1 && ntr.name.off == 3 && ntr.args.off == 5 && ntr.file.off == 7 && ntr.line == 9);

    // Layout (5 words), FieldLayout (7 words), FieldAccess (7 words)
    var ly_tab: u8[>..] = [];
    push_le64(ly_tab, 1); push_le64(ly_tab, 2); push_le64(ly_tab, 64); push_le64(ly_tab, 8); push_le64(ly_tab, 1);
    let lyr, lyok = gftbl_read_layout(ly_tab[..], 0);
    assert(lyok && lyr.size == 64 && lyr.align == 8 && lyr.is_soa == 1);

    var fl_tab: u8[>..] = [];
    push_le64(fl_tab, 1); push_le64(fl_tab, 2); push_le64(fl_tab, 3); push_le64(fl_tab, 4); push_le64(fl_tab, 16); push_le64(fl_tab, 8); push_le64(fl_tab, 8);
    let flr, flok = gftbl_read_field_layout(fl_tab[..], 0);
    assert(flok && flr.byte_offset == 16 && flr.size == 8 && flr.align == 8);

    var fa_tab: u8[>..] = [];
    push_le64(fa_tab, 4); push_le64(fa_tab, 1); push_le64(fa_tab, 2); push_le64(fa_tab, 3); push_le64(fa_tab, 4); push_le64(fa_tab, 2); push_le64(fa_tab, 99);
    let far, faok = gftbl_read_field_access(fa_tab[..], 0);
    assert(faok && far.fn_ == 4 && far.access == 2 && far.line == 99);
    assert(gftbl_row_count(fa_tab[..], 0) == 0);
    print("PASS: 5_gftbl_typed_row_views");
}

fn run_goose_file(gbin: const u8[:], path: const u8[:], extra_flag: const u8[:],
                  out_s: u8[>..]&, err_s: u8[>..]&) -> i64 {
    out_s.clear(); err_s.clear();
    var argv: (const u8[:])[>..] = [];
    argv.push(gbin);
    if extra_flag.len > 0 { argv.push(extra_flag); }
    argv.push(path);
    return proc::run_args(argv[..], out_s, err_s);
}

fn test_6_app_auto_and_fail_closed_duplicates() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let work = fs::join(td[..], str("gfork_53c_ctdx_", pid(), "_", time_ns())[..]);
    assert(fs::make_dirs(work[..]));

    // 6a. Standalone 1-line `app::auto(BUILD_MODE)` wiring `#config` + `#record` + `#policy` + `#view` + `#query` + `@law` + `@spec::scenario`!
    let f_auto = fs::join(work[..], "auto_full.goose");
    let src_auto = """
import std, app, config, gfork_records, gfork_views, gfork_query, law, spec;

#config
struct AppCfg {
    port: i64 = 8080,
}

#record
#policy(read = "owner", write = "admin")
struct Order {
    #pk id: i64 = 0,
    owner: i64 = 0,
    amt: i64 = 0,
}

#view(table = "Order", op = "sum", field = "amt")
struct OrderTotal {}

#query(tables = "Order")
fn q_pos_orders(tbl: const OrderTable&) -> i64 {
    return tbl.hot.len;
}

@law::commutative
pure fn add_comm(a: i64, b: i64) -> i64
    requires a >= -1000 && a <= 1000 && b >= -1000 && b <= 1000
{
    return a + b;
}

@spec::scenario("auto_smoke", "model")
fn scen_auto(ctx: spec::ScenarioCtx&) {
    spec::scenario_then(ctx, "ok", true);
}

#insert(whole_program, assemble) #run app::auto(BUILD_MODE);

fn main() {
    let cli: (const u8[:])[0] = [];
    let cfg, ok_c, _ = load_AppCfg("", "", cli[..]);
    assert(ok_c && cfg.port == 8080);

    var tbl = OrderTable {};
    let r = Order_insert(tbl, 1, 10, 250);
    assert(r == 0);
    assert(Order_can_read(10, 10, false));
    assert(!Order_can_read(10, 99, false));
    assert(Order_can_write(10, 99, true));

    var vst = OrderTotalState {};
    OrderTotal_rebuild(vst, tbl);
    assert(OrderTotal_get(vst) == 250);

    assert(q_pos_orders(tbl) == 1);

    assert(law_z3_0_add_comm(3, 5));
    assert(::spec_run_scenarios());
    print("AUTO_OK");
}
""";
    assert(write_file(f_auto[..], src_auto));
    var so: u8[>..] = []; var se: u8[>..] = [];
    let rc_auto = run_goose_file(gbin[..], f_auto[..], "", so, se);
    if rc_auto != 0 { print("6a_err=", se[..], " out=", so[..]); }
    assert(rc_auto == 0 && find_bytes(so[..], "AUTO_OK") >= 0);

    // 6b. `app::auto` composing cleanly with `#platform web` (no duplicate `__web_dispatch`!)
    let f_web = fs::join(work[..], "auto_web.goose");
    let src_web = """
#platform web(port = 0);
import app, gfork_records;

#record
struct Note {
    #pk id: i64 = 0,
    val: i64 = 0,
}

#web::get("/")
fn handle_index(ctx: linear WebRes) {
    web_rt::text(ctx, 200, "hi");
}

#insert(whole_program, assemble) #run app::auto(BUILD_MODE);

fn test_web_auto() {
    var t = NoteTable {};
    assert(Note_insert(t, 1, 42) == 0);
}
""";
    assert(write_file(f_web[..], src_web));
    let rc_web = run_goose_file(gbin[..], f_web[..], "test", so, se);
    if rc_web != 0 { print("6b_err=", se[..], " out=", so[..]); }
    assert(rc_web == 0 && find_bytes(so[..], "web entry_test: 1 passed") >= 0);

    // 6c. `app::auto` with `extra = [...]` override
    let f_ext = fs::join(work[..], "auto_extra.goose");
    let src_ext = """
import std, app, config;

#config
struct TinyCfg { x: i64 = 7 }

#insert(whole_program, assemble) #run {
    let ov: app::Plugin[1] = [config::p()];
    app::auto(BUILD_MODE, ov[..]);
};

fn main() {
    let cli: (const u8[:])[0] = [];
    let c, ok_c, _ = load_TinyCfg("", "", cli[..]);
    assert(ok_c && c.x == 7);
    print("EXTRA_OK");
}
""";
    assert(write_file(f_ext[..], src_ext));
    let rc_ext = run_goose_file(gbin[..], f_ext[..], "", so, se);
    if rc_ext != 0 { print("6c_err=", se[..], " out=", so[..]); }
    assert(rc_ext == 0 && find_bytes(so[..], "EXTRA_OK") >= 0);

    // 6d. Fail-closed duplicate key on `#view`
    let f_dupv = fs::join(work[..], "dup_view.goose");
    let src_dupv = """
import std, app, gfork_records, gfork_views;
#record
struct Item { #pk id: i64 = 0, amt: i64 = 0 }
#view(table = "Item", op = "count", op = "sum")
struct BadView {}
#insert(whole_program, assemble) #run app::auto(BUILD_MODE);
fn main() {}
""";
    assert(write_file(f_dupv[..], src_dupv));
    let rc_dupv = run_goose_file(gbin[..], f_dupv[..], "", so, se);
    assert(rc_dupv != 0 && (find_bytes(se[..], "op") >= 0 || find_bytes(so[..], "op") >= 0));

    // 6e. Fail-closed duplicate key on `#query`
    let f_dupq = fs::join(work[..], "dup_query.goose");
    let src_dupq = """
import std, app, gfork_records, gfork_query;
#record
struct Item { #pk id: i64 = 0, amt: i64 = 0 }
#query(tables = "Item", tables = "Item")
fn q_bad() {}
#insert(whole_program, assemble) #run app::auto(BUILD_MODE);
fn main() {}
""";
    assert(write_file(f_dupq[..], src_dupq));
    let rc_dupq = run_goose_file(gbin[..], f_dupq[..], "", so, se);
    assert(rc_dupq != 0 && (find_bytes(se[..], "tables") >= 0 || find_bytes(so[..], "tables") >= 0));

    // 6f. Fail-closed invalid/duplicate key on `#bench(...)`
    let f_dupb = fs::join(work[..], "dup_bench.goose");
    let src_dupb = """
#platform bench;
#bench(zero_alloc = true, zero_alloc = false)
fn b_bad(b: prof::Bench&) { let _ = b; }
""";
    assert(write_file(f_dupb[..], src_dupb));
    let rc_dupb = run_goose_file(gbin[..], f_dupb[..], "", so, se);
    assert(rc_dupb != 0 && (find_bytes(se[..], "invalid #bench") >= 0 || find_bytes(so[..], "invalid #bench") >= 0));

    // 6g. `//#line` attribution check: compile error in `@law` body / `#bench` points back to user `.goose` file!
    let f_line = fs::join(work[..], "line_bench.goose");
    let src_line = """
#platform bench;
#bench(zero_alloc = true)
fn b_alloc(b: prof::Bench&) {
    var v: i64[>..] = [];
    v.push(1);
    b.bytes = v.len;
}
""";
    assert(write_file(f_line[..], src_line));
    let rc_line = run_goose_file(gbin[..], f_line[..], "", so, se);
    assert(rc_line != 0 && (find_bytes(se[..], "line_bench.goose") >= 0 || find_bytes(so[..], "line_bench.goose") >= 0));

    // 6h. Stage-1 `#insert #run app::auto(BUILD_MODE);` + non-scalar `@law::idempotent` auto-wiring `spec::wire_models()`!
    let f_s1 = fs::join(work[..], "auto_stage1_law_spec.goose");
    let src_s1 = """
import std, app, config, law, spec, derive;

#config
struct S1Cfg { k: i64 = 9 }

struct PairPod { a: i64 = 0, b: i64 = 0 }

@law::idempotent
pure fn norm_pair(p: PairPod) -> PairPod {
    return if p.a <= p.b { p } else { PairPod { a: p.b, b: p.a } };
}

#insert #run app::auto(BUILD_MODE);

fn main() {
    let cli: (const u8[:])[0] = [];
    let c, ok, _ = load_S1Cfg("", "", cli[..]);
    assert(ok && c.k == 9);
    assert(::spec_run_scenarios());
    print("STAGE1_AUTO_OK");
}
""";
    assert(write_file(f_s1[..], src_s1));
    let rc_s1 = run_goose_file(gbin[..], f_s1[..], "", so, se);
    if rc_s1 != 0 { print("6h_err=", se[..], " out=", so[..]); }
    assert(rc_s1 == 0 && find_bytes(so[..], "STAGE1_AUTO_OK") >= 0);

    // 6i. `app::auto` + `extra = [sm::p()]` dedup on `"sm"` (no duplicate `sm::emit_machines()`!)
    var cwd_b: u8[>..] = [];
    assert(cwd(cwd_b));
    var sm_dir: u8[>..] = [];
    for b in cwd_b { sm_dir.push(if b == '\\' { '/' } else { b }); }
    sm_dir.append("/packages/gfork_sm");
    let f_sm = fs::join(work[..], "auto_sm_dedup.goose");
    let src_sm = str(
        "import std, app;\nimport gfork_sm from \"", sm_dir[..], "\";\n",
        "enum DoorPh { Closed, Open }\nenum DoorCmd { Toggle }\n",
        "#sm::machine(false)\nstruct Door { #pk id: i64 = 0, phase: DoorPh = DoorPh.Closed }\n",
        "pure fn door_decide(s: const Door&, c: DoorCmd) -> DoorPh {\n",
        "    let _ = c;\n    return if s.phase == DoorPh.Closed { DoorPh.Open } else { DoorPh.Closed };\n}\n",
        "#insert(whole_program, assemble) #run {\n",
        "    let ov: app::Plugin[1] = [sm::p(\"", sm_dir[..], "\")];\n",
        "    app::auto(BUILD_MODE, ov[..]);\n};\n",
        "fn main() {\n    assert(Door_verb_id(\"toggle\") == 0);\n",
        "    assert(Door_CMD_COUNT == 1 && Door_PHASE_COUNT == 2);\n    print(\"SM_DEDUP_OK\");\n}\n");
    assert(write_file(f_sm[..], src_sm[..]));
    let rc_sm = run_goose_file(gbin[..], f_sm[..], "", so, se);
    if rc_sm != 0 { print("6i_err=", se[..], " out=", so[..]); }
    assert(rc_sm == 0 && find_bytes(so[..], "SM_DEDUP_OK") >= 0);

    // 6j. Comptime-only `#import app;` (NO runtime `import app;`) — 1-hop `auto` -> `auto_wp` MUST NOT loop!
    let f_ctonly = fs::join(work[..], "auto_comptime_only.goose");
    let src_ctonly = """
import std, config;
#import app;

#config
struct CtOnlyCfg { v: i64 = 123 }

#insert #run app::auto(BUILD_MODE);

fn main() {
    let cli: (const u8[:])[0] = [];
    let c, ok, _ = load_CtOnlyCfg("", "", cli[..]);
    assert(ok && c.v == 123);
    print("CTONLY_AUTO_OK");
}
""";
    assert(write_file(f_ctonly[..], src_ctonly));
    let rc_ctonly = run_goose_file(gbin[..], f_ctonly[..], "", so, se);
    if rc_ctonly != 0 { print("6j_err=", se[..], " out=", so[..]); }
    assert(rc_ctonly == 0 && find_bytes(so[..], "CTONLY_AUTO_OK") >= 0);

    let _ = fs::remove_tree(work[..]);
    print("PASS: 6_app_auto_and_fail_closed_duplicates");
}

fn main() {
    test_1_static_dispatch_tiers_and_ci();
    test_2_escaped_str_lit_and_const_val();
    test_3_note_arg_and_fail_closed_check_keys();
    test_4_decl_index_and_sanitize_ident();
    test_5_gftbl_typed_row_views();
    test_6_app_auto_and_fail_closed_duplicates();
    print("PHASE53C_COMPTIME_DX_ALL_6_PASS");
}
