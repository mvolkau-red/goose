// Stage 53C (`53C-WEB-PE-HYGIENE-V2`): Comprehensive Verification Suite.
// Covers:
//   1. Canonical `stdlib/url.goose` validators, `stdlib/comptime.goose` nested-comment lexer, & `tools/bindgen.goose` fixes
//   2. 6-state HTML context automaton auto-`safe_url` in both runtime `html"""..."""` & compile-time `#html"""..."""`
//   3. `regex::bake` Skip PE (`PrefixLit`, `Prefix`, `Teddy`, `Inner`, `Line`) parity vs `regex::find`
//   4. Z3-proved `oidc::DelegatedViewer` monotonic attenuation & hop bound (`<= 4`)
//   5. 6-var ROBDD `#policy` PE, `SHARED_VIEW_SAFE`, Confused-Deputy Z3, `#migrate(..., rollback=...)`, & auto `@spec::scenario`s
//   6. Web route first-order segment unification (witness URL), Maranget multi-param trie, & zero-tax `metrics` auto-instrumentation
//   7. `bench/gfork_kv/gfork_node.goose` canonical Prometheus 0.0.4 `/metrics` check
import std, os, fs, proc, test, url, html, comptime, regex, gfork_core, oidc, time, json;
#import html, regex;

#insert #run emit(regex::bake("rx_plit", "ERROR:[0-9]{4}-[a-z]+"));
#insert #run emit(regex::bake("rx_pfx", "[0-9]{4}-[0-9]{2}-[0-9]{2}"));
#insert #run emit(regex::bake("rx_pfx1", "[0-9]{4}x"));
#insert #run emit(regex::bake("rx_teddy", "alpha[0-9]+|bravo[0-9]+|charlie[0-9]+"));
#insert #run emit(regex::bake("rx_inner", "[a-z]+@[a-z]+\\.com"));
#insert #run emit(regex::bake("rx_line", "(?m)^[a-z]+[0-9]+"));
#insert #run emit(regex::bake("rx_looks_plit", "(?m)^WARN:[0-9]+"));

pure fn bin_ext() -> const u8[:] { return if TARGET_OS == "windows" { ".exe" } else { "" }; }

fn test_1_url_lexer_bindgen(t: test::Suite&, g_s: const u8[:], work: const u8[:]) {
    // Canonical `url::safe_web_url`, `url::is_loopback_http`, `url::parse_authority`, `url::parse_https_authority`.
    let u_ok = url::safe_web_url("https://example.com/a?b=1") == "https://example.com/a?b=1" &&
               url::safe_web_url("/users/42") == "/users/42" &&
               url::safe_web_url("#sec") == "#sec" &&
               url::safe_web_url("javascript:alert(1)") == "#" &&
               url::safe_web_url("DATA:text/html,x") == "#" &&
               url::safe_web_url("//evil.com/x") == "#" &&
               url::safe_web_url("\\\\evil.com/x") == "#" &&
               url::safe_web_url("/\\evil.com") == "#" &&
               url::safe_web_url("bad\nurl") == "#" &&
               html::safe_url("javascript:x") == "#";

    let lb_ok = url::is_loopback_http("http://127.0.0.1:8080/cb") &&
                url::is_loopback_http("http://localhost:3000?ok=1") &&
                !url::is_loopback_http("http://127.0.0.1:8080@evil.com/") &&
                !url::is_loopback_http("http://127.0.0.1:0/cb") &&
                !url::is_loopback_http("http://127.0.0.1:70000/cb") &&
                !url::is_loopback_http("http://127.0.0.1:8080/a#frag") &&
                oidc::is_loopback_http("http://127.0.0.1:9000/ok") &&
                !oidc::is_loopback_http("http://evil.com:9000/ok");

    var host: u8[>..] = [];
    var port: i64 = -1;
    let a1 = url::parse_authority("Example.COM:8443", false, host, port) && host[..] == "example.com" && port == 8443;
    let a2 = url::parse_authority("[::1]:9000/api", true, host, port) && host[..] == "::1" && port == 9000;
    let a3 = !url::parse_authority("a@b.com:80", false, host, port);
    let a4 = !url::parse_authority("a.com/path", false, host, port);
    var hs: i64 = 0; var he: i64 = 0; var ps: i64 = 0; var hp: i64 = 0;
    let h1 = url::parse_https_authority("https://api.example.com:8443/v1/ok", hs, he, ps, hp) &&
             "https://api.example.com:8443/v1/ok"[hs..he] == "api.example.com" && hp == 8443 && ps == 28;
    let h2 = !url::parse_https_authority("http://api.example.com/v1", hs, he, ps, hp) &&
             !url::parse_https_authority("https://[not-ipv6!]/v1", hs, he, ps, hp) &&
             !url::parse_https_authority("https://evil;host/v1", hs, he, ps, hp);

    // Canonical `comptime` nested block-comment lexer (`/* outer /* inner */ still comment */`) + raw `"""..."""`!
    let nested_src: const u8[:] = "/* outer /* inner */ still comment */\n// line\nnamespace demo;\nexport fn add(a: i64, b: i64) -> i64 { return a + b; }\n";
    let ns_off = ct_after_leading_namespace(nested_src);
    let lex_ok = ns_off > 0 && starts_with(nested_src[ns_off..], "export fn add");
    let raw_tqs: const u8[:] = "\"\"\"C:\\dir\\\"\"\" tail";
    let raw_end = ct_skip_goose_string(raw_tqs, 0);
    let raw_ok = raw_end > 0 && starts_with(raw_tqs[raw_end..], " tail");
    let d_src: const u8[:] = "{ let s = \"}\"; /* { /* } */ } */ return 1; } tail";
    let d_end = ct_skip_goose_delim(d_src, 0, '{', '}');
    let delim_ok = raw_ok && d_end > 0 && d_src[d_end] == '}' && starts_with(d_src[d_end + 1..], " tail");

    // `tools/bindgen.goose`: `--lang=c --format=json` + nested-comment source + zero pollution in `src_dir`!
    var bg_bin: u8[>..] = [];
    fs::join(bg_bin, work, str("bindgen", bin_ext())[..]);
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let brc = proc::run_args([g_s, "build", "--fast", "--no-z3", "tools/bindgen.goose", "-o", bg_bin[..]], bo, be);

    var bg_src_dir: u8[>..] = []; fs::join(bg_src_dir, work, "bg_src");
    var bg_out_dir: u8[>..] = []; fs::join(bg_out_dir, work, "bg_out");
    assert(fs::make_dirs(bg_src_dir[..]));
    assert(fs::make_dirs(bg_out_dir[..]));
    var bg_src: u8[>..] = []; fs::join(bg_src, bg_src_dir[..], "sample.goose");
    assert(write_file(bg_src[..], nested_src));

    let bg_bin_s: const u8[:] = bg_bin[..];
    let bg_src_s: const u8[:] = bg_src[..];
    let bg_out_s: const u8[:] = bg_out_dir[..];

    var co: u8[>..] = []; var ce: u8[>..] = [];
    let crc = if brc == 0 {
        proc::run_args([bg_bin_s, bg_src_s, "--lang=c", "--format=json", "--out", bg_out_s], co, ce)
    } else { brc };
    var ctape = json::JsonTape {};
    let c_json_ok = crc == 0 && json::tape_parse(trim(co[..]), ctape) &&
                    json::tape_pred_bool(ctape, trim(co[..]), 0, "ok", true) &&
                    json::tape_pred_eq_str(ctape, trim(co[..]), 0, "lang", "c");

    var ao: u8[>..] = []; var ae: u8[>..] = [];
    let arc = if brc == 0 {
        proc::run_args([bg_bin_s, bg_src_s, "--lang=abi", "--format=json", "--out", bg_out_s], ao, ae)
    } else { brc };
    var atape = json::JsonTape {};
    let a_json_ok = arc == 0 && json::tape_parse(trim(ao[..]), atape) &&
                    json::tape_pred_bool(atape, trim(ao[..]), 0, "ok", true);
    var src_ents: u8[>..] = [];
    let _ = list_dir(bg_src_dir[..], src_ents);
    var src_cnt: i64 = 0;
    each_split(src_ents[..], '\n') { ln => if trim(ln).len > 0 { src_cnt += 1; } };
    let clean_src_dir = src_cnt == 1;

    test::check(t, "1_url_comptime_lexer_and_bindgen_hygiene",
                u_ok && lb_ok && a1 && a2 && a3 && a4 && h1 && h2 &&
                lex_ok && delim_ok && brc == 0 && c_json_ok && a_json_ok && clean_src_dir,
                str("u=", u_ok, " lb=", lb_ok, " auth=", a1, a2, a3, a4, h1, h2,
                    " lex=", lex_ok, delim_ok, " brc=", brc, " be=", be[..],
                    " cj=", c_json_ok, " co=", co[..], " ce=", ce[..],
                    " aj=", a_json_ok, " ao=", ao[..], " ae=", ae[..], " clean=", clean_src_dir));
}

fn test_2_html_6state_auto_safe_url(t: test::Suite&) {
    let evil_js: const u8[:] = "javascript:alert(1)";
    let evil_data: const u8[:] = "data:text/html,<script>x</script>";
    let evil_proto: const u8[:] = "//evil.com/steal";
    let evil_bs: const u8[:] = "\\\\evil.com/steal";
    let good_u: const u8[:] = "https://example.com/a?x=1&y=2";
    let uid: i64 = 42;

    // Runtime `html"""..."""` auto-`safe_url` across href / src / action / formaction + case/ws/mid-value/data-href!
    let r1 = html"""<a href="${evil_js}">x</a>""";
    let r2 = html"""<img src='${evil_data}'/>""";
    let r3 = html"""<form action = "${evil_proto}"><button FormAction="  ${evil_bs}">go</button></form>""";
    let r4 = html"""<a href="${good_u}">ok</a>""";
    let r5 = html"""<a href="/users/${uid}">u</a>""";
    let r6 = html"""<div data-href="${evil_js}">d</div>""";

    let rt_ok = r1.raw[..] == "<a href=\"#\">x</a>" &&
                r2.raw[..] == "<img src='#'/>" &&
                r3.raw[..] == "<form action = \"#\"><button FormAction=\"  #\">go</button></form>" &&
                r4.raw[..] == "<a href=\"https://example.com/a?x=1&amp;y=2\">ok</a>" &&
                r5.raw[..] == "<a href=\"/users/42\">u</a>" &&
                r6.raw[..] == "<div data-href=\"javascript:alert(1)\">d</div>";

    // Compile-time `#html"""..."""` 6-state context automaton:
    //   - `$if flag < 2`, `$do { let s = "<x y='"; }`, `$if` inside `href`, & HTML comment `<!-- <a href=" -->`!
    var w: u8[>..] = [];
    let flag = 1;
    #html"""$if flag < 2 {<!-- <a href=" --><a href="${evil_js}" data-href="${evil_js}"></a><img src='${evil_data}'/><form action="${good_u}"><button formaction="${evil_proto}"></button></form><a href="/items/${uid}">i</a>}"""
    let w1_ok = w[..] == "<!-- <a href=\" --><a href=\"#\" data-href=\"javascript:alert(1)\"></a><img src='#'/><form action=\"https://example.com/a?x=1&amp;y=2\"><button formaction=\"#\"></button></form><a href=\"/items/42\">i</a>";
    w.clear();
    let cond = true;
    #html"""$do { let _fake = "<x y='"; }<a href="$if cond {${evil_js}}">c</a><a href="$if !cond {${good_u}} $else {${evil_js}}">e</a>"""
    let s_unq_nl: (const u8[:])[2] = ["<a href=\n", ">x</a>"];
    let unq_nl_rej = html::check_segments(s_unq_nl[..]).len > 0;
    let ct_ok = w1_ok && w[..] == "<a href=\"#\">c</a><a href=\"#\">e</a>" && unq_nl_rej;

    test::check(t, "2_html_6state_auto_safe_url_compile_and_runtime",
                rt_ok && ct_ok,
                str("rt=", rt_ok, " r1=", r1.raw[..], " r3=", r3.raw[..], " ct=", ct_ok, " w1=", w1_ok, " w2=", w[..], " nl=", unq_nl_rej));
}

fn test_3_regex_bake_skip_pe_parity(t: test::Suite&) {
    var re_plit = regex::from_quote("ERROR:[0-9]{4}-[a-z]+");
    var re_pfx  = regex::from_quote("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    var re_pfx1 = regex::from_quote("[0-9]{4}x");
    var re_ted  = regex::from_quote("alpha[0-9]+|bravo[0-9]+|charlie[0-9]+");
    var re_inn  = regex::from_quote("[a-z]+@[a-z]+\\.com");
    var re_line = regex::from_quote("(?m)^[a-z]+[0-9]+");
    var re_lpl  = regex::from_quote("(?m)^WARN:[0-9]+");

    // Verify all 7 patterns genuinely exercise distinct Skip strategies (including `at1 == at2` & `looks + PrefixLit`)!
    let skip_kinds_ok = re_plit.skip == regex::Skip.PrefixLit &&
                        re_pfx.skip  == regex::Skip.Prefix &&
                        re_pfx1.skip == regex::Skip.Prefix &&
                        re_ted.skip  == regex::Skip.Teddy &&
                        re_inn.skip  == regex::Skip.Inner &&
                        re_line.skip == regex::Skip.Line &&
                        re_lpl.skip  == regex::Skip.PrefixLit;

    var hay: u8[>..] = [];
    for _ in 0..4096 { hay.append("LOREM IPSUM DOLOR SIT AMET 123 "); }
    hay.append("\nWARN:77\nwarn9001 1234x ERROR:2026-boom on 2026-12-30 by bravo77 contact ops@gfork.com end");
    let cases: (const u8[:])[5] = [
        "",
        "NO MATCH ANYWHERE AT ALL 12345",
        "ERROR:1234-ok 2025-01-02 9999x alpha9 a@b.com\nWARN:12\nwarn42",
        "item77\nINFO 1\ntag88",
        hay[..],
    ];
    var all_eq = true;
    var fail_tag: i64 = -1;
    for ci in 0..cases.len {
        let s = cases[ci];
        let a1, b1 = regex::find(re_plit, s); let c1, d1 = rx_plit_find(s, 0);
        if a1 != c1 || b1 != d1 { all_eq = false; fail_tag = ci * 10 + 1; break; }
        let a2, b2 = regex::find(re_pfx, s);  let c2, d2 = rx_pfx_find(s, 0);
        if a2 != c2 || b2 != d2 { all_eq = false; fail_tag = ci * 10 + 2; break; }
        let a3, b3 = regex::find(re_ted, s);  let c3, d3 = rx_teddy_find(s, 0);
        if a3 != c3 || b3 != d3 { all_eq = false; fail_tag = ci * 10 + 3; break; }
        let a4, b4 = regex::find(re_inn, s);  let c4, d4 = rx_inner_find(s, 0);
        if a4 != c4 || b4 != d4 { all_eq = false; fail_tag = ci * 10 + 4; break; }
        let a5, b5 = regex::find(re_line, s); let c5, d5 = rx_line_find(s, 0);
        if a5 != c5 || b5 != d5 { all_eq = false; fail_tag = ci * 10 + 5; break; }
        let a6, b6 = regex::find(re_pfx1, s); let c6, d6 = rx_pfx1_find(s, 0);
        if a6 != c6 || b6 != d6 { all_eq = false; fail_tag = ci * 10 + 6; break; }
        let a7, b7 = regex::find(re_lpl, s);  let c7, d7 = rx_looks_plit_find(s, 0);
        if a7 != c7 || b7 != d7 { all_eq = false; fail_tag = ci * 10 + 7; break; }
    }
    // Also verify repeated search (`at > 0`) across multiple skip modes!
    let s1, e1 = rx_line_find("item77\nINFO 1\ntag88", 0);
    let s2, e2 = rx_line_find("item77\nINFO 1\ntag88", e1);
    let p1, pe1 = rx_plit_find("ERROR:1111-a ERROR:2222-b", 0);
    let p2, pe2 = rx_plit_find("ERROR:1111-a ERROR:2222-b", pe1);
    let multi_ok = s1 == 0 && e1 == 6 && s2 == 14 && e2 == 19 &&
                   p1 == 0 && pe1 == 12 && p2 == 13 && pe2 == 25;

    test::check(t, "3_regex_bake_skip_pe_all_modes_parity",
                skip_kinds_ok && all_eq && multi_ok,
                str("skips=", re_plit.skip == regex::Skip.PrefixLit, ",", re_pfx.skip == regex::Skip.Prefix, ",",
                    re_ted.skip == regex::Skip.Teddy, ",", re_inn.skip == regex::Skip.Inner, ",",
                    re_line.skip == regex::Skip.Line,
                    " eq=", all_eq, " fail=", fail_tag, " multi=", multi_ok));
}

fn test_4_oidc_delegated_viewer_attenuation(t: test::Suite&) {
    let now = time::wall_from_sec(1000);
    let rv, rok = oidc::viewer_from_mtls_spiffe("spiffe://acme.test/ns/prod/sa/root", "acme.test",
                                                oidc::ROLE_SUPER_ADMIN | oidc::ROLE_EDITOR | oidc::ROLE_VIEWER,
                                                time::wall_from_sec(2000));
    let dv1, ok1 = oidc::delegate_viewer(rv, "spiffe://acme.test/ns/prod/sa/agent1",
                                         oidc::ROLE_EDITOR | oidc::ROLE_VIEWER, 2, now, 500);
    let h1_ok = rok && ok1 &&
                oidc::delegated_roles_mask(dv1) == (oidc::ROLE_EDITOR | oidc::ROLE_VIEWER) &&
                (oidc::delegated_roles_mask(dv1) & oidc::ROLE_SUPER_ADMIN) == 0 &&
                oidc::delegated_acr(dv1) == 2 &&
                oidc::delegated_hop_depth(dv1) == 1 &&
                oidc::delegated_tenant_id(dv1) == oidc::viewer_tenant_id(rv) &&
                oidc::delegated_exp(dv1).sec == 1500;
    // Hop 2 -> 3 -> 4 monotonic attenuation (cannot amplify roles or ACR or TTL!).
    let dv2, ok2 = oidc::delegate_further(dv1, "agent2", oidc::ROLE_SUPER_ADMIN | oidc::ROLE_VIEWER, 3, now, 9999);
    let h2_ok = ok2 && oidc::delegated_roles_mask(dv2) == oidc::ROLE_VIEWER &&
                oidc::delegated_acr(dv2) == 2 && oidc::delegated_exp(dv2).sec == 1500 &&
                oidc::delegated_hop_depth(dv2) == 2;
    let dv3, ok3 = oidc::delegate_further(dv2, "agent3", oidc::ROLE_VIEWER, 1, now, 200);
    let dv4, ok4 = oidc::delegate_further(dv3, "agent4", oidc::ROLE_VIEWER, 1, now, 100);
    // Hop 5 MUST fail (`hop_depth >= 4`), disjoint roles MUST fail, expired parent MUST fail!
    let _, ok5 = oidc::delegate_further(dv4, "agent5", oidc::ROLE_VIEWER, 1, now, 50);
    let _, ok_disj = oidc::delegate_further(dv2, "agent_x", oidc::ROLE_EDITOR, 1, now, 50);
    let _, ok_exp = oidc::delegate_further(dv4, "agent_e", oidc::ROLE_VIEWER, 1, time::wall_from_sec(1500), 50);

    test::check(t, "4_oidc_delegated_viewer_monotonic_attenuation",
                h1_ok && h2_ok && ok3 && ok4 && !ok5 && !ok_disj && !ok_exp,
                str("h1=", h1_ok, " h2=", h2_ok, " ok3=", ok3, " ok4=", ok4,
                    " rej=", !ok5, !ok_disj, !ok_exp));
}

fn test_5_bdd_policy_migrate_and_auto_scenarios(t: test::Suite&, g_s: const u8[:], work: const u8[:]) {
    // 5a. `#platform test` file with compound BDD `#policy`, `DelegatedViewer`, `#migrate(..., rollback=...)`:
    // verifies BOTH full Z3 check (`goose check`, NOT `--no-z3`!) AND `#platform test` auto-scenario execution!
    var p_ok: u8[>..] = []; fs::join(p_ok, work, "bdd_pol_mig_test.goose");
    let src_ok = str(
        "#platform test;\n",
        "import std, app, sim, time, oidc, gfork_core, gfork_records;\n",
        "#import app, gfork_records;\n",
        "#policy(read = \"owner && false\", write = \"!(allow)\", shared_view = true)\n",
        "struct SecretStub { id: u64 = 0, tenant_id: u64 = 0 }\n",
        "#policy(read = \"!(deny)\", write = \"owner && acr >= 2\", shared_view = true)\n",
        "struct PublicDoc { id: u64 = 0, tenant_id: u64 = 0 }\n",
        "#policy(read = \"org_admin || super_admin\", write = \"owner && role(editor)\")\n",
        "struct OrgDoc { id: u64 = 0, tenant_id: u64 = 0 }\n",
        "#policy(read = \"owner && !super_admin\", write = \"owner && !(acr >= 2)\")\n",
        "struct NonMonoDoc { id: u64 = 0, tenant_id: u64 = 0 }\n",
        "sealed struct AccV1 invariant self.bal >= 0 { id: i64 = 0, bal: i64 = 0 }\n",
        "sealed struct AccV2 invariant self.cents >= 0 { id: i64 = 0, cents: i64 = 0 }\n",
        "pure fn rb_acc_v2_v1(v: AccV2) -> AccV1 { return AccV1 { id: v.id, bal: v.cents / 100 }; }\n",
        "#migrate(from = AccV1, to = AccV2, ver = 2, rollback = rb_acc_v2_v1)\n",
        "pure fn mig_acc_v1_v2(v: AccV1) -> AccV2 { return AccV2 { id: v.id, cents: v.bal * 100 }; }\n",
        "#insert #run app::wire([gfork_records::p()], \"run\", \"fused\");\n",
        "fn test_bdd_and_delegated() {\n",
        "    assert(SecretStub_READ_POLICY_CLASS == gfork_records::POLICY_ALWAYS_DENY);\n",
        "    assert(SecretStub_SHARED_VIEW_SAFE);\n",
        "    assert(PublicDoc_READ_POLICY_CLASS == gfork_records::POLICY_ALWAYS_ALLOW);\n",
        "    assert(PublicDoc_SHARED_VIEW_SAFE);\n",
        "    assert(PublicDoc_WRITE_POLICY_CLASS == gfork_records::POLICY_ROW_PRED);\n",
        "    assert(!PublicDoc_can_write_v2_scalars(42, 5, 42, 4, 1, 0, 0));\n",
        "    assert(PublicDoc_can_write_v2_scalars(42, 5, 42, 4, 2, 0, 0));\n",
        "    assert(!OrgDoc_can_read_v2_scalars(42, 5, 42, 4, 1, 0, 0));\n",
        "    assert(OrgDoc_can_read_v2_scalars(42, 5, 42, 32, 1, 0, 0));\n",
        "    assert(!OrgDoc_can_read_v2_scalars(42, 5, 99, 32, 1, 0, 0));\n",
        "    assert(OrgDoc_can_read_v2_scalars(42, 5, 99, 1, 1, 0, 0));\n",
        "    assert(!OrgDoc_can_write_v2_scalars(42, 5, 42, 4, 1, 0, 0));\n",
        "    assert(OrgDoc_can_write_v2_scalars(42, 5, 42, 2, 1, 0, 0));\n",
        "    let rv, rok = oidc::viewer_from_mtls_spiffe(\"spiffe://t.io/ns/a/sa/r\", \"t.io\", oidc::ROLE_SUPER_ADMIN | oidc::ROLE_VIEWER, time::wall_from_sec(2000));\n",
        "    assert(rok);\n",
        "    let dv, dok = oidc::delegate_viewer(rv, \"spiffe://t.io/ns/a/sa/bot\", oidc::ROLE_VIEWER, 1, time::wall_from_sec(1000), 300);\n",
        "    assert(dok);\n",
        "    assert(!OrgDoc_can_read_delegated(oidc::viewer_tenant_id(rv) + 1, dv));\n",
        "    // Non-monotone `#policy(read = \"owner && !super_admin\")`: root is denied, so attenuated delegate MUST stay denied!\n",
        "    assert(!NonMonoDoc_can_read_delegated(oidc::viewer_tenant_id(rv), dv));\n",
        "    // Legacy 5-arg scalars without `acr` MUST fail closed under negated `!(acr >= 2)`!\n",
        "    assert(!NonMonoDoc_can_write_scalars(42, 5, 42, 4, 1));\n",
        "    assert(spec_run_scenarios(\"sim\", \"OrgDoc_authz_matrix\", \"\"));\n",
        "    assert(spec_run_scenarios(\"sim\", \"NonMonoDoc_authz_matrix\", \"\"));\n",
        "    assert(spec_run_scenarios(\"sim\", \"migrate_mig_acc_v1_v2_mixed_wal\", \"\"));\n",
        "}\n");
    assert(write_file(p_ok[..], src_ok[..]));

    // Full Z3 proof check (NO `--no-z3`!) proves `DelegatedViewer`, `__z3_policy_*_no_confused_deputy`, & `#migrate` rollback!
    var zo: u8[>..] = []; var ze: u8[>..] = [];
    let zrc = proc::run_args([g_s, "check", p_ok[..]], zo, ze);
    var to: u8[>..] = []; var te: u8[>..] = [];
    let trc = proc::run_args([g_s, "test", "--no-z3", p_ok[..]], to, te);
    let scens_ran = test::contains(to[..], "PASS: test_spec_scenarios") &&
                    test::contains(to[..], "PASS: test_bdd_and_delegated");

    // 5b. Negative compile-fail: `shared_view = true` on viewer-dependent BDD `owner && acr >= 2`!
    var p_bad1: u8[>..] = []; fs::join(p_bad1, work, "bad_shared_bdd.goose");
    assert(write_file(p_bad1[..], "import std;\n#import gfork_records;\n#policy(read = \"owner && acr >= 2\", write = \"deny\", shared_view = true)\nstruct BadSv { id: u64 = 0 }\n#insert #run gfork_records::emit_policies_and_migrations();\nfn main() {}\n"));
    var b1o: u8[>..] = []; var b1e: u8[>..] = [];
    let b1rc = proc::run_args([g_s, "check", "--no-z3", p_bad1[..]], b1o, b1e);

    // 5c. Negative compile-fail: unknown `#policy` rule fails closed!
    var p_bad2: u8[>..] = []; fs::join(p_bad2, work, "bad_pol_tok.goose");
    assert(write_file(p_bad2[..], "import std;\n#import gfork_records;\n#policy(read = \"magic_role\", write = \"deny\")\nstruct BadTok { id: u64 = 0 }\n#check #run gfork_records::check_records();\nfn main() {}\n"));
    var b2o: u8[>..] = []; var b2e: u8[>..] = [];
    let b2rc = proc::run_args([g_s, "check", "--no-z3", p_bad2[..]], b2o, b2e);

    // 5d. Negative compile-fail: bad `#migrate` rollback signature fails closed!
    var p_bad3: u8[>..] = []; fs::join(p_bad3, work, "bad_rb_sig.goose");
    assert(write_file(p_bad3[..], "import std, sim, gfork_core, gfork_records;\n#import gfork_records;\nstruct M1 { x: i64 = 0 }\nstruct M2 { y: i64 = 0 }\npure fn bad_rb(v: M1) -> M2 { return M2 { y: v.x }; }\n#migrate(from = M1, to = M2, ver = 2, rollback = bad_rb)\npure fn m_up(v: M1) -> M2 { return M2 { y: v.x }; }\n#check #run gfork_records::check_records();\nfn main() {}\n"));
    var b3o: u8[>..] = []; var b3e: u8[>..] = [];
    let b3rc = proc::run_args([g_s, "check", "--no-z3", p_bad3[..]], b3o, b3e);

    test::check(t, "5_bdd_policy_delegated_z3_and_auto_scenarios",
                zrc == 0 && trc == 0 && scens_ran && b1rc != 0 && b2rc != 0 && b3rc != 0,
                str("zrc=", zrc, " ze=", ze[..], " trc=", trc, " to=", to[..], " te=", te[..],
                    " scens=", scens_ran, " bad=", b1rc, ",", b2rc, ",", b3rc));
}

fn test_6_web_unification_multiparam_trie_and_metrics(t: test::Suite&, g_s: const u8[:], work: const u8[:]) {
    // 6a. Compile-fail first-order segment unification: `/a/:x` vs `/:y/b` MUST fail with witness `/a/b`!
    var p_amb: u8[>..] = []; fs::join(p_amb, work, "web_ambig.goose");
    assert(write_file(p_amb[..], str(
        "#platform web;\n",
        "#web::get(\"/a/:x\")\nfn h1(r: linear WebRes) { web_rt::text(r, 200, \"1\"); }\n",
        "#web::get(\"/:y/b\")\nfn h2(r: linear WebRes) { web_rt::text(r, 200, \"2\"); }\n")[..]));
    var ao: u8[>..] = []; var ae: u8[>..] = [];
    let arc = proc::run_args([g_s, "check", "--no-z3", p_amb[..]], ao, ae);
    let amb_witness = arc != 0 && (test::contains(ae[..], "/a/b") || test::contains(ao[..], "/a/b"));

    // 6b. Multi-param Maranget segment-trie + `#platform web(metrics = true)` Prometheus 0.0.4 scrape!
    var p_mp: u8[>..] = []; fs::join(p_mp, work, "web_mp_metrics.goose");
    assert(write_file(p_mp[..], str(
        "#platform web(metrics = true);\n",
        "#web::get(\"/ping\")\nfn h_ping(r: linear WebRes) { web_rt::text(r, 200, \"pong\"); }\n",
        "#web::get(\"/users/:id\")\nfn h_user(r: linear WebRes) { let id = str(web_rt::param(r)); web_rt::text(r, 200, id[..]); }\n",
        "#web::get(\"/orgs/:org/repos/:repo\")\nfn h_repo(r: linear WebRes) { web_rt::text(r, 200, str(web_route_param(0), \"/\", web_route_param(1))[..]); }\n",
        "#web::get(\"/orgs/:org/settings/:tab\")\nfn h_set(r: linear WebRes) { web_rt::text(r, 403, str(\"set:\", web_route_param(0), \":\", web_route_param(1))[..]); }\n",
        "fn disp(ctx: web_rt::Ctx&, meth: const u8[:], path: const u8[:]) -> u8[>..] {\n",
        "    ctx.rbuf.clear(); ctx.wbuf.clear(); ctx.is_h2 = false; ctx.conn_fd = 1; ctx.keep_alive = true;\n",
        "    var req = http::Req {};\n",
        "    http::write_request(ctx.rbuf, meth, path, \"local\");\n",
        "    let _ = http::parse_request(ctx.rbuf[..], req);\n",
        "    ctx.m_off = req.method_off; ctx.m_len = req.method_len;\n",
        "    ctx.p_off = req.path_off;   ctx.p_len = req.path_len;\n",
        "    __web_dispatch(ctx);\n",
        "    var out: u8[>..] = []; out.append(ctx.wbuf[..]); return out;\n",
        "}\n",
        "fn test_mp_and_metrics() {\n",
        "    var ctx = web_rt::Ctx {};\n",
        "    let r0 = disp(ctx, \"GET\", \"/ping\"); assert(find_bytes(r0[..], \"pong\") >= 0);\n",
        "    let r1 = disp(ctx, \"GET\", \"/users/u99\"); assert(find_bytes(r1[..], \"u99\") >= 0);\n",
        "    let r2 = disp(ctx, \"GET\", \"/orgs/acme/repos/goose\"); assert(find_bytes(r2[..], \"acme/goose\") >= 0);\n",
        "    assert(web_route_param_count() == 2 && web_route_param(0) == \"acme\" && web_route_param(1) == \"goose\" && web_rt::param(ctx) == \"acme\");\n",
        "    let r3 = disp(ctx, \"GET\", \"/orgs/acme/settings/billing\"); assert(find_bytes(r3[..], \"403\") >= 0 && find_bytes(r3[..], \"set:acme:billing\") >= 0);\n",
        "    let r4 = disp(ctx, \"GET\", \"/orgs//repos/goose\"); assert(find_bytes(r4[..], \"404\") >= 0);\n",
        "    let rm = disp(ctx, \"GET\", \"/metrics\");\n",
        "    assert(find_bytes(rm[..], \"# HELP gfork_http_route_requests_total\") >= 0);\n",
        "    assert(find_bytes(rm[..], \"# TYPE gfork_http_route_requests_total counter\") >= 0);\n",
        "    let first_w = find_bytes(rm[..], \"# HELP gfork_http_requests_total\");\n",
        "    assert(first_w >= 0 && find_bytes(rm[first_w + 1..], \"# HELP gfork_http_requests_total\") < 0);\n",
        "    assert(find_bytes(rm[..], \"route=\\\"/orgs/:org/repos/:repo\\\",status_class=\\\"2xx\\\"}\") >= 0);\n",
        "    assert(find_bytes(rm[..], \"route=\\\"/orgs/:org/settings/:tab\\\",status_class=\\\"4xx\\\"}\") >= 0);\n",
        "    assert(find_bytes(rm[..], \"/orgs/acme/repos/goose\") < 0);\n",
        "    assert(find_bytes(rm[..], \"gfork_http_request_duration_ms_bucket{\") >= 0);\n",
        "    assert(find_bytes(rm[..], \"gfork_http_request_duration_ms_count{\") >= 0);\n",
        "}\n")[..]));
    var mo: u8[>..] = []; var me: u8[>..] = [];
    let mrc = proc::run_args([g_s, "test", "--no-z3", p_mp[..]], mo, me);

    // 6c. Zero-tax `metrics = false` (default) check: compiles cleanly with `ConnSlot <= 64 B` and zero metrics bloat!
    var p_zt: u8[>..] = []; fs::join(p_zt, work, "web_zero_tax.goose");
    assert(write_file(p_zt[..], "#platform web;\n#web::get(\"/ok\")\nfn h_ok(r: linear WebRes) { web_rt::text(r, 200, \"ok\"); }\n"));
    var zo: u8[>..] = []; var ze: u8[>..] = [];
    let zrc = proc::run_args([g_s, "check", "--no-z3", p_zt[..]], zo, ze);

    test::check(t, "6_web_unification_multiparam_trie_and_zero_tax_metrics",
                amb_witness && mrc == 0 && zrc == 0,
                str("amb=", amb_witness, " ae=", ae[..], " mrc=", mrc, " mo=", mo[..], " me=", me[..],
                    " zrc=", zrc, " ze=", ze[..]));
}

fn test_7_gfork_node_prom_metrics_check(t: test::Suite&, g_s: const u8[:]) {
    var o: u8[>..] = []; var e: u8[>..] = [];
    let rc = proc::run_args([g_s, "check", "--no-z3", "bench/gfork_kv/gfork_node.goose"], o, e);
    test::check(t, "7_gfork_node_canonical_prom_metrics_check",
                rc == 0,
                str("rc=", rc, " e=", e[..]));
}

fn main() {
    var t = test::Suite {};
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let g_s: const u8[:] = gbin[..];

    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_53c_webpe_", pid(), "_", clock_ns())[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    test_1_url_lexer_bindgen(t, g_s, work[..]);
    test_2_html_6state_auto_safe_url(t);
    test_3_regex_bake_skip_pe_parity(t);
    test_4_oidc_delegated_viewer_attenuation(t);
    test_5_bdd_policy_migrate_and_auto_scenarios(t, g_s, work[..]);
    test_6_web_unification_multiparam_trie_and_metrics(t, g_s, work[..]);
    test_7_gfork_node_prom_metrics_check(t, g_s);

    exit(test::finish(t, "phase53c_web_pe_hygiene_verify"));
}
