// Phase 42 Stage 42B Verification Suite:
//   Seam 1: 4-sigil-compliant `spec::p()` / `spec::wire_models()`, `linear_flow_spec` auto-dispatch, `doc_sec1` CAS.
//   Seam 2: Composable `web::p()`, 2-tier SWAR / `PtrHash` router (>8 exact + >8 :param), zero-coupling 2-param
//           `(r: linear WebRes, v: oidc::VerifiedViewer)` pipeline + `X-Gfork-LSN` RYW, `<Record>_SHARED_VIEW_SAFE`,
//           `checks::audit_coverage()` collision resolution.
//   Seam 3: Zero-coupling `VerifiedViewer` `#policy` + Z3 scalar-projection non-interference, auto `#query` `TABLE_ID`,
//           Futamura `json::encode`/`decode`/`decode_utf8` (`http::ValidUtf8Witness`), SWAR `cli::parse`.
//   Seam 4: `app::wire` 5-mode `BUILD_MODE` (`tla_call`) & `APP_TOPOLOGY`.

import std, os, fs, proc, http, json, cli, doc, spec, trace_ir, app, oidc, gfork_core, gfork_records, gfork_query, web_rt;
import specs.linear_flow_spec;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, label: const u8[:], detail: const u8[:] = "") {
    if cond {
        print("PASS: ", label);
        g_pass += 1;
    } else {
        print("FAIL: ", label);
        if detail.len > 0 { print("  ", detail); }
        g_fail += 1;
    }
}

fn find_goose_bin() -> u8[>..] {
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { return str("build_win/goose.exe"); }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { return str("/home/dadhi/goose_wsl_mod/goose"); }
        if file_exists("build/goose") { return str("build/goose"); }
    }
    return str("goose");
}

fn run_cmd(argv: (const u8[:])[:]) -> i64, u8[>..] {
    let res = proc::run(argv);
    var combined: u8[>..] = [];
    combined.append(res.out[..]);
    if res.err.len > 0 {
        if combined.len > 0 { combined.push('\n'); }
        combined.append(res.err[..]);
    }
    return res.code, combined;
}

// ---- Seam 3c test structs & enums ----
root struct BigPayload {
    id:        i64,
    tenant:    u64,
    active:    bool,
    name:      u8[>..],
    email:     u8[>..],
    role:      u8[>..] = [],
    region:    u8[>..] = [],
    retries:   i32     = 3,
    score:     f64     = 1.5,
    tags:      u8[][>..] = [],
}

enum ActionMsg {
    Ping,
    Transfer { to_id: i64, amount: u64 },
}

// ---- Seam 3d test CLI struct ----
root struct BenchCli {
    host:                  u8[>..] = [],
    port:                  i64     = 8080,
    max_retry_count_limit: i32     = 5,
    verbose:               bool    = false,
    keep_alive:            bool    = true,
    no_color:              bool    = false,
}

fn test_seam1_linear_flow_and_doc_cas(tmp_dir: const u8[:]) {
    // 1a. Auto-synthesized `linear_flow_spec` passes exact BFS (50 states, 65 trans, 0 violations, LeadsTo).
    var rep = spec::VerifyReport {};
    linear_flow_spec::verify_linear_flow_spec(rep);
    let ok1a = rep.ok && rep.states == 50 && rep.transitions == 65;
    check(ok1a, "1a: linear_flow_spec auto-synthesized dispatch passes exact BFS (50s/65t)",
          str("ok=", rep.ok, " states=", rep.states, " trans=", rep.transitions,
              " kind=", rep.failed_kind, " name=", rep.failed_name, " ", rep.detail)[..]);

    // 1c. `doc_sec1` CAS incremental scenario Markdown, Mermaid, & symbol doc caching (append semantics).
    let cas_dir = str(tmp_dir, "/doc_cas");
    var log = trace_ir::TraceLog {};
    trace_ir::record(log, 0, 1, 1, 1, trace_ir::EventKind.Checkpoint, "client", "", "init");
    trace_ir::record(log, 1, 2, 1, 2, trace_ir::EventKind.Send, "client", "server", "bid_100");
    trace_ir::record(log, 2, 3, 1, 3, trace_ir::EventKind.Fault, "net", "", "drop_pkt");

    var md1: u8[>..] = [];
    md1.append("PREFIX\n");
    let hit1 = doc::render_scenario_markdown_cached("auction_flow", "model", log, md1, cas_dir[..]);
    var md2: u8[>..] = [];
    md2.append("PREFIX\n");
    let hit2 = doc::render_scenario_markdown_cached("auction_flow", "model", log, md2, cas_dir[..]);
    check(!hit1 && hit2 && md1[..] == md2[..] && starts_with(md2[..], "PREFIX\n### Scenario:"),
          "1c-i: doc_sec1 scenario markdown miss->hit parity & append semantics");

    var mmd1: u8[>..] = [];
    let mh1 = doc::render_trace_mermaid_cached("Auction Trace", log, mmd1, cas_dir[..]);
    var mmd2: u8[>..] = [];
    let mh2 = doc::render_trace_mermaid_cached("Auction Trace", log, mmd2, cas_dir[..]);
    // Mutating log must miss CAS!
    trace_ir::record(log, 3, 4, 1, 4, trace_ir::EventKind.Recv, "server", "client", "ack");
    var mmd3: u8[>..] = [];
    let mh3 = doc::render_trace_mermaid_cached("Auction Trace", log, mmd3, cas_dir[..]);
    check(!mh1 && mh2 && !mh3 && mmd1[..] == mmd2[..] && mmd3[..] != mmd2[..],
          "1c-ii: doc_sec1 Mermaid miss->hit->invalidate on trace edit");

    var sym1: u8[>..] = [];
    let sh1 = doc::render_symbol_doc_cached("order::place", "Place Order", "Validates bid.", sym1, cas_dir[..]);
    var sym2: u8[>..] = [];
    let sh2 = doc::render_symbol_doc_cached("order::place", "Place Order", "Validates bid.", sym2, cas_dir[..]);
    var sym3: u8[>..] = [];
    let sh3 = doc::render_symbol_doc_cached("order::place", "Place Order", "Updated body.", sym3, cas_dir[..]);
    check(!sh1 && sh2 && !sh3 && sym1[..] == sym2[..] && sym3[..] != sym2[..],
          "1c-iii: doc_sec1 symbol doc miss->hit->invalidate on body edit");
}

fn test_seam3_json_and_cli() {
    // 3c. Futamura JSON encode/decode + http::ValidUtf8Witness decode_utf8.
    var p = BigPayload {
        id: 42, tenant: 9001, active: true,
        name: str("Ada"), email: str("ada@example.com"),
        role: str("admin"), region: str("eu-west"),
        retries: 7, score: 9.25,
    };
    p.tags.push(str("fast"));
    p.tags.push(str("verified"));

    var enc: u8[>..] = [];
    json::encode(enc, p);
    check(starts_with(enc[..], "{\"id\":42,\"tenant\":9001,\"active\":true,\"name\":\"Ada\""),
          "3c-i: json::encode_fields emits exact static keys", enc[..]);

    var d1 = BigPayload { id: 0, tenant: 0, active: false, name: [], email: [] };
    let ok1, err1 = json::decode(enc[..], d1);
    var last_tag: u8[>..] = [];
    for tg in d1.tags { last_tag.clear(); last_tag.append(tg[..]); }
    check(ok1 && err1.len == 0 && d1.id == 42 && d1.tenant == 9001 && d1.active &&
          d1.name[..] == "Ada" && d1.retries == 7 && d1.tags.len == 2 && last_tag[..] == "verified",
          "3c-ii: json::decode O(1) match + single-insn req_mask round-trip", err1[..]);

    let w_utf8, ok_w = http::prove_utf8(enc[..]);
    var d2 = BigPayload { id: 0, tenant: 0, active: false, name: [], email: [] };
    let ok2, err2 = json::decode_utf8(enc[..], w_utf8, d2);
    check(ok_w && ok2 && err2.len == 0 && d2.id == d1.id && d2.name[..] == d1.name[..] && d2.tags.len == 2,
          "3c-iii: trusted json::decode_utf8 with http::ValidUtf8Witness exact parity", err2[..]);

    // Pipelined HTTP/1.1 `web_rt::req_gfork_lsn`: reads Request #2 (at `m_off`), rejects trailing garbage.
    var pctx = web_rt::Ctx {};
    let r1_s = "GET /a HTTP/1.1\r\nHost: x\r\nX-Gfork-LSN: 11\r\n\r\n";
    let r2_s = "GET /b HTTP/1.1\r\nHost: x\r\nX-Gfork-LSN: 99\r\n\r\n";
    let r3_s = "GET /c HTTP/1.1\r\nHost: x\r\nX-Gfork-LSN: 42abc\r\n\r\n";
    pctx.rbuf.append(r1_s);
    pctx.rbuf.append(r2_s);
    pctx.rbuf.append(r3_s);
    pctx.m_off = 0;
    let lsn_r1 = web_rt::req_gfork_lsn(pctx);
    pctx.m_off = r1_s.len;
    let lsn_r2 = web_rt::req_gfork_lsn(pctx);
    pctx.m_off = r1_s.len + r2_s.len;
    let lsn_r3 = web_rt::req_gfork_lsn(pctx);
    check(lsn_r1 == 11 && lsn_r2 == 99 && lsn_r3 == 0,
          "2h: web_rt::req_gfork_lsn pipelined m_off isolation & trailing-garbage reject",
          str("r1=", lsn_r1, " r2=", lsn_r2, " r3=", lsn_r3)[..]);

    // Missing required field (`email`), duplicate field, unknown field, invalid UTF-8.
    var dm = BigPayload { id: 0, tenant: 0, active: false, name: [], email: [] };
    let ok_miss, _ = json::decode("{\"id\":1,\"tenant\":2,\"active\":true,\"name\":\"x\"}", dm);
    let ok_dup, _  = json::decode("{\"id\":1,\"id\":2,\"tenant\":2,\"active\":true,\"name\":\"x\",\"email\":\"e\"}", dm);
    let ok_unk, _  = json::decode("{\"id\":1,\"tenant\":2,\"active\":true,\"name\":\"x\",\"email\":\"e\",\"bogus\":1}", dm);
    let ok_skp, _  = json::decode("{\"id\":1,\"tenant\":2,\"active\":true,\"name\":\"x\",\"email\":\"e\",\"bogus\":[1,2]}", dm, true, true);
    var bad_utf8: u8[>..] = [];
    bad_utf8.append("{\"id\":1,\"tenant\":2,\"active\":true,\"name\":\"");
    bad_utf8.push(0xFF);
    bad_utf8.append("\",\"email\":\"e\"}");
    let ok_badu, _ = json::decode(bad_utf8[..], dm);
    let _, ok_pw_bad = http::prove_utf8(bad_utf8[..]);
    check(!ok_miss && !ok_dup && !ok_unk && ok_skp && !ok_badu && !ok_pw_bad,
          "3c-iv: json strict missing/dup/unknown/skip_unknown + invalid UTF-8 fail-closed");

    // Enum O(1) match dispatch (unit + payload).
    let m1: ActionMsg = ActionMsg.Ping;
    var me1: u8[>..] = []; json::encode(me1, m1);
    var md_1: ActionMsg = ActionMsg.Ping;
    let ok_e1, _ = json::decode(me1[..], md_1);
    let m2: ActionMsg = ActionMsg.Transfer { to_id: 77, amount: 500 };
    var me2: u8[>..] = []; json::encode(me2, m2);
    var md_2: ActionMsg = ActionMsg.Ping;
    let ok_e2, _ = json::decode(me2[..], md_2);
    var e2_ok = false;
    match md_2 {
        .Transfer t => { e2_ok = t.to_id == 77 && t.amount == 500; },
        _ => {},
    };
    check(ok_e1 && ok_e2 && e2_ok, "3c-v: json enum unit + payload O(1) match round-trip");

    // 3d. SWAR `'-' -> '_'` + O(1) `match` CLI parser (>8 byte flag, --no-flag, literal no_* field, errors).
    let argv1: (const u8[:])[7] = [
        "--host=127.0.0.1", "--port", "9090", "--max-retry-count-limit", "12",
        "--no-keep-alive", "--no-color",
    ];
    var c1 = BenchCli {};
    let cerr1 = cli::parse_into(c1, argv1[..]);
    check(cerr1.len == 0 && c1.host[..] == "127.0.0.1" && c1.port == 9090 &&
          c1.max_retry_count_limit == 12 && !c1.keep_alive && c1.no_color && !c1.verbose,
          "3d-i: cli::parse SWAR '-'->'_' + >8B flag + --no-flag + literal no_*", cerr1[..]);

    let argv_bad1: (const u8[:])[1] = ["--no-port"];
    var cb1 = BenchCli {};
    let ce_b1 = cli::parse_into(cb1, argv_bad1[..]);
    let argv_bad2: (const u8[:])[1] = ["--unknown-flag-xyz"];
    var cb2 = BenchCli {};
    let ce_b2 = cli::parse_into(cb2, argv_bad2[..]);
    check(ce_b1.len > 0 && ce_b2.len > 0, "3d-ii: cli::parse rejects --no-<non-bool> & unknown flag");
}

fn test_subprograms(gbin: const u8[:], tmp_dir: const u8[:]) {
    // 1b + 4: `spec::p()` + `app::wire` 5-mode (`tla`) + `APP_TOPOLOGY` ("service") + auto `doc::verify()`.
    let f_1b = str(tmp_dir, "/t_1b_spec_app.goose");
    var s1b: u8[>..] = [];
    s1b.append("import std, spec, doc, app;\n");
    s1b.append("@spec::model(\"cnt\") struct CntModel { x: i64 = 0 }\n");
    s1b.append("@spec::invariant(\"Bound\") pure fn inv_b(s: const CntModel&) -> bool { return s.x >= 0 && s.x <= 3; }\n");
    s1b.append("@spec::sometimes(\"Top\") pure fn wit_t(s: const CntModel&) -> bool { return s.x == 3; }\n");
    s1b.append("@spec::action() fn act_inc(s: CntModel&) -> bool { if s.x >= 3 { return false; } s.x += 1; return true; }\n");
    s1b.append("@spec::action() fn act_stay(s: CntModel&) -> bool { return s.x == 3; }\n");
    s1b.append("fn helper_doc_ok() {}\n");
    s1b.append("#doc\"\"\"Uses @ref(helper_doc_ok).\"\"\"\n");
    s1b.append("var g_tla_ran: bool = false;\n");
    s1b.append("fn run_tla_hook() {\n");
    s1b.append("    var rep = spec::VerifyReport {};\n");
    s1b.append("    ::CntModel_verify(rep);\n");
    s1b.append("    assert(rep.ok && rep.states == 4);\n");
    s1b.append("    g_tla_ran = true;\n");
    s1b.append("}\n");
    s1b.append("#insert #run app::wire([spec::p(), app::Plugin { name: \"tla_h\", tla_call: \"run_tla_hook()\" }], \"tla\", \"service\");\n");
    s1b.append("fn main() {\n");
    s1b.append("    assert(APP_BUILD_MODE == \"tla\");\n");
    s1b.append("    assert(APP_TOPOLOGY == \"service\");\n");
    s1b.append("    app_start();\n");
    s1b.append("    assert(g_tla_ran);\n");
    s1b.append("    print(\"OK_1B\");\n");
    s1b.append("}\n");
    let _ = write_file(f_1b[..], s1b[..]);
    let rc1b, o1b = run_cmd([gbin[..], "run", f_1b[..]]);
    check(rc1b == 0 && find_bytes(o1b[..], "OK_1B") >= 0,
          "1b+4a: spec::p() + app::wire(tla, service) + auto doc::verify() PASS", o1b[..]);

    // 1b-neg: `spec::p()` auto-invokes `doc::verify()` and catches dead `@ref(no_such_fn)`!
    let f_1bn = str(tmp_dir, "/t_1b_doc_fail.goose");
    var s1bn: u8[>..] = [];
    s1bn.append("import std, spec, doc, app;\n");
    s1bn.append("@spec::model(\"m\") struct M { x: i64 = 0 }\n");
    s1bn.append("@spec::action() fn act_s(s: M&) -> bool { return true; }\n");
    s1bn.append("#doc\"\"\"Broken @ref(no_such_fn_42b).\"\"\"\n");
    s1bn.append("#insert #run app::wire([spec::p()], \"run\", \"fused\");\n");
    s1bn.append("fn main() {}\n");
    let _ = write_file(f_1bn[..], s1bn[..]);
    let rc1bn, o1bn = run_cmd([gbin[..], "check", f_1bn[..]]);
    check(rc1bn != 0, "1b-neg: spec::p() auto doc::verify() rejects dead @ref", o1bn[..]);

    // 4b-neg: invalid `APP_TOPOLOGY` rejected at compile time.
    let f_4bn = str(tmp_dir, "/t_4b_topo_fail.goose");
    var s4bn: u8[>..] = [];
    s4bn.append("import std, app;\n");
    s4bn.append("#insert #run app::wire([], \"run\", \"bogus_topo\");\n");
    s4bn.append("fn main() {}\n");
    let _ = write_file(f_4bn[..], s4bn[..]);
    let rc4bn, o4bn = run_cmd([gbin[..], "check", f_4bn[..]]);
    check(rc4bn != 0, "4b-neg: app::wire rejects invalid topology at comptime", o4bn[..]);

    // 2a: Authenticated 2-param `#web::post` + `#web::sse(shared_view = true, record = "PublicFeed")`
    //     + `web::p()` + `checks::audit_coverage()` + 401/200 + `X-Gfork-LSN` RYW!
    let f_2a = str(tmp_dir, "/t_2a_web_auth.goose");
    var s2a: u8[>..] = [];
    s2a.append("import std, app, checks, http, web_routes, oidc, gfork_records;\n");
    s2a.append("#insert #run app::wire([gfork_records::p(), web::p()], \"run\", \"fused\");\n");
    s2a.append("#check #run checks::audit_coverage();\n");
    s2a.append("#record\n");
    s2a.append("#policy(read = \"public\", write = \"owner\")\n");
    s2a.append("struct PublicFeed { #pk id: i64 = 0, msg: u8[>..] = [] }\n");
    s2a.append("var g_waited_lsn: u64 = 0;\n");
    s2a.append("var g_cur_lsn: u64 = 77;\n");
    s2a.append("fn web_ryw_wait_lsn(lsn: u64) { g_waited_lsn = lsn; }\n");
    s2a.append("fn web_current_lsn() -> u64 { return g_cur_lsn; }\n");
    s2a.append("trusted fn mk_test_viewer(sub_s: const u8[:], tid: u64, roles: u64) -> oidc::VerifiedViewer {\n");
    s2a.append("    var v = oidc::empty_viewer();\n");
    s2a.append("    for i in 0..sub_s.len { v.sub[i] = sub_s[i]; }\n");
    s2a.append("    v.sub_len = sub_s.len as! i32; v.tenant_id = tid; v.roles_mask = roles;\n");
    s2a.append("    return v;\n}\n");
    s2a.append("fn oidc_extract_viewer(ctx: web_rt::Ctx&) -> oidc::VerifiedViewer, bool {\n");
    s2a.append("    let ah = web_rt::auth_header(ctx);\n");
    s2a.append("    if ah == \"Bearer ok-tok\" { return mk_test_viewer(\"u1\", 7, 1), true; }\n");
    s2a.append("    return oidc::empty_viewer(), false;\n");
    s2a.append("}\n");
    s2a.append("#web::post(\"/orders\")\n");
    s2a.append("@audit\n");
    s2a.append("fn create_order(r: linear WebRes, v: oidc::VerifiedViewer) {\n");
    s2a.append("    let tid = oidc::viewer_tenant_id(v);\n");
    s2a.append("    web_rt::text(r, 200, str(\"created:\", tid)[..]);\n");
    s2a.append("}\n");
    s2a.append("#web::sse(\"/feed\", true, \"PublicFeed\")\n");
    s2a.append("fn feed_sse(r: linear WebRes) {\n");
    s2a.append("    web_rt::text(r, 200, \"feed\");\n");
    s2a.append("}\n");
    s2a.append("fn dispatch_raw(req: const u8[:]) -> u8[>..] {\n");
    s2a.append("    var ctx = web_rt::Ctx {};\n");
    s2a.append("    ctx.rbuf.append(req);\n");
    s2a.append("    var p = http::Req {};\n");
    s2a.append("    let n = http::parse_request(ctx.rbuf[..], p);\n");
    s2a.append("    assert(n > 0);\n");
    s2a.append("    ctx.m_off = p.method_off; ctx.m_len = p.method_len;\n");
    s2a.append("    ctx.p_off = p.path_off;   ctx.p_len = p.path_len;\n");
    s2a.append("    let ai = find_bytes(ctx.rbuf[..], \"Authorization: \");\n");
    s2a.append("    if ai >= 0 {\n");
    s2a.append("        let vs = ai + 15;\n");
    s2a.append("        var ve = vs;\n");
    s2a.append("        while ve < ctx.rbuf.len && ctx.rbuf[ve] != '\\r' && ctx.rbuf[ve] != '\\n' { ve += 1; }\n");
    s2a.append("        ctx.auth_off = vs; ctx.auth_len = ve - vs;\n");
    s2a.append("    }\n");
    s2a.append("    __web_dispatch(ctx);\n");
    s2a.append("    return copy(ctx.wbuf);\n");
    s2a.append("}\n");
    s2a.append("fn main() {\n");
    s2a.append("    let r401 = dispatch_raw(\"POST /orders HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n\");\n");
    s2a.append("    assert(find_bytes(r401[..], \"401 Unauthorized\") >= 0);\n");
    s2a.append("    let r200 = dispatch_raw(\"POST /orders HTTP/1.1\\r\\nHost: x\\r\\nAuthorization: Bearer ok-tok\\r\\nX-Gfork-LSN: 42\\r\\n\\r\\n\");\n");
    s2a.append("    assert(find_bytes(r200[..], \"200 OK\") >= 0);\n");
    s2a.append("    assert(find_bytes(r200[..], \"created:7\") >= 0);\n");
    s2a.append("    assert(find_bytes(r200[..], \"X-Gfork-LSN: 77\") >= 0);\n");
    s2a.append("    assert(g_waited_lsn == 42);\n");
    s2a.append("    let rfeed = dispatch_raw(\"GET /feed HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n\");\n");
    s2a.append("    assert(find_bytes(rfeed[..], \"200 OK\") >= 0 && find_bytes(rfeed[..], \"feed\") >= 0);\n");
    s2a.append("    print(\"OK_2A\");\n");
    s2a.append("}\n");
    let _ = write_file(f_2a[..], s2a[..]);
    let rc2a, o2a = run_cmd([gbin[..], "run", f_2a[..]]);
    check(rc2a == 0 && find_bytes(o2a[..], "OK_2A") >= 0,
          "2a: 2-param VerifiedViewer #web::post + RYW X-Gfork-LSN + shared_view + audit_coverage PASS", o2a[..]);

    // 2b-neg: non-@public route missing `oidc::VerifiedViewer` compile-fails `checks::audit_coverage()`.
    let f_2b = str(tmp_dir, "/t_2b_no_viewer.goose");
    var s2b: u8[>..] = [];
    s2b.append("import std, app, checks, http, web_routes;\n");
    s2b.append("#insert #run app::wire([web::p()], \"run\");\n");
    s2b.append("#check #run checks::audit_coverage();\n");
    s2b.append("#web::post(\"/orders\") @audit fn bad_order(r: linear WebRes) { web_rt::text(r, 200, \"x\"); }\n");
    s2b.append("fn main() {}\n");
    let _ = write_file(f_2b[..], s2b[..]);
    let rc2b, o2b = run_cmd([gbin[..], "check", f_2b[..]]);
    check(rc2b != 0 && find_bytes(o2b[..], "VerifiedViewer") >= 0,
          "2b-neg: non-@public route without VerifiedViewer compile-fails audit_coverage()", o2b[..]);

    // 2c-neg: mutating #web::post missing @audit compile-fails `checks::audit_coverage()`.
    let f_2c = str(tmp_dir, "/t_2c_no_audit.goose");
    var s2c: u8[>..] = [];
    s2c.append("import std, app, checks, http, web_routes, oidc;\n");
    s2c.append("#insert #run app::wire([web::p()], \"run\");\n");
    s2c.append("#check #run checks::audit_coverage();\n");
    s2c.append("fn oidc_extract_viewer(ctx: web_rt::Ctx&) -> oidc::VerifiedViewer, bool { return oidc::empty_viewer(), false; }\n");
    s2c.append("#web::post(\"/orders\") fn un_audited(r: linear WebRes, v: oidc::VerifiedViewer) { let _ = v; web_rt::text(r, 200, \"x\"); }\n");
    s2c.append("fn main() {}\n");
    let _ = write_file(f_2c[..], s2c[..]);
    let rc2c, o2c = run_cmd([gbin[..], "check", f_2c[..]]);
    check(rc2c != 0 && find_bytes(o2c[..], "@audit") >= 0,
          "2c-neg: mutating #web::post without @audit compile-fails audit_coverage()", o2c[..]);

    // 2d-neg: `shared_view = true` on `"owner"` `#policy` record compile-fails!
    let f_2d = str(tmp_dir, "/t_2d_shared_owner.goose");
    var s2d: u8[>..] = [];
    s2d.append("import std, app, http, web_routes, gfork_records;\n");
    s2d.append("#insert #run app::wire([gfork_records::p(), web::p()], \"run\");\n");
    s2d.append("#record\n");
    s2d.append("#policy(read = \"owner\", write = \"owner\")\n");
    s2d.append("struct SecretDoc { #pk id: i64 = 0 }\n");
    s2d.append("#web::sse(\"/leak\", true, \"SecretDoc\")\n");
    s2d.append("fn leak_sse(r: linear WebRes) { web_rt::text(r, 200, \"leak\"); }\n");
    s2d.append("fn main() {}\n");
    let _ = write_file(f_2d[..], s2d[..]);
    let rc2d, o2d = run_cmd([gbin[..], "check", f_2d[..]]);
    check(rc2d != 0, "2d-neg: shared_view=true on owner #policy record compile-fails", o2d[..]);

    // 2e-neg: `shared_view = true` route accepting `oidc::VerifiedViewer` compile-fails!
    let f_2e = str(tmp_dir, "/t_2e_shared_viewer.goose");
    var s2e: u8[>..] = [];
    s2e.append("import std, app, http, web_routes, oidc;\n");
    s2e.append("#insert #run app::wire([web::p()], \"run\");\n");
    s2e.append("fn oidc_extract_viewer(ctx: web_rt::Ctx&) -> oidc::VerifiedViewer, bool { return oidc::empty_viewer(), false; }\n");
    s2e.append("#web::sse(\"/bad\", true)\n");
    s2e.append("fn bad_sv(r: linear WebRes, v: oidc::VerifiedViewer) { let _ = v; web_rt::text(r, 200, \"x\"); }\n");
    s2e.append("fn main() {}\n");
    let _ = write_file(f_2e[..], s2e[..]);
    let rc2e, o2e = run_cmd([gbin[..], "check", f_2e[..]]);
    check(rc2e != 0, "2e-neg: shared_view=true route with VerifiedViewer compile-fails", o2e[..]);

    // 2g-neg: `shared_view = true` WITHOUT `@public` or backing `#policy` record MUST fail `audit_coverage()`!
    let f_2g = str(tmp_dir, "/t_2g_shared_bypass.goose");
    var s2g: u8[>..] = [];
    s2g.append("import std, app, checks, http, web_routes;\n");
    s2g.append("#insert #run app::wire([web::p()], \"run\");\n");
    s2g.append("#check #run checks::audit_coverage();\n");
    s2g.append("#web::sse(\"/private-dump\", true)\n");
    s2g.append("fn bypass_sv(r: linear WebRes) { web_rt::text(r, 200, \"leak\"); }\n");
    s2g.append("fn main() {}\n");
    let _ = write_file(f_2g[..], s2g[..]);
    let rc2g, o2g = run_cmd([gbin[..], "check", f_2g[..]]);
    check(rc2g != 0 && find_bytes(o2g[..], "audit_coverage: shared_view") >= 0,
          "2g-neg: shared_view=true without @public or viewer-independent #policy fails audit_coverage()", o2g[..]);

    // 2i-neg: duplicate parameterized `:param` routes rejected at comptime.
    let f_2i = str(tmp_dir, "/t_2i_dup_param.goose");
    var s2i: u8[>..] = [];
    s2i.append("import std, app, http, web_routes;\n");
    s2i.append("#insert #run app::wire([web::p()], \"run\");\n");
    s2i.append("#web::get(\"/u/:id\") fn u1(r: linear WebRes) { web_rt::text(r, 200, \"1\"); }\n");
    s2i.append("#web::get(\"/u/:slug\") fn u2(r: linear WebRes) { web_rt::text(r, 200, \"2\"); }\n");
    s2i.append("fn main() {}\n");
    let _ = write_file(f_2i[..], s2i[..]);
    let rc2i, o2i = run_cmd([gbin[..], "check", f_2i[..]]);
    check(rc2i != 0 && find_bytes(o2i[..], "duplicate parameterized route") >= 0,
          "2i-neg: duplicate :param route compile-fails cleanly", o2i[..]);

    // 1d: `spec::wire_models()` idempotency when BOTH `specs.linear_flow_spec` and `spec::p()` + `doc` are imported.
    let f_1d = str(tmp_dir, "/t_1d_spec_idem.goose");
    var s1d: u8[>..] = [];
    s1d.append("import std, spec, doc, app;\n");
    s1d.append("import specs.linear_flow_spec;\n");
    s1d.append("#insert #run app::wire([spec::p()], \"run\", \"fused\");\n");
    s1d.append("fn main() {\n");
    s1d.append("    var rep = spec::VerifyReport {};\n");
    s1d.append("    linear_flow_spec::verify_linear_flow_spec(rep);\n");
    s1d.append("    assert(rep.ok && rep.states == 50);\n");
    s1d.append("    print(\"OK_1D\");\n}\n");
    let _ = write_file(f_1d[..], s1d[..]);
    let rc1d, o1d = run_cmd([gbin[..], "run", f_1d[..]]);
    check(rc1d == 0 && find_bytes(o1d[..], "OK_1D") >= 0,
          "1d: spec::wire_models() idempotent with linear_flow_spec + spec::p() + doc", o1d[..]);

    // 2f: Comptime `.rodata` PtrHash router (>8 exact = 12 exact + >8 :param = 12 :param across depths & shared prefixes).
    let f_2f = str(tmp_dir, "/t_2f_ptrhash_router.goose");
    var s2f: u8[>..] = [];
    s2f.append("import std, app, http, web_routes;\n");
    s2f.append("#insert #run app::wire([web::p()], \"run\");\n");
    for i in 0..12 {
        format(s2f, "#web::get(\"/e", i, "/item\") fn ex_", i, "(r: linear WebRes) { web_rt::text(r, 200, \"EX_", i, "\"); }\n");
    }
    for i in 0..10 {
        format(s2f, "#web::get(\"/p", i, "/:id\") fn pr_", i, "(r: linear WebRes) { let p = web_rt::param(r); web_rt::text(r, 200, str(\"PR_", i, ":\", p)[..]); }\n");
    }
    s2f.append("#web::get(\"/api/v1/users/:id/posts\") fn pr_deep1(r: linear WebRes) { let p = web_rt::param(r); web_rt::text(r, 200, str(\"DEEP1:\", p)[..]); }\n");
    s2f.append("#web::get(\"/api/v1/users/:id/profile\") fn pr_deep2(r: linear WebRes) { let p = web_rt::param(r); web_rt::text(r, 200, str(\"DEEP2:\", p)[..]); }\n");
    s2f.append("fn disp(meth: const u8[:], path: const u8[:]) -> u8[>..] {\n");
    s2f.append("    var ctx = web_rt::Ctx {};\n");
    s2f.append("    format(ctx.rbuf, meth, \" \", path, \" HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n\");\n");
    s2f.append("    var p = http::Req {};\n    let n = http::parse_request(ctx.rbuf[..], p); assert(n > 0);\n");
    s2f.append("    ctx.m_off = p.method_off; ctx.m_len = p.method_len;\n");
    s2f.append("    ctx.p_off = p.path_off;   ctx.p_len = p.path_len;\n");
    s2f.append("    __web_dispatch(ctx);\n    return copy(ctx.wbuf);\n}\n");
    s2f.append("fn main() {\n");
    s2f.append("    assert(__WEB_EX_PILOTS.len >= 4 && __WEB_PR_PILOTS.len >= 4);\n");
    for i in 0..12 {
        format(s2f, "    assert(find_bytes(disp(\"GET\", \"/e", i, "/item\")[..], \"EX_", i, "\") >= 0);\n");
    }
    for i in 0..10 {
        format(s2f, "    assert(find_bytes(disp(\"GET\", \"/p", i, "/k", i, "\")[..], \"PR_", i, ":k", i, "\") >= 0);\n");
    }
    s2f.append("    assert(find_bytes(disp(\"GET\", \"/api/v1/users/u9/posts\")[..], \"DEEP1:u9\") >= 0);\n");
    s2f.append("    assert(find_bytes(disp(\"GET\", \"/api/v1/users/u9/profile\")[..], \"DEEP2:u9\") >= 0);\n");
    s2f.append("    assert(find_bytes(disp(\"GET\", \"/nope/404\")[..], \"404\") >= 0);\n");
    s2f.append("    assert(find_bytes(disp(\"POST\", \"/e0/item\")[..], \"404\") >= 0);\n");
    s2f.append("    print(\"OK_2F\");\n}\n");
    let _ = write_file(f_2f[..], s2f[..]);
    let rc2f, o2f = run_cmd([gbin[..], "run", f_2f[..]]);
    check(rc2f == 0 && find_bytes(o2f[..], "OK_2F") >= 0,
          "2f: 2-tier PtrHash router (>8 exact + >8 :param multi-depth/shared-prefix) PASS", o2f[..]);

    // 3a + 3b: Zero-coupling `VerifiedViewer` `#policy` + Z3 scalar-projection non-interference
    //          AND auto `#query` `TABLE_ID` consumption!
    let f_3ab = str(tmp_dir, "/t_3ab_policy_query.goose");
    var s3ab: u8[>..] = [];
    s3ab.append("import std, app, sim, storage_sim, oidc, gfork_core, gfork_records, gfork_query;\n");
    s3ab.append("#record\n");
    s3ab.append("#policy(read = \"tenant\", write = \"tenant\")\n");
    s3ab.append("struct TenantItem { #pk id: i64 = 0, price: i64 = 0 }\n");
    s3ab.append("#query(tables = \"TenantItem\", fields = \"price\", key_eq = \"lot/1\")\n");
    s3ab.append("pure fn read_item_price(p: i64) -> i64 { return p; }\n");
    s3ab.append("#insert #run app::wire([gfork_records::p(), gfork_query::p()], \"run\", \"fused\");\n");
    s3ab.append("trusted fn mk_v(sub_s: const u8[:], tid: u64, roles: u64) -> oidc::VerifiedViewer {\n");
    s3ab.append("    var v = oidc::empty_viewer();\n");
    s3ab.append("    for i in 0..sub_s.len { v.sub[i] = sub_s[i]; }\n");
    s3ab.append("    v.sub_len = sub_s.len as! i32; v.tenant_id = tid; v.roles_mask = roles;\n");
    s3ab.append("    return v;\n}\n");
    s3ab.append("fn main() {\n");
    s3ab.append("    let empty_v = oidc::empty_viewer();\n");
    s3ab.append("    let nosub_v = mk_v(\"\", 7, 1);\n");
    s3ab.append("    let t7_user = mk_v(\"alice\", 7, 4);\n");
    s3ab.append("    let t9_user = mk_v(\"bob\", 9, 4);\n");
    s3ab.append("    let admin_v = mk_v(\"root\", 0, 1);\n");
    s3ab.append("    assert(!TenantItem_can_read(7, empty_v));\n");
    s3ab.append("    assert(!TenantItem_can_read(0, empty_v));\n");
    s3ab.append("    assert(!TenantItem_can_read(7, nosub_v));\n");
    s3ab.append("    assert(!TenantItem_can_write(7, nosub_v));\n");
    s3ab.append("    assert(!__z3_policy_TenantItem_viewer_read_noninterference(7, 0, 7, 0, 1));\n");
    s3ab.append("    assert(!__z3_policy_TenantItem_viewer_write_noninterference(7, 0, 7, 0, 1));\n");
    s3ab.append("    assert(TenantItem_can_read(7, t7_user));\n");
    s3ab.append("    assert(!TenantItem_can_read(7, t9_user));\n");
    s3ab.append("    assert(TenantItem_can_write(7, t7_user));\n");
    s3ab.append("    assert(!TenantItem_can_write(7, t9_user));\n");
    s3ab.append("    assert(TenantItem_can_read(7, admin_v));\n");
    s3ab.append("    assert(TenantItem_can_write(7, admin_v));\n");
    s3ab.append("    assert(TenantItem_can_read(7, 7, false));\n");
    s3ab.append("    assert(!TenantItem_can_read(7, 9, false));\n");
    s3ab.append("    assert(read_item_price_READ_SET.primary_tid == TenantItem_TABLE_ID);\n");
    s3ab.append("    assert(read_item_price_READ_SET.table_mask == ((1 as u64) << TenantItem_TABLE_ID));\n");
    s3ab.append("    assert(read_item_price_READ_SET.key_filter == gfork_core::key_hash64(TenantItem_TABLE_ID, \"lot/1\"));\n");
    s3ab.append("    var s = sim::Sim {}; sim::init_seed(s, 42, 10000);\n");
    s3ab.append("    var dev = storage_sim::SimBlockDev { .. };\n");
    s3ab.append("    var core = gfork_core::GforkCore { .. };\n");
    s3ab.append("    assert(gfork_core::open_sim(core, dev, s));\n");
    s3ab.append("    var qsub = read_item_price_subscribe();\n");
    s3ab.append("    var out_lsn: u64 = 0;\n");
    s3ab.append("    assert(read_item_price_poll(core, qsub, out_lsn) == gfork_query::PollStatus.NoChange);\n");
    s3ab.append("    let _ = gfork_core::enqueue_put(core, 0, TenantItem_TABLE_ID, \"lot/1\", \"100\", 1);\n");
    s3ab.append("    let cr = gfork_core::commit_batch(core, dev, s);\n");
    s3ab.append("    assert(cr.ok && cr.last_lsn > 0);\n");
    s3ab.append("    assert(read_item_price_poll(core, qsub, out_lsn) == gfork_query::PollStatus.Dirty);\n");
    s3ab.append("    assert(out_lsn == cr.last_lsn);\n");
    s3ab.append("    print(\"OK_3AB\");\n");
    s3ab.append("}\n");
    let _ = write_file(f_3ab[..], s3ab[..]);
    let rc3ab, o3ab = run_cmd([gbin[..], "run", f_3ab[..]]);
    check(rc3ab == 0 && find_bytes(o3ab[..], "OK_3AB") >= 0,
          "3a+3b: Z3 scalar-projected VerifiedViewer #policy + auto #query TABLE_ID PASS", o3ab[..]);
    // Pure Z3 --verdict isolation test: proves BOTH VerifiedViewer scalar-projection non-interference contracts (2/2)!
    let f_3az = str(tmp_dir, "/t_3az_policy_z3.goose");
    var s3az: u8[>..] = [];
    s3az.append("import std, app, oidc, gfork_records;\n");
    s3az.append("#record\n");
    s3az.append("#policy(read = \"tenant\", write = \"tenant\")\n");
    s3az.append("struct TenantZ3 { #pk id: i64 = 0 }\n");
    s3az.append("#insert #run app::wire([gfork_records::p()], \"run\", \"fused\");\n");
    s3az.append("fn main() {\n");
    s3az.append("    let r = __z3_policy_TenantZ3_viewer_read_noninterference(7, 0, 7, 0, 1);\n");
    s3az.append("    let w = __z3_policy_TenantZ3_viewer_write_noninterference(7, 0, 7, 0, 1);\n");
    s3az.append("    if r || w { print(\"FAIL\"); }\n");
    s3az.append("}\n");
    let _ = write_file(f_3az[..], s3az[..]);
    let rc3z, o3z = run_cmd([gbin[..], "check", "--verdict", f_3az[..]]);
    check(rc3z == 0 && find_bytes(o3z[..], "verdict: PASS") >= 0 && find_bytes(o3z[..], "2/2 proved") >= 0,
          "3a-z3: goose check --verdict proves 2/2 VerifiedViewer scalar-projection non-interference", o3z[..]);
}

fn main() {
    let gbin = find_goose_bin();
    let tmp_dir = str(temp_dir(), "/goose_p42b_", pid());
    let _ = make_dir(tmp_dir[..]);

    test_seam1_linear_flow_and_doc_cas(tmp_dir[..]);
    test_seam3_json_and_cli();
    test_subprograms(gbin[..], tmp_dir[..]);

    print("\nphase42b_dx_verify summary: ", g_pass, "/", g_pass + g_fail, " passed");
    if g_fail > 0 { exit(1); }
}
