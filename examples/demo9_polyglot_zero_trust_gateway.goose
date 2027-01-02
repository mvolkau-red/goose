// Stage 53C (`53C-FUSED-EXAMPLES`): Demo #9 — "Polyglot Zero-Trust Gateway"
// Fuses 11 Gfork tools + Wave 2 #7b break-glass `@spec::scenario`:
//   1. `gfork_bridge.arrow_c`: zero-copy Arrow C Data Interface export/release (0 live leaks!)
//   2. `gfork_bridge.pgwire`: SCRAM-SHA-256 PBKDF2 wire auth primitive & PgConfig hygiene
//   3. `gfork_bridge.formal_oracle`: live linearizability check (PASS trace + planted-bug negative control!)
//   4. `oidc`: Ed25519 JWKS cache + DPoP replay shield + BFF `<1 ms` BCL session revocation
//   5. Wave 2 #7b `@spec::scenario("zero_trust_break_glass")`: `oidc::DelegatedViewer` monotonic attenuation
//      (2-hop ASI02/ASI03) + `linear oidc::DualApproval` / `linear ApprovalCap` (rejects self-approval!)
//   6. `cap`: single-mint `cap::root()` -> sandboxed `cap::Fs` + allowlisted `cap::Net` + `Clock` + `Rng`
//   7. `secret`: `KeyRing` AEAD `envelope_seal`/`envelope_open` + `linear SecretBytes` + SSRF IP/URL guard
//   8. `web_rt` + `ws`: WebSocket upgrade/mask/frame/assembler + Prometheus worker metrics
//   9. `html` + `template`: auto-safe URL & XSS escaping (`javascript:` -> `#`)
//  10. `gfork_sm` + `gfork_sm.web`: `#sm::machine GatewaySession` + `/_ops` JSON/HTML + SSE state event
import std, os, fs, sim, time, gfork_core, gfork_kv, spec, app, comptime, json, html, template, ws, web_rt, oidc, cap, secret, tls_crypto, storage_sim, gfork_columns, elle, linearize, gfork_sm, gfork_sm.web;
import arrow_c from "../packages/gfork_bridge";
import arrow_c.pgwire;

#insert #run app::wire([sm::p(), sm_web::p(), spec::p()], BUILD_MODE, "fused");

enum GwPhase { Init, Active, Revoked }
enum GwCmd { Activate { tenant: i64 }, Revoke }
struct GwOut { accepted: bool = false, next_phase: GwPhase = GwPhase.Init, next_tenant: i64 = 0 }

#sm::machine
struct GatewaySession {
    #pk id:        i64     = 1,
        phase:     GwPhase = GwPhase.Init,
        tenant_id: i64     = 0,
    #secret token_tag: i64 = 777,
}

pure fn decide(s: const GatewaySession&, cmd: GwCmd) -> GwOut {
    match cmd {
        .Activate a => {
            if s.phase != GwPhase.Init || a.tenant <= 0 {
                return GwOut { next_phase: s.phase, next_tenant: s.tenant_id, .. };
            }
            return GwOut { accepted: true, next_phase: GwPhase.Active, next_tenant: a.tenant };
        },
        .Revoke => {
            if s.phase == GwPhase.Revoked {
                return GwOut { next_phase: s.phase, next_tenant: s.tenant_id, .. };
            }
            return GwOut { accepted: true, next_phase: GwPhase.Revoked, next_tenant: s.tenant_id };
        },
    }
}

pure fn evolve(s: GatewaySession, o: GwOut) -> GatewaySession {
    if !o.accepted { return s; }
    return GatewaySession { id: s.id, phase: o.next_phase, tenant_id: o.next_tenant, token_tag: s.token_tag };
}

// Wave 2 #7b: Dormant `oidc::DualApproval` + `oidc::DelegatedViewer` in a break-glass `@spec::scenario`!
@spec::scenario("zero_trust_break_glass", "sim", 4)
fn scen_zero_trust_break_glass(ctx: spec::ScenarioCtx&) {
    let now = time::wall_from_sec(1735000000 + ((ctx.seed % 100) as! i64));
    let exp = time::wall_from_sec(1735003600);
    let role_read: u64 = 1;
    let role_write: u64 = 2;
    let role_admin: u64 = 4;
    let all_roles: u64 = role_read | role_write | role_admin;

    let req_v, ok_req = oidc::viewer_from_mtls_spiffe("spiffe://acme.prod/ns/ops/sa/alice", "acme.prod", all_roles, exp);
    let app_a, ok_a = oidc::viewer_from_mtls_spiffe("spiffe://acme.prod/ns/sec/sa/bob", "acme.prod", role_admin, exp);
    let app_b, ok_b = oidc::viewer_from_mtls_spiffe("spiffe://acme.prod/ns/sre/sa/carol", "acme.prod", role_admin, exp);
    let bad_td, ok_bad_td = oidc::viewer_from_mtls_spiffe("spiffe://evil.ext/ns/ops/sa/mallory", "acme.prod", all_roles, exp);
    let _ = bad_td;
    spec::scenario_given(ctx, "gateway", "spiffe_mtls_identities");

    // 1. Monotonic `DelegatedViewer` attenuation across 2 hops (OWASP ASI02/ASI03):
    //    root (read|write|admin) -> hop1 (read|write) -> hop2 (read only); privilege escalation denied!
    let d1, ok_d1 = oidc::delegate_viewer(req_v, "agent:planner", role_read | role_write, 2, now, 300);
    let d2, ok_d2 = oidc::delegate_further(d1, "agent:executor", role_read, 1, now, 120);
    // Attempting to widen roles back to `role_admin` is monotonically clipped/attenuated to parent's subset!
    let d3, ok_d3 = oidc::delegate_further(d2, "agent:tool", role_read | role_admin, 3, now, 60);
    let atten_ok = ok_req && ok_a && ok_b && !ok_bad_td && ok_d1 && ok_d2 && ok_d3 &&
                   oidc::delegated_hop_depth(d1) == 1 && oidc::delegated_hop_depth(d2) == 2 &&
                   oidc::delegated_roles_mask(d2) == role_read &&
                   (oidc::delegated_roles_mask(d3) & role_admin) == 0;
    let _ = spec::scenario_always(ctx, "delegated_viewer_monotonic", atten_ok);

    // 2. Break-glass `linear oidc::DualApproval` + `linear ApprovalCap`:
    spec::scenario_when(ctx, "alice", "gateway", "request_dual_approval_break_glass");
    let action_id: u64 = 42 + (ctx.seed % 3);
    // Negative control: self-approval (requester == approver_a) MUST be rejected!
    let self_app, ok_self = oidc::mint_dual_approval_viewers(req_v, req_v, app_b, action_id, now, 300);
    oidc::revoke_dual_approval(self_app);
    // Positive path: 3 distinct SPIFFE identities -> mint -> grant -> consume exact action!
    let good_app, ok_good = oidc::mint_dual_approval_viewers(req_v, app_a, app_b, action_id, now, 300);
    let bg_cap, ok_grant = oidc::grant_break_glass(good_app, action_id, now);
    let ok_exec = oidc::consume_break_glass(bg_cap, action_id, now);
    // Wrong action fails closed on a separate grant:
    let good_app2, ok_good2 = oidc::mint_dual_approval_viewers(req_v, app_a, app_b, action_id, now, 300);
    let bg_cap2, ok_grant2 = oidc::grant_break_glass(good_app2, action_id, now);
    let bad_exec = oidc::consume_break_glass(bg_cap2, action_id + 1, now);
    let _ = spec::scenario_always(ctx, "dual_approval_distinct_and_scoped", !ok_self && ok_good && ok_grant && ok_exec && ok_good2 && ok_grant2 && !bad_exec);
    spec::scenario_sometimes(ctx, "alternate_action_id", action_id == 44);
}

struct GwOracleOp { kind: i64 = 0, key: i64 = 0, val: i64 = 0 }
pure fn gw_oracle_step(s: i64, op: GwOracleOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: op.val }; }
    return linearize::StepRes<i64, i64> { next: s, res: s, read_only: true };
}
pure fn gw_oracle_eq(a: i64, b: i64) -> bool = a == b;
pure fn gw_oracle_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn gw_oracle_key(op: GwOracleOp) -> i64 = op.key;

fn verify_arrow_pgwire_oracle() {
    // 1. Arrow C Data Interface zero-copy export & balanced release (`live_exports() == 0`)
    let z128: u8[128] = [0; 128];
    let s_raw = arrow_c::bytes_to_shared_page(z128[..]);
    let a_raw = arrow_c::bytes_to_shared_page(z128[..]);
    assert(s_raw != 0 && a_raw != 0);
    defer {
        shared_page_release_raw(s_raw);
        shared_page_release_raw(a_raw);
    }
    let sptr = shared_page_ptr_raw(s_raw);
    let aptr = shared_page_ptr_raw(a_raw);
    let vals: i64[4] = [10, 20, 30, 40];
    assert(arrow_c::export_i64_slice(sptr, aptr, "latency_us", vals[..]));
    arrow_c::release_array_raw(aptr);
    arrow_c::release_schema_raw(sptr);
    var tbl = gfork_columns::Table {};
    let uvals: u32[3] = [1, 2, 3];
    assert(gfork_columns::append_col_u32(tbl, "tenant_id", uvals[..]));
    assert(arrow_c::export_table_col(tbl, 0, sptr, aptr));
    arrow_c::release_array_raw(aptr);
    arrow_c::release_schema_raw(sptr);
    assert(arrow_c::live_exports() == 0);

    // 2. PgWire SCRAM-SHA-256 PBKDF2-HMAC-SHA256 RFC 6070 exact vector check + PgConfig hygiene
    let dk1 = pgwire::pbkdf2_hmac_sha256_32("password", "salt", 1);
    let dk2 = pgwire::pbkdf2_hmac_sha256_32("password", "salt", 2);
    assert(dk1[0] == 0x12 && dk1[1] == 0x0f && dk1[2] == 0xb6 && dk1[3] == 0xcf && dk1[31] == 0x7b);
    assert(dk2[0] == 0xae && dk2[1] == 0x4d && dk2[2] == 0x0c && dk2[3] == 0x95 && dk2[31] == 0x43);
    let pgcfg = pgwire::PgConfig { allow_cleartext: false, .. };
    assert(!pgcfg.allow_cleartext);

    // 3. Formal Oracle (`linearize` + `elle`): live linearizability + transactional DSG check (+ planted stale-read bug!)
    var h_ok = linearize::History<GwOracleOp, i64> {};
    linearize::record(h_ok, 1, 1, 3, GwOracleOp { kind: 0, key: 1, val: 7 }, 7);
    linearize::record(h_ok, 2, 5, 8, GwOracleOp { kind: 1, key: 1, val: 0 }, 7);
    let r_ok = linearize::check_partitioned(h_ok, 0, 4096, gw_oracle_step, gw_oracle_eq, gw_oracle_hash, gw_oracle_eq, gw_oracle_key);
    assert(r_ok.linearizable);
    // Planted bug: read AFTER write finishes still returns stale value 0 -> MUST fail!
    var h_bad = linearize::History<GwOracleOp, i64> {};
    linearize::record(h_bad, 1, 1, 3, GwOracleOp { kind: 0, key: 1, val: 7 }, 7);
    linearize::record(h_bad, 2, 5, 8, GwOracleOp { kind: 1, key: 1, val: 0 }, 0);
    let r_bad = linearize::check_partitioned(h_bad, 0, 4096, gw_oracle_step, gw_oracle_eq, gw_oracle_hash, gw_oracle_eq, gw_oracle_key);
    assert(!r_bad.linearizable);
    var eh = elle::ElleHistory {};
    let tx1 = elle::tx_begin(eh, 1, 1, 3, elle::TxStatus.Committed);
    elle::tx_write_reg(eh, tx1, 1, 7);
    let tx2 = elle::tx_begin(eh, 2, 5, 8, elle::TxStatus.Committed);
    elle::tx_read_reg(eh, tx2, 1, 7);
    elle::record_durable_value(eh, 1, 7);
    var erep = elle::ElleReport {};
    elle::check(eh, erep);
    assert(erep.anomalies == 0);
}

fn verify_oidc_cap_secret_ws_html_sm() {
    // 4. Real-crypto `oidc::TestIdp` JWKS + DPoP-bound token & replay shield + BFF `<1 ms` BCL session revoke
    var tidp = oidc::TestIdp {};
    assert(oidc::test_idp_new(tidp, "https://idp.acme.example", "gw-k1"));
    defer oidc::test_idp_zeroize(tidp);
    var jwks_c = oidc::jwks_cache_new();
    assert(oidc::jwks_publish(jwks_c, tidp.jwks) >= 1);
    var dpop_c = oidc::dpop_replay_new();
    var jkt: u8[>..] = [];
    let now_w = time::wall_from_sec(1735000000);
    let now_m = time::MonoNs { ns: 1000 * time::NS_PER_MS };
    assert(!oidc::verify_dpop_proof("not.a.jwt", "POST", "https://gw.example/api", "tok", oidc::ALG_FAPI20_MASK, now_w, now_m, 60, dpop_c, jkt));
    var at_jwt: u8[>..] = []; var dp_jwt: u8[>..] = [];
    assert(oidc::test_idp_mint_dpop_pair(tidp, "gw-user", "gw-api", "POST", "https://gw.example/api", now_w.sec, at_jwt, dp_jwt));
    var dp_claims = oidc::OidcClaims {};
    assert(oidc::verify_dpop_bound_access_token(at_jwt[..], dp_jwt[..], tidp.jwks, "https://idp.acme.example", "gw-api",
                                                "POST", "https://gw.example/api", oidc::IdpAdapter.StandardOidc, oidc::ALG_FAPI20_MASK,
                                                now_w, now_m, 60, 300, dpop_c, dp_claims));
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {}; var s = sim::Sim {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { ordered: true, .. }));
    var sid_tok: u8[>..] = []; var fam_tok: u8[>..] = [];
    let cl = oidc::OidcClaims { iss: "https://idp.acme.example", sub: "gw-user", sid: "gw-sid-1", org_id: "acme", exp: time::wall_from_sec(1735003600), iat: now_w, has_exp: true, has_iat: true, .. };
    let _, ok_m = oidc::bff_mint_session(kv, core, dev, s, cl, "rt-gw", now_w, 3600, sid_tok, fam_tok);
    assert(ok_m && oidc::revoke_by_idp_sid(kv, core, dev, s, "gw-sid-1"));
    let _, alive = oidc::bff_verify_session(kv, core, dev, s, sid_tok[..], now_w);
    assert(!alive);

    // 5. `cap` sandboxed Fs/Net/Clock/Rng + `secret` KeyRing AEAD + linear SecretBytes + SSRF guard
    let rcap = cap::root();
    var td: u8[>..] = []; assert(temp_dir(td));
    let sdir = fs::join(td[..], str("gfork_demo9_", pid(), "_", time_ns())[..]);
    assert(fs::make_dirs(sdir[..]));
    defer { let _ = fs::remove_tree(sdir[..]); }
    var fs_cap = cap::Fs {};
    cap::sub_fs(rcap, sdir[..], true, fs_cap);
    assert(cap::fs_write_file(fs_cap, "policy.txt", "zero-trust"));
    var rbuf: u8[>..] = [];
    assert(cap::fs_read_file(fs_cap, "policy.txt", rbuf) && rbuf[..] == "zero-trust");
    assert(!cap::fs_read_file(fs_cap, "../escape.txt", rbuf)); // traversal blocked!
    var net_cap = cap::Net {};
    cap::sub_net(rcap, "127.0.0.1", net_cap);
    assert(cap::net_check(net_cap, "127.0.0.1", 443) && !cap::net_check(net_cap, "evil.example", 443));
    var clk = cap::sub_clock(rcap, true);
    cap::clock_advance_ms(clk, 250);
    assert(cap::clock_now_ms(clk) == 250);
    var rng = cap::sub_rng(rcap, 999);
    assert(cap::rng_u64(rng) != 0);

    var kr = secret::keyring_new();
    defer secret::keyring_zeroize(kr);
    let k32: u8[32] = [0x3C; 32];
    assert(secret::keyring_add(kr, 1, k32[..], true));
    var sealed_env: u8[>..] = []; var opened_env: u8[>..] = [];
    defer secure_zero(opened_env[..]);
    assert(secret::envelope_seal(kr, "gw:aad", "top-secret-payload", sealed_env));
    let kid_out, ok_open = secret::envelope_open(kr, "gw:aad", sealed_env[..], opened_env);
    assert(ok_open && kid_out == 1 && opened_env[..] == "top-secret-payload");
    let sb1, ok_sb1 = secret::from_bytes("token-alpha");
    let sb2, ok_sb2 = secret::from_bytes("token-alpha");
    assert(ok_sb1 && ok_sb2 && secret::eq(sb1, sb2));
    secret::zeroize(sb1); secret::zeroize(sb2);
    let _, ok_ssrf_bad = secret::parse_safe_external_url("http://169.254.169.254/latest/meta-data");
    let safe_u, ok_ssrf_ok = secret::parse_safe_external_url("https://api.acme.example/v1");
    assert(!ok_ssrf_bad && ok_ssrf_ok && secret::url_host(safe_u) == "api.acme.example" && !secret::validate_resolved_ip("169.254.169.254"));

    // 6. WebSocket upgrade + masked frame + MsgAssembler + `web_rt` metrics + `html`/`template` XSS shield
    var up_req: u8[>..] = [];
    assert(ws::build_client_upgrade("127.0.0.1:8443", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", up_req));
    var acc_k: u8[>..] = [];
    ws::accept_key("dGhlIHNhbXBsZSBub25jZQ==", acc_k);
    assert(acc_k[..] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    var fr_wire: u8[>..] = [];
    let m4: u8[4] = [0x12, 0x34, 0x56, 0x78];
    ws::write_frame(fr_wire, ws::OP_TEXT, "hello-gw", true, true, m4);
    let fr, n_fr = ws::parse_frame(fr_wire[..]);
    assert(n_fr == fr_wire.len && fr.masked && fr.pay_len == 8);
    var pay: u8[>..] = []; pay.append(fr_wire[fr.pay_off..fr.pay_off + fr.pay_len]);
    ws::mask_payload(pay[..], fr.mask);
    var assem = ws::MsgAssembler {}; var op_out: u8 = 0; var msg_out: u8[>..] = [];
    assert(ws::assembler_feed(assem, fr, pay[..], op_out, msg_out) == ws::MSG_DATA && msg_out[..] == "hello-gw");

    var wm = web_rt::WorkerMetrics { wid: 0, .. };
    web_rt::record_metrics_status(wm, 200);
    var wm_snap: u8[>..] = []; web_rt::encode_metrics_snapshot(wm, wm_snap);
    assert(wm_snap.len > 0 && wm.req_2xx == 1);

    let bad_u = "javascript:alert(1)";
    let user_xss = "<script>evil()</script>";
    var w: u8[>..] = [];
    #html"""<a href="${bad_u}">${user_xss}</a>""";
    assert(find_bytes(w[..], "javascript:") < 0 && find_bytes(w[..], "&lt;script&gt;") >= 0);
    assert(html::safe_url("javascript:alert(1)") == "#");

    // 7. `#sm::machine GatewaySession` + `gfork_sm.web` `/_ops` JSON/HTML + SSE state event (`#secret` redacted!)
    var gs = GatewaySession {};
    let o1 = GatewaySession_exec_activate(gs, GwCmd.Activate { tenant: 42 });
    assert(o1.accepted);
    gs = evolve(gs, o1);
    var ops_j: u8[>..] = []; var ops_h: u8[>..] = []; var sse_ev: u8[>..] = [];
    GatewaySession_ops_json(gs, 7, 0, ops_j);
    GatewaySession_ops_html(gs, 7, 0, ops_h);
    sm_web::format_sse_state_event(7, "gw_state", ops_j[..], sse_ev);
    assert(find_bytes(ops_j[..], "\"tenant_id\":42") >= 0 && find_bytes(ops_j[..], "777") < 0);
    assert(find_bytes(ops_h[..], "/_ops/gateway_session") >= 0 && find_bytes(ops_h[..], "mermaid") >= 0 && find_bytes(sse_ev[..], "event: gw_state") >= 0);
}

fn main() {
    verify_arrow_pgwire_oracle();
    verify_oidc_cap_secret_ws_html_sm();
    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    print("PASS: demo9_polyglot_zero_trust_gateway (ArrowC + PgWire + FormalOracle + OIDC/DPoP/BCL + DualApproval + DelegatedViewer + Cap + KeyRing + WS + HTML + SM/_ops)");
}
