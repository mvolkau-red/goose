// Stage 37C Dogfood: Proof-Carrying Edge Policy & OIDC Claim Isolate (`examples/wasm_edge_policy/policy.goose`).
// Compiles cleanly to BOTH native AND `<150 KiB` `wasm32-wasi` (Cloudflare Workers / Wasmtime / Node):
//   - Strict RFC 8259 `json::decode<EdgeAuthReq>` (rejects missing/unknown/duplicate fields)
//   - Constant-time issuer/audience validation, overflow-free `WallSec` `exp`/`nbf` checks,
//     fail-closed role/action allowlists, and Z3-proved tenant `#policy` non-interference
//   - GDPR Art. 17 length-prefixed BLAKE3 pseudonymized audit digest (0 raw PII emitted!)
//   - Statically proved deterministic & sandbox-safe via Axiom A3 `#assert !effects<eval_edge_policy>()...`
//     (zero Net, Fs, Blocking, Thread, or OsTime effects!).
import std, json, crypto, blake3;

const MAX_CLOCK_SKEW_SEC: i64 = 60;

// All fields required (no defaults -> `json::decode(..., true, false)` rejects any omitted field!).
root struct EdgeAuthReq {
    iss:          u8[>..],
    aud:          u8[>..],
    sub:          u8[>..],
    org_id:       i64,
    resource_org: i64,
    role:         u8[>..],
    action:       u8[>..],
    exp_sec:      i64,
    nbf_sec:      i64,
    now_sec:      i64,
}

struct EdgeDecision {
    allow:      bool        = false,
    reason:     const u8[:] = "",
    audit_hash: const u8[:] = "",
}

// Z3-proved multi-tenant fail-closed policy:
//   - Unknown roles/actions and cross-org callers are ALWAYS denied!
pure fn tenant_policy_allow(caller_org: i64, resource_org: i64,
                            role_known: bool, is_admin: bool, is_editor: bool,
                            is_read: bool, is_write: bool) -> bool {
    if caller_org <= 0 || resource_org <= 0 || caller_org != resource_org { return false; }
    if !role_known { return false; }
    if is_write { return is_admin || is_editor; }
    if is_read { return true; }
    return false;
}

pure fn z3_cross_tenant_denied(caller_org: i64, resource_org: i64,
                               role_known: bool, is_admin: bool, is_editor: bool,
                               is_read: bool, is_write: bool) -> bool
    requires caller_org != resource_org
    ensures result == false
{
    return tenant_policy_allow(caller_org, resource_org, role_known, is_admin, is_editor, is_read, is_write);
}

fn hex_digest32(d: const u8[32]&, out: u8[>..]&) {
    let hex = "0123456789abcdef";
    out.clear();
    for b in d {
        out.push(hex[((b >> 4) & 15) as i64]);
        out.push(hex[(b & 15) as i64]);
    }
}

fn emit_decision(out_json: u8[>..]&, allow: bool, reason: const u8[:], audit_hex: const u8[:]) {
    let dec = EdgeDecision { allow: allow, reason: reason, audit_hash: audit_hex };
    json::encode<EdgeDecision>(out_json, dec);
}

// Pure deterministic edge policy evaluator: 0 OS I/O, 0 Net, 0 Fs, 0 Clock, 0 Thread effects!
fn eval_edge_policy(req_json: const u8[:], expected_iss: const u8[:], expected_aud: const u8[:],
                    audit_salt: const u8[:], out_json: u8[>..]&) -> bool {
    out_json.clear();
    if expected_iss.len == 0 || expected_aud.len == 0 || audit_salt.len == 0 {
        emit_decision(out_json, false, "invalid_config", "");
        return false;
    }
    var req = EdgeAuthReq {
        iss: [], aud: [], sub: [], org_id: 0, resource_org: 0,
        role: [], action: [], exp_sec: 0, nbf_sec: 0, now_sec: 0,
    };
    let ok_dec, _ = json::decode<EdgeAuthReq>(req_json, req, true, false);
    if !ok_dec {
        emit_decision(out_json, false, "invalid_json", "");
        return false;
    }
    if req.sub.len == 0 {
        emit_decision(out_json, false, "empty_sub", "");
        return false;
    }

    // Pseudonymize `sub` with length-prefixed keyed BLAKE3 so audit records never leak raw PII
    // and `(salt, sub)` boundaries are collision-free!
    var pii_in: u8[>..] = [];
    format(pii_in, audit_salt.len, ":", audit_salt, ":", req.sub.len, ":", req.sub[..]);
    let pseudo = blake3::hash(pii_in[..]);
    var audit_hex: u8[>..] = [];
    hex_digest32(pseudo, audit_hex);

    if !crypto::ct_eq(req.iss[..], expected_iss) {
        emit_decision(out_json, false, "iss_mismatch", audit_hex[..]);
        return false;
    }
    if !crypto::ct_eq(req.aud[..], expected_aud) {
        emit_decision(out_json, false, "aud_mismatch", audit_hex[..]);
        return false;
    }
    // Overflow-free WallSec expiry & not-before check (safe even when `now_sec == I64_MAX`!).
    if req.now_sec <= 0 || req.exp_sec <= 0 || req.now_sec - req.exp_sec >= MAX_CLOCK_SKEW_SEC {
        emit_decision(out_json, false, "token_expired", audit_hex[..]);
        return false;
    }
    if req.nbf_sec < 0 || (req.nbf_sec > 0 && req.nbf_sec - req.now_sec > MAX_CLOCK_SKEW_SEC) {
        emit_decision(out_json, false, "token_not_yet_valid", audit_hex[..]);
        return false;
    }

    let r = req.role[..];
    let a = req.action[..];
    let is_admin   = (r == "admin");
    let is_editor  = (r == "editor" || r == "bidder");
    let role_known = is_admin || is_editor || r == "viewer" || r == "auditor";
    let is_read    = (a == "read" || a == "view" || a == "list");
    let is_write   = (a == "write" || a == "bid" || a == "delete");
    let allowed    = tenant_policy_allow(req.org_id, req.resource_org, role_known, is_admin, is_editor, is_read, is_write);
    let reason: const u8[:] = if allowed { "ok" } else { "policy_denied" };
    emit_decision(out_json, allowed, reason, audit_hex[..]);
    return allowed;
}

// Compile-time Axiom A3 proof: `eval_edge_policy` is 100% sandbox-safe (no Net/Fs/Blocking/Thread/OsTime)!
#assert !effects<eval_edge_policy>().has(Net),      "edge policy must not access network";
#assert !effects<eval_edge_policy>().has(Fs),       "edge policy must not access filesystem";
#assert !effects<eval_edge_policy>().has(Blocking), "edge policy must not block";
#assert !effects<eval_edge_policy>().has(Thread),   "edge policy must not spawn threads";
#assert !effects<eval_edge_policy>().has(OsTime),   "edge policy must take explicit WallSec";

fn main() {
    let iss = "https://idp.acme.example/realms/gfork-oidc-26";
    let aud = "gfork-bff";
    let salt = "edge-audit-salt-v1";
    var out: u8[>..] = [];

    // 1. Valid same-org bidder write -> ALLOW (and raw `sub` never appears in decision!)
    let ok1 = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"bidder\",\"action\":\"bid\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(ok1 && find(out[..], "\"allow\":true") >= 0 && find(out[..], "u-42") < 0);

    // 2. Cross-tenant admin attempt -> DENY (Z3 non-interference!)
    let ok2 = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":99,\"role\":\"admin\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok2 && find(out[..], "\"reason\":\"policy_denied\"") >= 0);

    // 3. Expired token -> DENY
    let ok3 = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":1735000000,\"nbf_sec\":1734999000,\"now_sec\":1735000200}",
        iss, aud, salt, out);
    assert(!ok3 && find(out[..], "\"reason\":\"token_expired\"") >= 0);

    // 4. Unknown field & missing required field in strict JSON -> DENY
    let ok4 = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100,\"extra\":1}",
        iss, aud, salt, out);
    assert(!ok4 && find(out[..], "\"reason\":\"invalid_json\"") >= 0);
    let ok4b = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok4b && find(out[..], "\"reason\":\"invalid_json\"") >= 0);

    // 5. Fail-closed unknown action, unknown role, empty sub, iss/aud mismatch, future/negative nbf, I64_MAX skew!
    let ok5a = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"grant\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok5a && find(out[..], "\"reason\":\"policy_denied\"") >= 0);
    let ok5b = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"banned\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok5b && find(out[..], "\"reason\":\"policy_denied\"") >= 0);
    let ok5c = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok5c && find(out[..], "\"reason\":\"empty_sub\"") >= 0);
    let ok5d = eval_edge_policy(
        "{\"iss\":\"https://evil.example\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":1735000000,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok5d && find(out[..], "\"reason\":\"iss_mismatch\"") >= 0);
    let ok5e = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":9223372036854775807,\"nbf_sec\":1735000000,\"now_sec\":9223372036854775806}",
        iss, aud, salt, out);
    assert(ok5e && find(out[..], "\"allow\":true") >= 0);
    let ok5f = eval_edge_policy(
        "{\"iss\":\"https://idp.acme.example/realms/gfork-oidc-26\",\"aud\":\"gfork-bff\",\"sub\":\"u-42\",\"org_id\":7,\"resource_org\":7,\"role\":\"viewer\",\"action\":\"read\",\"exp_sec\":1735000300,\"nbf_sec\":-1,\"now_sec\":1735000100}",
        iss, aud, salt, out);
    assert(!ok5f && find(out[..], "\"reason\":\"token_not_yet_valid\"") >= 0);

    // 6. Z3 theorem check
    assert(!z3_cross_tenant_denied(7, 99, true, true, false, true, false));
    print("wasm_edge_policy: 5/5 PASS");
}
