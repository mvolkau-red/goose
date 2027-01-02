// Stage 53C-SEC-VERIFY: Native `@spec::model("web_tenant_isolation")` strictly isomorphic to
// `docs/design/web_tenant_isolation.tla` (multi-tenant SSE/WS fanout, `ROLE_ORG_ADMIN` boundary,
// and `#policy` v2 immutable `tenant_id` mass-assignment guard).
import std;
import spec;

@spec::model("web_tenant_isolation")
struct WebTenantState {
    sub_tenant:        i32 = 1,
    pub_tenant:        i32 = 0,
    delivered_tenant:  i32 = 0,
    caller_role:       i32 = 2,
    caller_tenant:     i32 = 1,
    target_tenant:     i32 = 1,
    policy_allowed:    i32 = 0,
    rec_tenant:        i32 = 1,
    req_update_tenant: i32 = 1,
    update_accepted:   i32 = 0,
}

fn spec_step(st: const WebTenantState&, em: spec::Emitter<WebTenantState>&) {
    // 0: PublishTenant1
    {
        var n = st;
        n.pub_tenant = 1;
        if n.sub_tenant == 1 { n.delivered_tenant = 1; }
        spec::emit(em, 0, n);
    }
    // 1: PublishTenant2
    {
        var n = st;
        n.pub_tenant = 2;
        if n.sub_tenant == 2 { n.delivered_tenant = 2; }
        spec::emit(em, 1, n);
    }
    // 2: SwitchSubscriberTenant
    {
        var n = st;
        n.sub_tenant = if st.sub_tenant == 1 { 2 } else { 1 };
        n.delivered_tenant = 0;
        spec::emit(em, 2, n);
    }
    // 3: UserCrossTenantAttempt
    {
        var n = st;
        n.caller_role = 1;
        n.caller_tenant = 2;
        n.target_tenant = 1;
        n.policy_allowed = if n.caller_role == 3 || n.caller_tenant == n.target_tenant { 1 } else { 0 };
        spec::emit(em, 3, n);
    }
    // 4: OrgAdminCrossTenantAttempt (`#policy` v2 enforces role=SUPER_ADMIN || caller_tenant == target_tenant)
    {
        var n = st;
        n.caller_role = 2;
        n.caller_tenant = 1;
        n.target_tenant = 2;
        n.policy_allowed = if n.caller_role == 3 || n.caller_tenant == n.target_tenant { 1 } else { 0 };
        spec::emit(em, 4, n);
    }
    // 5: SuperAdminAudit
    {
        var n = st;
        n.caller_role = 3;
        n.caller_tenant = 1;
        n.target_tenant = 2;
        n.policy_allowed = 1;
        spec::emit(em, 5, n);
    }
    // 6: SameTenantPatch
    {
        var n = st;
        n.req_update_tenant = 1;
        n.update_accepted = if n.req_update_tenant == st.rec_tenant { 1 } else { 0 };
        if n.update_accepted == 1 { n.rec_tenant = n.req_update_tenant; }
        spec::emit(em, 6, n);
    }
    // 7: AttemptMassAssignmentFlip (`#policy` v2 immutable `tenant_id` rejects 1 -> 2)
    {
        var n = st;
        n.req_update_tenant = 2;
        n.update_accepted = if n.req_update_tenant == st.rec_tenant { 1 } else { 0 };
        if n.update_accepted == 1 { n.rec_tenant = n.req_update_tenant; }
        spec::emit(em, 7, n);
    }
}

pure fn spec_inv(st: const WebTenantState&, idx: i64) -> bool {
    if idx == 0 { return st.delivered_tenant == 0 || st.delivered_tenant == st.sub_tenant; }
    if idx == 1 { return !(st.caller_role != 3 && st.caller_tenant != st.target_tenant) || st.policy_allowed == 0; }
    if idx == 2 { return st.rec_tenant == 1; }
    return true;
}

pure fn spec_wit(st: const WebTenantState&, idx: i64) -> bool {
    if idx == 0 { return st.sub_tenant == 2 && st.delivered_tenant == 2; }
    if idx == 1 { return st.caller_role == 2 && st.target_tenant == 2 && st.policy_allowed == 0; }
    if idx == 2 { return st.req_update_tenant == 2 && st.update_accepted == 0 && st.rec_tenant == 1; }
    return true;
}

pure fn spec_temp(st: const WebTenantState&, idx: i64, is_q: bool) -> bool {
    let _ = st; let _ = idx; let _ = is_q;
    return true;
}

fn main() {
    var inits: WebTenantState[1] = [WebTenantState {}];
    let acts: (const u8[:])[8] = [
        "PublishTenant1", "PublishTenant2", "SwitchSubscriberTenant",
        "UserCrossTenantAttempt", "OrgAdminCrossTenantAttempt", "SuperAdminAudit",
        "SameTenantPatch", "AttemptMassAssignmentFlip"
    ];
    let invs: (const u8[:])[3] = [
        "NoCrossTenantFanout", "NoOrgAdminCrossTenant", "NoMassAssignmentTenantFlip"
    ];
    let wits: (const u8[:])[3] = [
        "Tenant2Delivered", "OrgAdminDeniedCrossTenant", "MassAssignmentBlocked"
    ];
    let temps: spec::TemporalDesc[0] = [];
    var rep = spec::VerifyReport {};
    let opts = spec::VerifyOpts { check_coverage: true, .. };
    spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..], opts, rep);
    assert(rep.ok && rep.states >= 4);
    print("PASS: web_tenant_isolation @spec (", rep.states, " states, ", rep.transitions, " trans)\n");
}
