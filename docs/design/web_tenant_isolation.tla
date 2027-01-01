---------------------------- MODULE web_tenant_isolation ----------------------------
(*
 * Stage 53C-SEC-VERIFY Formal Model: Multi-Tenant Web/SSE/WS Isolation & `#policy` v2 Guard.
 * Strictly isomorphic to `docs/design/web_tenant_isolation.goose`.
 *
 * Proves three non-negotiable tenant isolation invariants:
 *   1. NoCrossTenantFanout        -- SSE/WS delivered events always match subscriber tenant (`delivered_tenant = sub_tenant`)
 *   2. NoOrgAdminCrossTenant      -- Non-SUPER_ADMIN (`caller_role /= 3`) is never allowed across tenants
 *   3. NoMassAssignmentTenantFlip -- `#policy` v2 immutable `tenant_id` (`rec_tenant = 1`) survives all PATCH attempts
 *)
EXTENDS Integers

VARIABLES
    sub_tenant,          \* subscriber tenant id (1 or 2)
    pub_tenant,          \* published SSE/WS event tenant id (0=none, 1, 2)
    delivered_tenant,    \* last delivered event tenant id (0=none, 1, 2)
    caller_role,         \* 1=USER, 2=ORG_ADMIN, 3=SUPER_ADMIN
    caller_tenant,       \* 1 or 2
    target_tenant,       \* 1 or 2
    policy_allowed,      \* 0=denied, 1=allowed by `#policy` v2 predicate
    rec_tenant,          \* stored record's immutable tenant_id (1)
    req_update_tenant,   \* client-submitted tenant_id in PATCH payload (1 or 2)
    update_accepted      \* 0=rejected, 1=accepted by `#policy` v2 immutability guard

vars == <<sub_tenant, pub_tenant, delivered_tenant, caller_role, caller_tenant,
          target_tenant, policy_allowed, rec_tenant, req_update_tenant, update_accepted>>

TypeOK ==
    /\ sub_tenant \in 1..2
    /\ pub_tenant \in 0..2
    /\ delivered_tenant \in 0..2
    /\ caller_role \in 1..3
    /\ caller_tenant \in 1..2
    /\ target_tenant \in 1..2
    /\ policy_allowed \in 0..1
    /\ rec_tenant \in 1..2
    /\ req_update_tenant \in 1..2
    /\ update_accepted \in 0..1

Init ==
    /\ sub_tenant = 1
    /\ pub_tenant = 0
    /\ delivered_tenant = 0
    /\ caller_role = 2
    /\ caller_tenant = 1
    /\ target_tenant = 1
    /\ policy_allowed = 0
    /\ rec_tenant = 1
    /\ req_update_tenant = 1
    /\ update_accepted = 0

\* Publish event for tenant 1; tenant-scoped broker only delivers when sub_tenant = 1.
PublishTenant1 ==
    /\ pub_tenant' = 1
    /\ delivered_tenant' = IF sub_tenant = 1 THEN 1 ELSE delivered_tenant
    /\ UNCHANGED <<sub_tenant, caller_role, caller_tenant, target_tenant, policy_allowed,
                   rec_tenant, req_update_tenant, update_accepted>>

\* Publish event for tenant 2; tenant-scoped broker only delivers when sub_tenant = 2.
PublishTenant2 ==
    /\ pub_tenant' = 2
    /\ delivered_tenant' = IF sub_tenant = 2 THEN 2 ELSE delivered_tenant
    /\ UNCHANGED <<sub_tenant, caller_role, caller_tenant, target_tenant, policy_allowed,
                   rec_tenant, req_update_tenant, update_accepted>>

SwitchSubscriberTenant ==
    /\ sub_tenant' = IF sub_tenant = 1 THEN 2 ELSE 1
    /\ delivered_tenant' = 0
    /\ UNCHANGED <<pub_tenant, caller_role, caller_tenant, target_tenant, policy_allowed,
                   rec_tenant, req_update_tenant, update_accepted>>

\* Evaluate `#policy` v2 RBAC+tenant predicate for `ROLE_USER` (role=1) targeting cross-tenant.
UserCrossTenantAttempt ==
    /\ caller_role' = 1
    /\ caller_tenant' = 2
    /\ target_tenant' = 1
    /\ policy_allowed' = IF (caller_role' = 3 \/ caller_tenant' = target_tenant') THEN 1 ELSE 0
    /\ UNCHANGED <<sub_tenant, pub_tenant, delivered_tenant, rec_tenant, req_update_tenant, update_accepted>>

\* Evaluate `#policy` v2 RBAC+tenant predicate for `ROLE_ORG_ADMIN` (role=2) targeting tenant 2.
OrgAdminCrossTenantAttempt ==
    /\ caller_role' = 2
    /\ caller_tenant' = 1
    /\ target_tenant' = 2
    /\ policy_allowed' = IF (caller_role' = 3 \/ caller_tenant' = target_tenant') THEN 1 ELSE 0
    /\ UNCHANGED <<sub_tenant, pub_tenant, delivered_tenant, rec_tenant, req_update_tenant, update_accepted>>

\* Evaluate `#policy` v2 predicate for `ROLE_SUPER_ADMIN` (role=3) performing cross-tenant audit.
SuperAdminAudit ==
    /\ caller_role' = 3
    /\ caller_tenant' = 1
    /\ target_tenant' = 2
    /\ policy_allowed' = 1
    /\ UNCHANGED <<sub_tenant, pub_tenant, delivered_tenant, rec_tenant, req_update_tenant, update_accepted>>

\* Same-tenant PATCH (`req_update_tenant' = 1`) succeeds without flipping `rec_tenant`.
SameTenantPatch ==
    /\ req_update_tenant' = 1
    /\ update_accepted' = IF req_update_tenant' = rec_tenant THEN 1 ELSE 0
    /\ rec_tenant' = IF update_accepted' = 1 THEN req_update_tenant' ELSE rec_tenant
    /\ UNCHANGED <<sub_tenant, pub_tenant, delivered_tenant, caller_role, caller_tenant,
                   target_tenant, policy_allowed>>

\* Client PATCH attempts to flip `#policy` v2 immutable `tenant_id` (1 -> 2) -> rejected!
AttemptMassAssignmentFlip ==
    /\ req_update_tenant' = 2
    /\ update_accepted' = IF req_update_tenant' = rec_tenant THEN 1 ELSE 0
    /\ rec_tenant' = IF update_accepted' = 1 THEN req_update_tenant' ELSE rec_tenant
    /\ UNCHANGED <<sub_tenant, pub_tenant, delivered_tenant, caller_role, caller_tenant,
                   target_tenant, policy_allowed>>

Next ==
    \/ PublishTenant1
    \/ PublishTenant2
    \/ SwitchSubscriberTenant
    \/ UserCrossTenantAttempt
    \/ OrgAdminCrossTenantAttempt
    \/ SuperAdminAudit
    \/ SameTenantPatch
    \/ AttemptMassAssignmentFlip

Spec == Init /\ [][Next]_vars

NoCrossTenantFanout        == (delivered_tenant /= 0) => (delivered_tenant = sub_tenant)
NoOrgAdminCrossTenant      == (caller_role /= 3 /\ caller_tenant /= target_tenant) => (policy_allowed = 0)
NoMassAssignmentTenantFlip == rec_tenant = 1

==============================================================================
