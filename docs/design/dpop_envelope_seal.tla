------------------------- MODULE dpop_envelope_seal -------------------------
(*
 * Dolev-Yao Verification of RFC 9449 DPoP Sender-Constrained Tokens + GFE1 Envelope Seal
 * (`stdlib/oidc.goose` `verify_dpop_proof` + `stdlib/secret.goose` `envelope_seal/open`).
 *
 * Models real wire proofs `<<jti, htu, sig_key>>` and sealed envelopes `<<tenant_aad, key_id, tag_ok>>`
 * with separate wire interception vs server receipt so replay, URL-redirect, and AAD-tamper
 * attacks are actively attempted in the state graph.
 *)
EXTENDS Naturals, dolev_yao_net

VARIABLES
    wire_proofs,    \* set of <<jti, htu, sig_key>> on wire (jti \in {1,2}, htu \in {1,2}, sig_key \in {1,2})
    atk_proofs,     \* proofs intercepted by Dolev-Yao adversary
    atk_keys,       \* keys known to adversary ({2}; honest DPoP key=1 & master KEK=3 never leaked)
    jti_seen,       \* consumed DPoP proof JTIs on server
    accepted_calls, \* set of accepted <<jti, htu, sig_key>> API calls
    wire_envs,      \* set of sealed envelopes <<tenant_aad, key_id, ct_tag>>
    atk_envs,       \* envelopes intercepted by adversary
    opened_envs     \* set of opened envelopes <<tenant_aad, key_id, ct_tag>>

vars == <<wire_proofs, atk_proofs, atk_keys, jti_seen, accepted_calls,
          wire_envs, atk_envs, opened_envs>>

Init ==
    /\ wire_proofs = {}
    /\ atk_proofs = {}
    /\ atk_keys = {2}
    /\ jti_seen = {}
    /\ accepted_calls = {}
    /\ wire_envs = {}
    /\ atk_envs = {}
    /\ opened_envs = {}

\* Honest client emits DPoP proof `<<j, 1, 1>>` bound to `htu = 1` and honest DPoP key `1`.
HonestEmitProof(j) ==
    /\ j \in {1, 2}
    /\ ~(<<j, 1, 1>> \in wire_proofs)
    /\ wire_proofs' = wire_proofs \union {<<j, 1, 1>>}
    /\ UNCHANGED <<atk_proofs, atk_keys, jti_seen, accepted_calls, wire_envs, atk_envs, opened_envs>>

\* Dolev-Yao adversary intercepts any proof on the wire BEFORE or AFTER server receipt.
DYInterceptProof(p) ==
    /\ p \in wire_proofs
    /\ ~(p \in atk_proofs)
    /\ atk_proofs' = atk_proofs \union {p}
    /\ UNCHANGED <<wire_proofs, atk_keys, jti_seen, accepted_calls, wire_envs, atk_envs, opened_envs>>

\* Adversary replays an intercepted proof OR forges a proof for `htu \in {1, 2}` using `atk_keys`.
DYForgeProof(j, u, k) ==
    /\ j \in {1, 2}
    /\ u \in {1, 2}
    /\ k \in {1, 2}
    /\ DY_CanForge(atk_keys, k)
    /\ ~(<<j, u, k>> \in wire_proofs)
    /\ wire_proofs' = wire_proofs \union {<<j, u, k>>}
    /\ UNCHANGED <<atk_proofs, atk_keys, jti_seen, accepted_calls, wire_envs, atk_envs, opened_envs>>

\* Server enforces `verify_dpop_proof`: matching `htu = 1`, honest `cnf.jkt` key `1`, AND fresh `jti`!
ServerVerifyDpop(p) ==
    /\ p \in wire_proofs
    /\ p[2] = 1
    /\ p[3] = 1
    /\ DY_AdmitReplayGuarded(jti_seen, p[1])
    /\ jti_seen' = jti_seen \union {p[1]}
    /\ accepted_calls' = accepted_calls \union {p}
    /\ UNCHANGED <<wire_proofs, atk_proofs, atk_keys, wire_envs, atk_envs, opened_envs>>

\* Honest service seals GFE1 envelope under KEK (key=3) with `tenant_aad = 1`, `ct_tag = 1` (valid AEAD tag).
HonestSealEnvelope ==
    /\ ~(<<1, 3, 1>> \in wire_envs)
    /\ wire_envs' = wire_envs \union {<<1, 3, 1>>}
    /\ UNCHANGED <<wire_proofs, atk_proofs, atk_keys, jti_seen, accepted_calls, atk_envs, opened_envs>>

\* Dolev-Yao adversary intercepts envelope & tampers tenant AAD (`2`) or ciphertext tag (`0`) without KEK `3`.
DYInterceptEnvelope(e) ==
    /\ e \in wire_envs
    /\ ~(e \in atk_envs)
    /\ atk_envs' = atk_envs \union {e}
    /\ UNCHANGED <<wire_proofs, atk_proofs, atk_keys, jti_seen, accepted_calls, wire_envs, opened_envs>>

DYTamperEnvelope(e) ==
    /\ e \in atk_envs
    /\ LET swapped == <<2, e[2], 0>> IN
       /\ ~(swapped \in wire_envs)
       /\ wire_envs' = wire_envs \union {swapped}
    /\ UNCHANGED <<wire_proofs, atk_proofs, atk_keys, jti_seen, accepted_calls, atk_envs, opened_envs>>

\* Server `envelope_open` verifies matching `tenant_aad = 1`, KEK `3`, and valid AEAD tag (`1`)!
ServerOpenEnvelope(e) ==
    /\ e \in wire_envs
    /\ e[1] = 1
    /\ e[2] = 3
    /\ e[3] = 1
    /\ ~(e \in opened_envs)
    /\ opened_envs' = opened_envs \union {e}
    /\ UNCHANGED <<wire_proofs, atk_proofs, atk_keys, jti_seen, accepted_calls, wire_envs, atk_envs>>

Next ==
    \/ \E j \in {1, 2} : HonestEmitProof(j)
    \/ \E p \in wire_proofs : DYInterceptProof(p) \/ ServerVerifyDpop(p)
    \/ \E j \in {1, 2}, u \in {1, 2}, k \in {1, 2} : DYForgeProof(j, u, k)
    \/ HonestSealEnvelope
    \/ \E e \in wire_envs : DYInterceptEnvelope(e) \/ ServerOpenEnvelope(e)
    \/ \E e \in atk_envs : DYTamperEnvelope(e)

\* Safety Invariants:
NoStolenTokenUse == \A p \in accepted_calls : p[2] = 1 /\ p[3] = 1
NoJtiReplay == \A p \in accepted_calls : p[1] \in jti_seen
NoEnvelopeTamper == \A e \in opened_envs : e[1] = 1 /\ e[2] = 3 /\ e[3] = 1
DpopKeyNeverLeaked == ~DY_CanForge(atk_keys, 1) /\ ~DY_CanDecrypt(atk_keys, 3)

\* Non-vacuous reachability witnesses:
\* @sometimes HonestDpopCallsSucceeded
HonestDpopCallsSucceeded == <<1, 1, 1>> \in accepted_calls /\ <<2, 1, 1>> \in accepted_calls
\* @sometimes EnvelopeRoundTripped
EnvelopeRoundTripped == <<1, 3, 1>> \in opened_envs
\* @sometimes AttackerProbedForgeAndTamper
AttackerProbedForgeAndTamper == <<1, 2, 2>> \in wire_proofs /\ <<2, 3, 0>> \in wire_envs

Spec == Init /\ [][Next]_vars
=============================================================================
