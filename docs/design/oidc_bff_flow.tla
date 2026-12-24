---------------------------- MODULE oidc_bff_flow ----------------------------
(*
 * Stage 37B Formal Proof First — Daniel Fett WIM-Style Dolev-Yao Web Adversary Model
 * for Gfork `stdlib/oidc.goose` (OAuth 2.1 + OIDC BFF + GforkKV WAL Revocation).
 *
 * Strictly isomorphic to `@spec::model("oidc_bff_flow")` in `test/phase37b_oidc_verify.goose`.
 *
 * Non-stuttering Dolev-Yao Adversary & Protocol Evaluation:
 *   - Adversary injects redirect callback messages `(cb_iss, cb_code, token_alg)` and
 *     token-redemption attempts (`presented_pkce = 0`) onto the browser/network channels.
 *   - HonestClient (Goose BFF) records `(sess_iss, sess_alg)` from the accepted callback/token
 *     and actively evaluates protocol guards:
 *       * RFC 9207 `cb_iss = 1`           (dropping guard sets `sess_iss = 2` -> `NoMixUp` fails!)
 *       * PKCE S256 `tx_pkce = 1`         (dropping guard sets `atk_session = 1` -> `NoCodeTheft` fails!)
 *       * Sum-type `token_alg = 1`        (dropping guard sets `sess_alg = 2` -> `NoAlgConfusion` fails!)
 *       * Fresh CSPRNG `__Host-sid >= 2`  (overrides pre-auth/mid-login fixation `sid = 1`!)
 *       * Multi-gen Refresh Rotation + Family Revocation & RFC 8966 BCL `<= 1` WAL tick!
 *
 * Seven verified properties:
 *   1. NoMixUp               -- `(tx_state = 2) => (sess_iss = 1)`
 *   2. NoCodeTheft           -- `atk_session = 0`
 *   3. NoSessionFixation     -- authenticated session never reuses fixation cookie (`sid != 1`)
 *   4. NoTokenFamilyReplay   -- revoked family has 0 active sessions (`sid = 0`)
 *   5. NoAlgConfusion        -- `(tx_state = 2) => (sess_alg = 1)`
 *   6. BoundedRevocationTick -- `(bcl_received = 1) => (bcl_ticks <= 1)`
 *   7. BoundedRevocation     -- `(bcl_received = 1) ~> (sse_alive = 0)`
 *)
EXTENDS Integers

VARIABLES
    tx_state,       \* 0=none, 1=pending(iss=1), 2=consumed
    tx_pkce,        \* 0=none, 1=honest_s256_verifier
    code_issued,    \* 0=none, 1=honest_code
    code_stolen,    \* 0=no, 1=adversary_intercepted_honest_code
    cb_iss,         \* 0=none, 1=honest_iss, 2=attacker_iss (on callback channel)
    cb_code,        \* 0=none, 1=honest_code, 2=attacker_code
    token_alg,      \* 0=none, 1=Ed25519(valid), 2=HS256_or_none(forged)
    sess_iss,       \* issuer recorded on minted BFF session (0=none, 1=honest, 2=attacker)
    sess_alg,       \* token alg recorded on minted BFF session (0=none, 1=Ed25519, 2=forged)
    pre_cookie,     \* 0=none, 1=attacker_fixation_cookie
    sid,            \* 0=none, 1=fixation, 2=fresh_v1, 3=fresh_v2
    rt_gen,         \* 0=none, 1=gen1, 2=gen2
    family_revoked, \* 0=no, 1=yes
    bcl_received,   \* 0=no, 1=yes
    bcl_ticks,      \* WAL ticks elapsed since BCL while sse_alive=1 (must stay <= 1!)
    sse_alive,      \* 0=dead, 1=streaming
    atk_session     \* 0=no, 1=adversary_gained_honest_session (BAD!)

vars == <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, token_alg,
          sess_iss, sess_alg, pre_cookie, sid, rt_gen, family_revoked,
          bcl_received, bcl_ticks, sse_alive, atk_session>>

Init ==
    /\ tx_state = 0
    /\ tx_pkce = 0
    /\ code_issued = 0
    /\ code_stolen = 0
    /\ cb_iss = 0
    /\ cb_code = 0
    /\ token_alg = 0
    /\ sess_iss = 0
    /\ sess_alg = 0
    /\ pre_cookie = 0
    /\ sid = 0
    /\ rt_gen = 0
    /\ family_revoked = 0
    /\ bcl_received = 0
    /\ bcl_ticks = 0
    /\ sse_alive = 0
    /\ atk_session = 0

\* 0: Adversary plants session fixation cookie (pre-login OR mid-login before auth completes!).
PlantFixationCookie ==
    /\ tx_state <= 1
    /\ pre_cookie = 0
    /\ sid = 0
    /\ pre_cookie' = 1
    /\ sid' = 1
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, token_alg,
                   sess_iss, sess_alg, rt_gen, family_revoked, bcl_received, bcl_ticks,
                   sse_alive, atk_session>>

\* 1: Honest BFF starts login: creates linear PendingAuthTx bound to HonestIdP (iss=1) + PKCE S256.
StartLogin ==
    /\ tx_state = 0
    /\ tx_state' = 1
    /\ tx_pkce' = 1
    /\ UNCHANGED <<code_issued, code_stolen, cb_iss, cb_code, token_alg, sess_iss, sess_alg,
                   pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks,
                   sse_alive, atk_session>>

\* 2: Honest IdP issues/delivers honest callback & asymmetric Ed25519 token bound to S256 challenge.
HonestIdPIssueCode ==
    /\ tx_state = 1
    /\ (code_issued = 0 \/ cb_iss /= 1 \/ token_alg /= 1)
    /\ code_issued' = 1
    /\ cb_iss' = 1
    /\ cb_code' = 1
    /\ token_alg' = 1
    /\ UNCHANGED <<tx_state, tx_pkce, code_stolen, sess_iss, sess_alg, pre_cookie, sid,
                   rt_gen, family_revoked, bcl_received, bcl_ticks, sse_alive, atk_session>>

\* 3: Dolev-Yao adversary intercepts the redirect authorization code (without PKCE verifier!).
AdversaryInterceptCode ==
    /\ tx_state = 1
    /\ code_issued = 1
    /\ code_stolen = 0
    /\ code_stolen' = 1
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, cb_iss, cb_code, token_alg, sess_iss, sess_alg,
                   pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks,
                   sse_alive, atk_session>>

\* 4: Adversary tries to redeem stolen code at HonestIdP (presented_pkce = 0).
\*    IdP checks `presented_pkce = tx_pkce`: since `0 /= 1`, rejects and clears `code_stolen`.
AdversaryRedeemStolenCode ==
    /\ tx_state = 1
    /\ code_stolen = 1
    /\ code_stolen' = 0
    /\ atk_session' = IF tx_pkce = 1 THEN atk_session ELSE 1
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, cb_iss, cb_code, token_alg, sess_iss, sess_alg,
                   pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks, sse_alive>>

\* 5: Adversary injects Mix-Up callback (`cb_iss = 2`, `cb_code = 2`) onto the redirect channel.
AdversaryInjectMixUp ==
    /\ tx_state = 1
    /\ cb_iss /= 2
    /\ cb_iss' = 2
    /\ cb_code' = 2
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, token_alg, sess_iss, sess_alg,
                   pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks,
                   sse_alive, atk_session>>

\* 6: Adversary injects forged `alg:none` / `HS256` JWT (`token_alg = 2`) onto the token response channel.
AdversaryInjectAlgConfusion ==
    /\ tx_state = 1
    /\ code_issued = 1
    /\ token_alg /= 2
    /\ token_alg' = 2
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, sess_iss, sess_alg,
                   pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks,
                   sse_alive, atk_session>>

\* 7: Honest BFF evaluates callback & token response:
\*    - Enforces RFC 9207 `cb_iss = 1` (else rejects & clears tampered callback),
\*    - Enforces sum-type `token_alg = 1` (else rejects & clears forged token),
\*    - On accept, records `sess_iss' = cb_iss`, `sess_alg' = token_alg` and mints fresh `__Host-sid` (`sid' = 2`)!
CompleteLogin ==
    /\ tx_state = 1
    /\ cb_code /= 0
    /\ family_revoked = 0
    /\ IF cb_iss /= 1 THEN
           /\ cb_iss' = 0
           /\ cb_code' = 0
           /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, token_alg, sess_iss, sess_alg,
                          pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks,
                          sse_alive, atk_session>>
       ELSE IF token_alg /= 1 THEN
           /\ token_alg' = 0
           /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, sess_iss, sess_alg,
                          pre_cookie, sid, rt_gen, family_revoked, bcl_received, bcl_ticks,
                          sse_alive, atk_session>>
       ELSE
           /\ tx_state' = 2
           /\ sess_iss' = cb_iss
           /\ sess_alg' = token_alg
           /\ sid' = 2
           /\ rt_gen' = 1
           /\ sse_alive' = 1
           /\ cb_iss' = 0
           /\ cb_code' = 0
           /\ UNCHANGED <<tx_pkce, code_issued, code_stolen, token_alg, pre_cookie,
                          family_revoked, bcl_received, bcl_ticks, atk_session>>

\* 8: Honest refresh token rotation (gen1 -> gen2, fresh `__Host-sid = 3`).
RotateRefresh ==
    /\ rt_gen = 1
    /\ family_revoked = 0
    /\ rt_gen' = 2
    /\ sid' = 3
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, token_alg,
                   sess_iss, sess_alg, pre_cookie, family_revoked, bcl_received, bcl_ticks,
                   sse_alive, atk_session>>

\* 9: Adversary replays rotated gen1 refresh token -> BFF detects replay & revokes ENTIRE family!
ReplayRotatedRefresh ==
    /\ rt_gen = 2
    /\ family_revoked = 0
    /\ family_revoked' = 1
    /\ sid' = 0
    /\ sse_alive' = 0
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, token_alg,
                   sess_iss, sess_alg, pre_cookie, rt_gen, bcl_received, bcl_ticks, atk_session>>

\* 10: RFC 8966 Back-Channel Logout arrives -> atomic WAL tombstone kills HTTP session immediately!
BackChannelLogout ==
    /\ sid >= 2
    /\ bcl_received = 0
    /\ bcl_received' = 1
    /\ bcl_ticks' = 0
    /\ family_revoked' = 1
    /\ sid' = 0
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, token_alg,
                   sess_iss, sess_alg, pre_cookie, rt_gen, sse_alive, atk_session>>

\* 11: Next GforkKV WAL CommitNotice tick (<= 1 tick) kills active SSE & Learner streams!
WalKillSse ==
    /\ bcl_received = 1
    /\ sse_alive = 1
    /\ sse_alive' = 0
    /\ bcl_ticks' = bcl_ticks + 1
    /\ UNCHANGED <<tx_state, tx_pkce, code_issued, code_stolen, cb_iss, cb_code, token_alg,
                   sess_iss, sess_alg, pre_cookie, sid, rt_gen, family_revoked, bcl_received,
                   atk_session>>

Next ==
    \/ PlantFixationCookie
    \/ StartLogin
    \/ HonestIdPIssueCode
    \/ AdversaryInterceptCode
    \/ AdversaryRedeemStolenCode
    \/ AdversaryInjectMixUp
    \/ AdversaryInjectAlgConfusion
    \/ CompleteLogin
    \/ RotateRefresh
    \/ ReplayRotatedRefresh
    \/ BackChannelLogout
    \/ WalKillSse

Spec == Init /\ [][Next]_vars /\ WF_vars(WalKillSse)

\* ---- Six Safety Invariants + One Liveness Property ----
NoMixUp               == (tx_state = 2) => (sess_iss = 1)
NoCodeTheft           == atk_session = 0
NoSessionFixation     == (tx_state = 2 /\ family_revoked = 0) => (sid >= 2 /\ sid /= pre_cookie)
NoTokenFamilyReplay   == (family_revoked = 1) => (sid = 0)
NoAlgConfusion        == (tx_state = 2) => (sess_alg = 1)
BoundedRevocationTick == (bcl_received = 1) => (bcl_ticks <= 1)
BoundedRevocation     == (bcl_received = 1) ~> (sse_alive = 0)

==============================================================================
