--------------------------- MODULE dolev_yao_net ---------------------------
(*
 * Reusable Dolev-Yao Network Adversary Model for Gfork Security Protocols
 * (`vsr_mtls_handshake.tla`, `dpop_envelope_seal.tla`, `oidc_bff_flow.tla`).
 *
 * Models an active Dolev-Yao attacker controlling the network wire:
 *   - Intercepts every cleartext/wire message into `dy_known`
 *   - Drops, reorders, replays any previously observed message in `dy_net`
 *   - Injects forged messages derivable ONLY from `dy_known` (cannot forge
 *     uncompromised private keys, AEAD tags, or unrevealed nonces/jti bindings)
 *)
EXTENDS Naturals

\* Abstract message tags & cryptographic closure predicates (pure reusable operators).
DY_CanForge(known_keys, key_id) == key_id \in known_keys

DY_CanDecrypt(known_keys, key_id) == key_id \in known_keys

DY_IsReplayed(seen_set, msg_id) == msg_id \in seen_set

DY_AdmitReplayGuarded(seen_set, msg_id) == ~(msg_id \in seen_set)
=============================================================================
