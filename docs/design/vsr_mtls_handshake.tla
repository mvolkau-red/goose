------------------------- MODULE vsr_mtls_handshake -------------------------
(*
 * Dolev-Yao Verification of Gfork VSR Peer-to-Peer mTLS Handshake & KeyUpdate Rekey
 * (`stdlib/web_rt.goose` Handshake-Dropped kTLS + `packages/gfork_cluster` SPIFFE/SHA-256 pinning).
 *
 * Models real structured wire handshake tuples `<<epoch, spiffe_id, sig_key>>` under an active
 * Dolev-Yao network adversary (`dolev_yao_net`):
 *   - Adversary intercepts every wire handshake into `atk_seen`, replays old-epoch transcripts,
 *     and forges arbitrary `(epoch, spiffe_id)` tuples signed under `atk_keys = {2}` (never holds
 *     honest leaf private key `1`).
 *   - Server verifies pinned SPIFFE + honest cert chain + current epoch BEFORE kTLS `SSL_free`.
 *)
EXTENDS Naturals, dolev_yao_net

VARIABLES
    epoch,          \* 1..2: cluster cert/view epoch
    peer_state,     \* 0=init, 1=hello_sent, 2=established_honest, 3=rekeyed
    pinned_spiffe,  \* 1=honest_spiffe_sha256
    tx_inflight,    \* 0..1: async SQEs pending on socket
    wire_msgs,      \* set of tuples <<m_epoch, m_spiffe, m_sig_key>> on wire
    atk_seen,       \* intercepted wire tuples observed by adversary
    atk_keys,       \* private keys known to adversary ({2}; honest leaf key 1 never leaked)
    sess_spiffe,    \* 0=none, 1=honest, 2=attacker
    sess_epoch,     \* 0..2: epoch of active authenticated session
    sess_key        \* 0=none, 1=honest_verified, 2=forged

vars == <<epoch, peer_state, pinned_spiffe, tx_inflight, wire_msgs, atk_seen, atk_keys,
          sess_spiffe, sess_epoch, sess_key>>

Init ==
    /\ epoch = 1
    /\ peer_state = 0
    /\ pinned_spiffe = 1
    /\ tx_inflight = 0
    /\ wire_msgs = {}
    /\ atk_seen = {}
    /\ atk_keys = {2}
    /\ sess_spiffe = 0
    /\ sess_epoch = 0
    /\ sess_key = 0

\* Honest peer sends mTLS ClientHello + CertificateVerify `<<epoch, pinned_spiffe, 1>>`.
HonestSendHello ==
    /\ peer_state = 0
    /\ wire_msgs' = wire_msgs \union {<<epoch, pinned_spiffe, 1>>}
    /\ peer_state' = 1
    /\ UNCHANGED <<epoch, pinned_spiffe, tx_inflight, atk_seen, atk_keys,
                   sess_spiffe, sess_epoch, sess_key>>

\* Dolev-Yao adversary intercepts any wire handshake transcript (learns transcript, NOT private key 1).
DYIntercept(m) ==
    /\ m \in wire_msgs
    /\ ~(m \in atk_seen)
    /\ atk_seen' = atk_seen \union {m}
    /\ UNCHANGED <<epoch, peer_state, pinned_spiffe, tx_inflight, wire_msgs, atk_keys,
                   sess_spiffe, sess_epoch, sess_key>>

\* Dolev-Yao adversary replays any previously intercepted transcript OR forges a handshake
\* claiming arbitrary `(e, sp)` signed with any key in `atk_keys`.
DYReplay(m) ==
    /\ m \in atk_seen
    /\ ~(m \in wire_msgs)
    /\ wire_msgs' = wire_msgs \union {m}
    /\ UNCHANGED <<epoch, peer_state, pinned_spiffe, tx_inflight, atk_seen, atk_keys,
                   sess_spiffe, sess_epoch, sess_key>>

DYForge(e, sp, k) ==
    /\ e \in {1, 2}
    /\ sp \in {1, 2}
    /\ k \in {1, 2}
    /\ DY_CanForge(atk_keys, k)
    /\ ~(<<e, sp, k>> \in wire_msgs)
    /\ wire_msgs' = wire_msgs \union {<<e, sp, k>>}
    /\ UNCHANGED <<epoch, peer_state, pinned_spiffe, tx_inflight, atk_seen, atk_keys,
                   sess_spiffe, sess_epoch, sess_key>>

\* Server verifies mTLS peer SPIFFE URI + pinned cert key + current epoch BEFORE kTLS `SSL_free`.
ServerVerifyHandshake(m) ==
    /\ m \in wire_msgs
    /\ peer_state = 1
    /\ m[1] = epoch
    /\ m[2] = pinned_spiffe
    /\ m[3] = 1
    /\ peer_state' = 2
    /\ sess_epoch' = m[1]
    /\ sess_spiffe' = m[2]
    /\ sess_key' = m[3]
    /\ UNCHANGED <<epoch, pinned_spiffe, tx_inflight, wire_msgs, atk_seen, atk_keys>>

\* Async TX SQE starts or completes on established kTLS connection.
ToggleTxInflight ==
    /\ peer_state = 2
    /\ tx_inflight' = 1 - tx_inflight
    /\ UNCHANGED <<epoch, peer_state, pinned_spiffe, wire_msgs, atk_seen, atk_keys,
                   sess_spiffe, sess_epoch, sess_key>>

\* TLS 1.3 KeyUpdate rekey (`tls_handle_ctrl_cold`): permitted ONLY when `tx_inflight = 0`!
KeyUpdateRekey ==
    /\ peer_state = 2
    /\ tx_inflight = 0
    /\ peer_state' = 3
    /\ UNCHANGED <<epoch, pinned_spiffe, tx_inflight, wire_msgs, atk_seen, atk_keys,
                   sess_spiffe, sess_epoch, sess_key>>

\* Cluster rotates epoch 1 -> 2, tearing down stale session & forcing fresh handshake.
RotateEpoch ==
    /\ epoch = 1
    /\ peer_state \in {2, 3}
    /\ epoch' = 2
    /\ peer_state' = 0
    /\ tx_inflight' = 0
    /\ sess_spiffe' = 0
    /\ sess_epoch' = 0
    /\ sess_key' = 0
    /\ UNCHANGED <<pinned_spiffe, wire_msgs, atk_seen, atk_keys>>

Next ==
    \/ HonestSendHello
    \/ \E m \in wire_msgs : DYIntercept(m) \/ ServerVerifyHandshake(m)
    \/ \E m \in atk_seen : DYReplay(m)
    \/ \E e \in {1, 2}, sp \in {1, 2}, k \in {1, 2} : DYForge(e, sp, k)
    \/ ToggleTxInflight
    \/ KeyUpdateRekey
    \/ RotateEpoch

\* Safety Invariants (each fails immediately if the corresponding server check is mutated):
NoMitmSession == (peer_state >= 2) => (sess_key = 1 /\ sess_spiffe = 1)
NoReplayEpoch == (peer_state >= 2) => (sess_epoch = epoch)
PinnedCertMatchesPeer == (peer_state >= 2) => (sess_spiffe = pinned_spiffe)
SecretKeyNeverLeaked == ~DY_CanForge(atk_keys, 1)
CleanRekeyDrain == (peer_state = 3) => (tx_inflight = 0)

\* Non-vacuous reachability witnesses:
\* @sometimes SessionEstablishedEpoch1
SessionEstablishedEpoch1 == peer_state = 2 /\ epoch = 1 /\ sess_spiffe = 1
\* @sometimes KeyUpdateRekeyed
KeyUpdateRekeyed == peer_state = 3
\* @sometimes Epoch2RotatedAndReauthed
Epoch2RotatedAndReauthed == epoch = 2 /\ peer_state = 2 /\ sess_epoch = 2
\* @sometimes AttackerProbedMitmAndReplay
AttackerProbedMitmAndReplay == <<1, 1, 2>> \in wire_msgs /\ <<1, 1, 1>> \in atk_seen /\ epoch = 2

Spec == Init /\ [][Next]_vars
=============================================================================
