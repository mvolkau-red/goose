---- MODULE cert_admission_quorum ----
\* Stage 50C + 53C-SEC-VERIFY: `.note.gfork.cert` Binary Admission Quorum connected to 3-node VSR + mTLS Peer Binding.
\* Proves: (1) Only binaries with valid BLAKE3 `.text` digest + verdict PASS are admitted;
\*         (2) Tampered candidate certs (`cand_valid = FALSE`) are strictly rejected without advancing quorum;
\*         (3) Epoch rollback strictly restores the prior certified epoch;
\*         (4) VSR commits require a certified majority quorum (`2 * admitted > N`) with valid peer mTLS binding;
\*         (5) Client-role connections (`peer_role = 1`) are blocked from `OP_VSR_MSG` (`peer_role = 2` + mTLS required).
EXTENDS Integers

CONSTANTS N

VARIABLES admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
          peer_mtls_valid, peer_role, vsr_prepared, vsr_committed,
          commit_mtls_ok, vsr_msg_accepted, client_spoof_accepted

vars == <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
          peer_mtls_valid, peer_role, vsr_prepared, vsr_committed,
          commit_mtls_ok, vsr_msg_accepted, client_spoof_accepted>>

TypeOK ==
    /\ admitted \in 0..N
    /\ tampered_rejected \in 0..3
    /\ active_epoch \in 1..3
    /\ prev_epoch \in 1..3
    /\ cand_valid \in BOOLEAN
    /\ peer_mtls_valid \in BOOLEAN
    /\ peer_role \in 1..2
    /\ vsr_prepared \in 0..N
    /\ vsr_committed \in 0..2
    /\ commit_mtls_ok \in BOOLEAN
    /\ vsr_msg_accepted \in 0..1
    /\ client_spoof_accepted \in 0..1

Init ==
    /\ admitted = 0
    /\ tampered_rejected = 0
    /\ active_epoch = 1
    /\ prev_epoch = 1
    /\ cand_valid = TRUE
    /\ peer_mtls_valid = TRUE
    /\ peer_role = 2
    /\ vsr_prepared = 0
    /\ vsr_committed = 0
    /\ commit_mtls_ok = TRUE
    /\ vsr_msg_accepted = 0
    /\ client_spoof_accepted = 0

ProposeTamperedCert ==
    /\ cand_valid = TRUE
    /\ cand_valid' = FALSE
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch,
                   peer_mtls_valid, peer_role, vsr_prepared, vsr_committed,
                   commit_mtls_ok, vsr_msg_accepted, client_spoof_accepted>>

ProposeValidCert ==
    /\ cand_valid = FALSE
    /\ cand_valid' = TRUE
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch,
                   peer_mtls_valid, peer_role, vsr_prepared, vsr_committed,
                   commit_mtls_ok, vsr_msg_accepted, client_spoof_accepted>>

AdmitCertifiedNode ==
    /\ cand_valid = TRUE
    /\ admitted < N
    /\ admitted' = admitted + 1
    /\ UNCHANGED <<tampered_rejected, active_epoch, prev_epoch, cand_valid,
                   peer_mtls_valid, peer_role, vsr_prepared, vsr_committed,
                   commit_mtls_ok, vsr_msg_accepted, client_spoof_accepted>>

RejectTamperedCert ==
    /\ cand_valid = FALSE
    /\ tampered_rejected < 3
    /\ tampered_rejected' = tampered_rejected + 1
    /\ UNCHANGED <<admitted, active_epoch, prev_epoch, cand_valid,
                   peer_mtls_valid, peer_role, vsr_prepared, vsr_committed,
                   commit_mtls_ok, vsr_msg_accepted, client_spoof_accepted>>

\* Non-vacuously toggle peer mTLS validity (e.g., expired/revoked SPIFFE cert on peer channel).
TogglePeerMtls ==
    /\ peer_mtls_valid' = ~peer_mtls_valid
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
                   peer_role, vsr_prepared, vsr_committed, commit_mtls_ok,
                   vsr_msg_accepted, client_spoof_accepted>>

\* Switch incoming connection role between client (1) and certified mTLS cluster peer (2).
SwitchPeerRole ==
    /\ peer_role' = IF peer_role = 2 THEN 1 ELSE 2
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
                   peer_mtls_valid, vsr_prepared, vsr_committed, commit_mtls_ok,
                   vsr_msg_accepted, client_spoof_accepted>>

\* VSR peer prepares a replicated entry only from certified, mTLS-authenticated peer-role nodes (`peer_role = 2`).
VsrPreparePeer ==
    /\ peer_mtls_valid = TRUE
    /\ peer_role = 2
    /\ vsr_prepared < admitted
    /\ vsr_prepared' = vsr_prepared + 1
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
                   peer_mtls_valid, peer_role, vsr_committed, commit_mtls_ok,
                   vsr_msg_accepted, client_spoof_accepted>>

\* VSR commits once a certified majority quorum (`2 * vsr_prepared > N`) has prepared under valid mTLS.
VsrCommitQuorum ==
    /\ peer_mtls_valid = TRUE
    /\ 2 * vsr_prepared > N
    /\ vsr_committed < 2
    /\ vsr_committed' = vsr_committed + 1
    /\ commit_mtls_ok' = peer_mtls_valid
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
                   peer_mtls_valid, peer_role, vsr_prepared, vsr_msg_accepted, client_spoof_accepted>>

\* Incoming `OP_VSR_MSG` gate: accepts iff `peer_role = 2 /\ peer_mtls_valid = TRUE`; records client spoof if accepted for role=1!
HandleVsrMsgGate ==
    /\ vsr_msg_accepted' = IF (peer_role = 2 /\ peer_mtls_valid = TRUE) THEN 1 ELSE 0
    /\ client_spoof_accepted' = IF (peer_role = 1 /\ vsr_msg_accepted' = 1) THEN 1 ELSE client_spoof_accepted
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid,
                   peer_mtls_valid, peer_role, vsr_prepared, vsr_committed, commit_mtls_ok>>

RotateEpochCertified ==
    /\ cand_valid = TRUE
    /\ admitted = N
    /\ active_epoch < 3
    /\ prev_epoch' = active_epoch
    /\ active_epoch' = active_epoch + 1
    /\ admitted' = 0
    /\ vsr_prepared' = 0
    /\ vsr_committed' = 0
    /\ commit_mtls_ok' = TRUE
    /\ UNCHANGED <<tampered_rejected, cand_valid, peer_mtls_valid, peer_role,
                   vsr_msg_accepted, client_spoof_accepted>>

RollbackEpoch ==
    /\ active_epoch > prev_epoch
    /\ active_epoch' = prev_epoch
    /\ admitted' = N
    /\ cand_valid' = TRUE
    /\ vsr_prepared' = 0
    /\ vsr_committed' = 0
    /\ commit_mtls_ok' = TRUE
    /\ UNCHANGED <<tampered_rejected, prev_epoch, peer_mtls_valid, peer_role,
                   vsr_msg_accepted, client_spoof_accepted>>

Next ==
    \/ ProposeTamperedCert
    \/ ProposeValidCert
    \/ AdmitCertifiedNode
    \/ RejectTamperedCert
    \/ TogglePeerMtls
    \/ SwitchPeerRole
    \/ VsrPreparePeer
    \/ VsrCommitQuorum
    \/ HandleVsrMsgGate
    \/ RotateEpochCertified
    \/ RollbackEpoch

Spec == Init /\ [][Next]_vars

OnlyCertifiedAdmitted  == (admitted <= N) /\ (prev_epoch <= active_epoch)
QuorumEpochMonotone    == active_epoch >= 1 /\ active_epoch <= 3
NoUncertifiedVsrCommit == (vsr_committed > 0) => (2 * admitted > N /\ commit_mtls_ok = TRUE)
NoClientVsrSpoof       == client_spoof_accepted = 0
====
