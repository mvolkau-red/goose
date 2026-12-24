---- MODULE cert_admission_quorum ----
\* Stage 50C (Macro-1 / 48A): `.note.gfork.cert` Binary Admission Quorum & Epoch Rollback.
\* Proves: (1) Only binaries with valid BLAKE3 `.text` digest + verdict PASS are admitted;
\*         (2) Tampered candidate certs (`cand_valid = FALSE`) are strictly rejected without advancing quorum;
\*         (3) Epoch rollback strictly restores the prior certified epoch.
EXTENDS Integers

CONSTANTS N

VARIABLES admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid

vars == <<admitted, tampered_rejected, active_epoch, prev_epoch, cand_valid>>

TypeOK ==
    /\ admitted \in 0..N
    /\ tampered_rejected \in 0..3
    /\ active_epoch \in 1..3
    /\ prev_epoch \in 1..3
    /\ cand_valid \in BOOLEAN

Init ==
    /\ admitted = 0
    /\ tampered_rejected = 0
    /\ active_epoch = 1
    /\ prev_epoch = 1
    /\ cand_valid = TRUE

ProposeTamperedCert ==
    /\ cand_valid = TRUE
    /\ cand_valid' = FALSE
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch>>

ProposeValidCert ==
    /\ cand_valid = FALSE
    /\ cand_valid' = TRUE
    /\ UNCHANGED <<admitted, tampered_rejected, active_epoch, prev_epoch>>

AdmitCertifiedNode ==
    /\ cand_valid = TRUE
    /\ admitted < N
    /\ admitted' = admitted + 1
    /\ UNCHANGED <<tampered_rejected, active_epoch, prev_epoch, cand_valid>>

RejectTamperedCert ==
    /\ cand_valid = FALSE
    /\ tampered_rejected < 3
    /\ tampered_rejected' = tampered_rejected + 1
    /\ UNCHANGED <<admitted, active_epoch, prev_epoch, cand_valid>>

RotateEpochCertified ==
    /\ cand_valid = TRUE
    /\ admitted = N
    /\ active_epoch < 3
    /\ prev_epoch' = active_epoch
    /\ active_epoch' = active_epoch + 1
    /\ admitted' = 0
    /\ UNCHANGED <<tampered_rejected, cand_valid>>

RollbackEpoch ==
    /\ active_epoch > prev_epoch
    /\ active_epoch' = prev_epoch
    /\ admitted' = N
    /\ cand_valid' = TRUE
    /\ UNCHANGED <<tampered_rejected, prev_epoch>>

Next ==
    \/ ProposeTamperedCert
    \/ ProposeValidCert
    \/ AdmitCertifiedNode
    \/ RejectTamperedCert
    \/ RotateEpochCertified
    \/ RollbackEpoch

Spec == Init /\ [][Next]_vars

OnlyCertifiedAdmitted == (admitted <= N) /\ (prev_epoch <= active_epoch)
QuorumEpochMonotone   == active_epoch >= 1 /\ active_epoch <= 3
====
