---------------------------- MODULE io_ring ----------------------------
EXTENDS Naturals, FiniteSets

(* Formal model of Goose `stdlib/io_ring.goose` + `packages/http_io/src/io_ring.c`:
   - Registered direct file slots with monotonic ABA generation guards (`s_gen`)
   - `PBUF_RING` provided buffer ownership partition (`RING` -> `CQE` -> `USER` -> `RING`)
   - `RECV_MULTISHOT` (`CQE_F_MORE` keeps `s_rx = 1`) + standalone `SEND`, linked `SEND -> RECV`,
     linked `SEND -> CLOSE`, linked `SEND -> ASYNC_CANCEL(HARDLINK|CQE_SKIP) -> CLOSE`, & `KernelRecvEof`
   - Separate `-ECANCELED` linked-CLOSE CQE vs `IOR_UD_SEND` error CQE re-arming standalone CLOSE
     (ensuring `ClosingAlwaysDrains` is non-tautological and direct slots never leak). *)

CONSTANTS NS, NB, MaxGen

Slots == 1..NS
Bufs  == 1..NB

VARIABLES
    s_state,    \* [Slots -> {"FREE", "ACTIVE", "CLOSING"}]
    s_gen,      \* [Slots -> 0..MaxGen]
    s_rx,       \* [Slots -> 0..1]   1 = RECV SQE armed in kernel
    s_tx,       \* [Slots -> {"NONE", "SEND", "SEND_RECV", "SEND_CLOSE", "SEND_CANCEL_CLOSE"}]
    s_close_sq, \* [Slots -> 0..1]   1 = standalone or linked CLOSE SQE armed in kernel
    s_send_err, \* [Slots -> 0..1]   1 = SEND error CQE pending reap (re-arms standalone CLOSE)
    s_close_can,\* [Slots -> 0..1]   1 = linked CLOSE -ECANCELED CQE pending reap (must be ignored)
    b_owner,    \* [Bufs  -> {"RING", "CQE", "USER"}]
    cqe_buf,    \* [Bufs  -> 0..NS]
    cqe_bgen,   \* [Bufs  -> 0..MaxGen]
    stale_cqe,  \* [Slots -> 0..MaxGen]
    ka_done,
    close_done,
    cancel_close_done,
    err_cancel,
    aba_drops

vars == <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err, s_close_can,
          b_owner, cqe_buf, cqe_bgen, stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

Init ==
    /\ s_state     = [s \in Slots |-> "FREE"]
    /\ s_gen       = [s \in Slots |-> 0]
    /\ s_rx        = [s \in Slots |-> 0]
    /\ s_tx        = [s \in Slots |-> "NONE"]
    /\ s_close_sq  = [s \in Slots |-> 0]
    /\ s_send_err  = [s \in Slots |-> 0]
    /\ s_close_can = [s \in Slots |-> 0]
    /\ b_owner     = [b \in Bufs  |-> "RING"]
    /\ cqe_buf     = [b \in Bufs  |-> 0]
    /\ cqe_bgen    = [b \in Bufs  |-> 0]
    /\ stale_cqe   = [s \in Slots |-> 0]
    /\ ka_done           = 0
    /\ close_done        = 0
    /\ cancel_close_done = 0
    /\ err_cancel        = 0
    /\ aba_drops         = 0

\* 1. Multishot ACCEPT_DIRECT allocates a FREE direct slot, bumps generation, and arms RECV.
AcceptDirect(s) ==
    /\ s_state[s] = "FREE"
    /\ s_gen[s] < MaxGen
    /\ s_state' = [s_state EXCEPT ![s] = "ACTIVE"]
    /\ s_gen'   = [s_gen   EXCEPT ![s] = @ + 1]
    /\ s_rx'    = [s_rx    EXCEPT ![s] = 1]
    /\ UNCHANGED <<s_tx, s_close_sq, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 2a. Kernel completes a one-shot armed RECV (`!CQE_F_MORE`: disarms `s_rx`, `RING -> CQE`).
\*     Allowed in `CLOSING` too so in-flight multishot RECV races against `SEND_CANCEL_CLOSE` (reaching `-ENOENT` hardlink!).
KernelRecvOk(s, b) ==
    /\ s_state[s] \in {"ACTIVE", "CLOSING"}
    /\ s_rx[s] = 1
    /\ b_owner[b] = "RING"
    /\ s_rx'     = [s_rx     EXCEPT ![s] = 0]
    /\ b_owner'  = [b_owner  EXCEPT ![b] = "CQE"]
    /\ cqe_buf'  = [cqe_buf  EXCEPT ![b] = s]
    /\ cqe_bgen' = [cqe_bgen EXCEPT ![b] = s_gen[s]]
    /\ UNCHANGED <<s_state, s_gen, s_tx, s_close_sq, s_send_err, s_close_can,
                   stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 2b. Kernel completes a multishot RECV (`CQE_F_MORE`: `s_rx` stays 1, `RING -> CQE`).
KernelRecvMoreOk(s, b) ==
    /\ s_state[s] \in {"ACTIVE", "CLOSING"}
    /\ s_rx[s] = 1
    /\ b_owner[b] = "RING"
    /\ b_owner'  = [b_owner  EXCEPT ![b] = "CQE"]
    /\ cqe_buf'  = [cqe_buf  EXCEPT ![b] = s]
    /\ cqe_bgen' = [cqe_bgen EXCEPT ![b] = s_gen[s]]
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err, s_close_can,
                   stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 3. Kernel completes an armed RECV with EOF (res = 0) -> arms standalone CLOSE if ACTIVE & idle, or disarms `s_rx` in CLOSING.
KernelRecvEof(s) ==
    /\ s_rx[s] = 1
    /\ IF s_state[s] = "ACTIVE"
       THEN /\ s_tx[s] = "NONE"
            /\ s_close_sq[s] = 0
            /\ s_rx'       = [s_rx       EXCEPT ![s] = 0]
            /\ s_state'    = [s_state    EXCEPT ![s] = "CLOSING"]
            /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 1]
            /\ UNCHANGED <<s_gen, s_tx, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                           stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>
       ELSE /\ s_state[s] = "CLOSING"
            /\ s_rx' = [s_rx EXCEPT ![s] = 0]
            /\ UNCHANGED <<s_state, s_gen, s_tx, s_close_sq, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                           stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 4. Userspace reaps RECV CQE: matching gen -> linear RxLease (`CQE -> USER`); stale -> recycle to `RING`.
ReapRecvCqe(b) ==
    /\ b_owner[b] = "CQE"
    /\ LET s == cqe_buf[b]
           g == cqe_bgen[b]
       IN IF s_state[s] = "ACTIVE" /\ s_gen[s] = g
          THEN /\ b_owner'  = [b_owner  EXCEPT ![b] = "USER"]
               /\ cqe_buf'  = [cqe_buf  EXCEPT ![b] = 0]
               /\ cqe_bgen' = [cqe_bgen EXCEPT ![b] = 0]
               /\ UNCHANGED <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err, s_close_can,
                              stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>
          ELSE /\ b_owner'   = [b_owner  EXCEPT ![b] = "RING"]
               /\ cqe_buf'   = [cqe_buf  EXCEPT ![b] = 0]
               /\ cqe_bgen'  = [cqe_bgen EXCEPT ![b] = 0]
               /\ aba_drops' = IF aba_drops < 1 THEN 1 ELSE aba_drops
               /\ UNCHANGED <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err, s_close_can,
                              stale_cqe, ka_done, close_done, cancel_close_done, err_cancel>>

\* 5. Linear RxLease consumed -> buffer returned to PBUF_RING (`USER -> RING`).
ReleaseRxLease(b) ==
    /\ b_owner[b] = "USER"
    /\ b_owner' = [b_owner EXCEPT ![b] = "RING"]
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err, s_close_can,
                   cqe_buf, cqe_bgen, stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 6. Standalone SEND (e.g. server push / WriteAck while RECV may already be armed).
SubmitSend(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_tx[s] = "NONE"
    /\ s_send_err[s] = 0
    /\ s_tx' = [s_tx EXCEPT ![s] = "SEND"]
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_close_sq, s_send_err, s_close_can,
                   b_owner, cqe_buf, cqe_bgen, stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

KernelSendOk(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_tx[s] = "SEND"
    /\ s_tx' = [s_tx EXCEPT ![s] = "NONE"]
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_close_sq, s_send_err, s_close_can,
                   b_owner, cqe_buf, cqe_bgen, stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 7. Linked `SEND -> RECV` on an idle active slot.
SubmitSendRecv(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_rx[s] = 0
    /\ s_tx[s] = "NONE"
    /\ s_send_err[s] = 0
    /\ s_tx' = [s_tx EXCEPT ![s] = "SEND_RECV"]
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_close_sq, s_send_err, s_close_can,
                   b_owner, cqe_buf, cqe_bgen, stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 8a. Linked `SEND -> CLOSE` (Connection: close / Churn when RECV is disarmed).
SubmitSendClose(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_rx[s] = 0
    /\ s_tx[s] = "NONE"
    /\ s_send_err[s] = 0
    /\ s_close_sq[s] = 0
    /\ s_state'    = [s_state    EXCEPT ![s] = "CLOSING"]
    /\ s_tx'       = [s_tx       EXCEPT ![s] = "SEND_CLOSE"]
    /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 1]
    /\ UNCHANGED <<s_gen, s_rx, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 8b. Linked `SEND -> ASYNC_CANCEL(HARDLINK|CQE_SKIP) -> CLOSE` when `RECV_MULTISHOT` is armed!
SubmitSendCancelClose(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_rx[s] = 1
    /\ s_tx[s] = "NONE"
    /\ s_send_err[s] = 0
    /\ s_close_sq[s] = 0
    /\ s_state'    = [s_state    EXCEPT ![s] = "CLOSING"]
    /\ s_tx'       = [s_tx       EXCEPT ![s] = "SEND_CANCEL_CLOSE"]
    /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 1]
    /\ UNCHANGED <<s_gen, s_rx, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 9. Happy path: linked `SEND -> RECV` completes and arms RECV.
KernelSendRecvOk(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_tx[s] = "SEND_RECV"
    /\ s_tx'    = [s_tx EXCEPT ![s] = "NONE"]
    /\ s_rx'    = [s_rx EXCEPT ![s] = 1]
    /\ ka_done' = IF ka_done < 1 THEN 1 ELSE ka_done
    /\ UNCHANGED <<s_state, s_gen, s_close_sq, s_send_err, s_close_can,
                   b_owner, cqe_buf, cqe_bgen, stale_cqe, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 10a. Happy path: linked `SEND -> CLOSE` completes SEND and runs linked CLOSE, freeing slot.
KernelSendCloseOk(s) ==
    /\ s_state[s] = "CLOSING"
    /\ s_tx[s] = "SEND_CLOSE"
    /\ s_close_sq[s] = 1
    /\ s_tx'       = [s_tx       EXCEPT ![s] = "NONE"]
    /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 0]
    /\ s_state'    = [s_state    EXCEPT ![s] = "FREE"]
    /\ close_done' = IF close_done < 1 THEN 1 ELSE close_done
    /\ UNCHANGED <<s_gen, s_rx, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   stale_cqe, ka_done, cancel_close_done, err_cancel, aba_drops>>

\* 10b. Happy path: linked `SEND -> ASYNC_CANCEL(HARDLINK) -> CLOSE` completes SEND, cancels armed
\*      multishot RECV (tagging any in-flight CQE stale), and runs hardlinked CLOSE even on `-ENOENT`.
KernelSendCancelCloseOk(s) ==
    /\ s_state[s] = "CLOSING"
    /\ s_tx[s] = "SEND_CANCEL_CLOSE"
    /\ s_close_sq[s] = 1
    /\ s_tx'              = [s_tx       EXCEPT ![s] = "NONE"]
    /\ s_close_sq'        = [s_close_sq EXCEPT ![s] = 0]
    /\ stale_cqe'         = [stale_cqe  EXCEPT ![s] = IF s_rx[s] = 1 THEN s_gen[s] ELSE @]
    /\ s_rx'              = [s_rx       EXCEPT ![s] = 0]
    /\ s_state'           = [s_state    EXCEPT ![s] = "FREE"]
    /\ cancel_close_done' = IF cancel_close_done < 1 THEN 1 ELSE cancel_close_done
    /\ UNCHANGED <<s_gen, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   ka_done, close_done, err_cancel, aba_drops>>

\* 11a. Error path: kernel fails SEND -> emits SEND error CQE; if linked CLOSE existed, cancels it (`-ECANCELED`).
KernelSendFail(s) ==
    /\ s_tx[s] \in {"SEND", "SEND_RECV", "SEND_CLOSE", "SEND_CANCEL_CLOSE"}
    /\ s_send_err[s] = 0
    /\ s_tx'        = [s_tx        EXCEPT ![s] = "NONE"]
    /\ s_send_err'  = [s_send_err  EXCEPT ![s] = 1]
    /\ s_close_sq'  = [s_close_sq  EXCEPT ![s] = 0]
    /\ s_close_can' = [s_close_can EXCEPT ![s] = IF s_tx[s] \in {"SEND_CLOSE", "SEND_CANCEL_CLOSE"} THEN 1 ELSE @]
    /\ UNCHANGED <<s_state, s_gen, s_rx, b_owner, cqe_buf, cqe_bgen, stale_cqe,
                   ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 11b. Userspace reaps SEND error CQE -> transitions to CLOSING, cancels/tags any armed RECV as stale,
\*      and re-arms standalone CLOSE.
ReapSendErr(s) ==
    /\ s_send_err[s] = 1
    /\ s_send_err' = [s_send_err EXCEPT ![s] = 0]
    /\ s_state'    = [s_state    EXCEPT ![s] = "CLOSING"]
    /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 1]
    /\ stale_cqe'  = [stale_cqe  EXCEPT ![s] = IF s_rx[s] = 1 THEN s_gen[s] ELSE @]
    /\ s_rx'       = [s_rx       EXCEPT ![s] = 0]
    /\ err_cancel' = IF err_cancel < 1 THEN 1 ELSE err_cancel
    /\ UNCHANGED <<s_gen, s_tx, s_close_can, b_owner, cqe_buf, cqe_bgen, ka_done, close_done, cancel_close_done, aba_drops>>

\* 11c. Userspace reaps linked CLOSE `-ECANCELED` CQE -> ignored cleanly (must NOT free slot!).
ReapCloseCanceled(s) ==
    /\ s_close_can[s] = 1
    /\ s_close_can' = [s_close_can EXCEPT ![s] = 0]
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err,
                   b_owner, cqe_buf, cqe_bgen, stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 12. Userspace explicitly closes an idle active slot -> arms standalone CLOSE and tags stale RECV gen.
SubmitClose(s) ==
    /\ s_state[s] = "ACTIVE"
    /\ s_tx[s] = "NONE"
    /\ s_send_err[s] = 0
    /\ s_close_sq[s] = 0
    /\ s_state'    = [s_state    EXCEPT ![s] = "CLOSING"]
    /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 1]
    /\ stale_cqe'  = [stale_cqe  EXCEPT ![s] = IF s_rx[s] = 1 THEN s_gen[s] ELSE @]
    /\ s_rx'       = [s_rx       EXCEPT ![s] = 0]
    /\ UNCHANGED <<s_gen, s_tx, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 13. Standalone CLOSE completes -> frees direct slot.
KernelCloseOk(s) ==
    /\ s_state[s] = "CLOSING"
    /\ s_tx[s] = "NONE"
    /\ s_send_err[s] = 0
    /\ s_close_sq[s] = 1
    /\ s_close_sq' = [s_close_sq EXCEPT ![s] = 0]
    /\ s_state'    = [s_state    EXCEPT ![s] = "FREE"]
    /\ UNCHANGED <<s_gen, s_rx, s_tx, s_send_err, s_close_can, b_owner, cqe_buf, cqe_bgen,
                   stale_cqe, ka_done, close_done, cancel_close_done, err_cancel, aba_drops>>

\* 14. Stale CQE from a prior generation arrives after close/reuse -> dropped safely by gen guard!
DropStaleCqe(s) ==
    /\ stale_cqe[s] > 0
    /\ (s_state[s] /= "ACTIVE" \/ s_gen[s] /= stale_cqe[s])
    /\ stale_cqe' = [stale_cqe EXCEPT ![s] = 0]
    /\ aba_drops' = IF aba_drops < 1 THEN 1 ELSE aba_drops
    /\ UNCHANGED <<s_state, s_gen, s_rx, s_tx, s_close_sq, s_send_err, s_close_can,
                   b_owner, cqe_buf, cqe_bgen, ka_done, close_done, cancel_close_done, err_cancel>>

Next ==
    \/ \E s \in Slots :
        \/ AcceptDirect(s)
        \/ KernelRecvEof(s)
        \/ SubmitSend(s)
        \/ KernelSendOk(s)
        \/ SubmitSendRecv(s)
        \/ SubmitSendClose(s)
        \/ SubmitSendCancelClose(s)
        \/ KernelSendRecvOk(s)
        \/ KernelSendCloseOk(s)
        \/ KernelSendCancelCloseOk(s)
        \/ KernelSendFail(s)
        \/ ReapSendErr(s)
        \/ ReapCloseCanceled(s)
        \/ SubmitClose(s)
        \/ KernelCloseOk(s)
        \/ DropStaleCqe(s)
    \/ \E s \in Slots, b \in Bufs : KernelRecvOk(s, b) \/ KernelRecvMoreOk(s, b)
    \/ \E b \in Bufs : ReapRecvCqe(b) \/ ReleaseRxLease(b)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
    /\ s_state     \in [Slots -> {"FREE", "ACTIVE", "CLOSING"}]
    /\ s_gen       \in [Slots -> 0..MaxGen]
    /\ s_rx        \in [Slots -> 0..1]
    /\ s_tx        \in [Slots -> {"NONE", "SEND", "SEND_RECV", "SEND_CLOSE", "SEND_CANCEL_CLOSE"}]
    /\ s_close_sq  \in [Slots -> 0..1]
    /\ s_send_err  \in [Slots -> 0..1]
    /\ s_close_can \in [Slots -> 0..1]
    /\ b_owner     \in [Bufs  -> {"RING", "CQE", "USER"}]
    /\ cqe_buf     \in [Bufs  -> 0..NS]
    /\ cqe_bgen    \in [Bufs  -> 0..MaxGen]
    /\ stale_cqe   \in [Slots -> 0..MaxGen]

\* Every PBUF_RING buffer is in a valid strict partition (no UAF, no double-free, no orphaned CQE).
BufOwnershipExact ==
    \A b \in Bufs :
        /\ (b_owner[b] = "CQE") <=> (cqe_buf[b] /= 0 /\ cqe_bgen[b] > 0)
        /\ (b_owner[b] /= "CQE") => (cqe_buf[b] = 0 /\ cqe_bgen[b] = 0)

\* A FREE direct slot never has in-flight RX, TX, CLOSE, or pending SEND error CQE.
FreeSlotQuiescent ==
    \A s \in Slots :
        s_state[s] = "FREE" => (s_rx[s] = 0 /\ s_tx[s] = "NONE" /\ s_close_sq[s] = 0 /\ s_send_err[s] = 0)

\* A CLOSING slot always has either an armed CLOSE SQE or a pending SEND_ERR CQE that re-arms CLOSE.
ClosingAlwaysDrains ==
    \A s \in Slots :
        s_state[s] = "CLOSING" => (s_close_sq[s] = 1 \/ s_send_err[s] = 1)

\* Active slots always have a positive ABA generation.
ActiveHasPositiveGen ==
    \A s \in Slots :
        s_state[s] /= "FREE" => s_gen[s] > 0

\* Non-vacuous reachability checks (`@sometimes`).
\* @sometimes
SometimesLinkedKA      == ka_done > 0
\* @sometimes
SometimesLinkedClose   == close_done > 0
\* @sometimes
SometimesCancelClose   == cancel_close_done > 0
\* @sometimes
SometimesSendErrCancel == err_cancel > 0
\* @sometimes
SometimesAbaDrop       == aba_drops > 0
========================================================================
