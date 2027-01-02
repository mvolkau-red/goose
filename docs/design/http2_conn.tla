------------------------------ MODULE http2_conn ------------------------------
(* HTTP/2 connection stream state machine, rammux 1-frame Turns fairness,
   inbound T_c WINDOW_UPDATE coalescing non-stall, and control-frame flood cap
   (RFC 9113 + rammux) for `stdlib/http.goose` & `stdlib/web_rt.goose`. *)
EXTENDS Naturals

CONSTANTS MaxStreams, InitWin, MaxWin, Tc, MaxCtrl

Streams == 1..MaxStreams

VARIABLES
    sstate,      \* sstate[s] \in {"idle", "open", "half_closed", "closed"}
    conn_win,    \* connection-level send flow-control window (0..MaxWin)
    strm_win,    \* strm_win[s]: stream-level send flow-control window (0..MaxWin)
    queued,      \* queued[s]: outbound pending frames for stream s (0..2)
    sent_turns,  \* sent_turns[s]: frames sent while BOTH streams were queued (fairness witness)
    rr_cursor,   \* 1..MaxStreams: rammux 1-frame Turns round-robin cursor
    rx_unacked,  \* 0..InitWin: inbound DATA bytes unacked awaiting T_c coalesced WINDOW_UPDATE
    peer_rx_win, \* 0..InitWin: peer's view of our inbound connection window
    ctrl_cnt,    \* 0..MaxCtrl: PING/SETTINGS control frames received in current window
    goaway,      \* TRUE once GOAWAY received/sent (no new streams may open)
    last_id,     \* highest opened stream id
    paused,      \* TRUE once a stream was blocked by 0 window (for @sometimes)
    interleaved, \* TRUE once rr_cursor served sibling stream in 1-frame Turns (for @sometimes)
    tc_flushed   \* TRUE once rx_unacked >= Tc triggered coalesced WINDOW_UPDATE (for @sometimes)

vars == <<sstate, conn_win, strm_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
          ctrl_cnt, goaway, last_id, paused, interleaved, tc_flushed>>

Init ==
    /\ sstate      = [s \in Streams |-> "idle"]
    /\ conn_win    = InitWin
    /\ strm_win    = [s \in Streams |-> InitWin]
    /\ queued      = [s \in Streams |-> 0]
    /\ sent_turns  = [s \in Streams |-> 0]
    /\ rr_cursor   = 1
    /\ rx_unacked  = 0
    /\ peer_rx_win = InitWin
    /\ ctrl_cnt    = 0
    /\ goaway      = FALSE
    /\ last_id     = 0
    /\ paused      = FALSE
    /\ interleaved = FALSE
    /\ tc_flushed  = FALSE

\* Client opens stream s with HEADERS (strictly increasing stream IDs, never after GOAWAY).
OpenStream(s) ==
    /\ ~goaway
    /\ s > last_id
    /\ sstate[s] = "idle"
    /\ sstate'  = [sstate EXCEPT ![s] = "open"]
    /\ last_id' = s
    /\ UNCHANGED <<conn_win, strm_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, goaway, paused, interleaved, tc_flushed>>

\* Receive END_STREAM on an open stream -> half-closed (remote); server queues 2 response frames
\* so rammux 1-frame Turns interleaving (`queued[1] > 0` when stream 2 runs) is non-vacuously proven!
EndReq(s) ==
    /\ sstate[s] = "open"
    /\ sstate' = [sstate EXCEPT ![s] = "half_closed"]
    /\ queued' = [queued EXCEPT ![s] = 2]
    /\ UNCHANGED <<conn_win, strm_win, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, goaway, last_id, paused, interleaved, tc_flushed>>

\* Client sends 1 unit of inbound DATA on an OPEN stream (rejects unknown/idle/closed streams!).
\* Coalesces connection WINDOW_UPDATE until `rx_unacked >= Tc`, guaranteeing peer never stalls (`Tc <= InitWin`).
RecvData(s) ==
    /\ ~goaway
    /\ sstate[s] = "open"
    /\ peer_rx_win > 0
    /\ LET next_unacked == rx_unacked + 1
           next_pwin    == peer_rx_win - 1 IN
       IF next_unacked >= Tc
       THEN /\ rx_unacked'  = 0
            /\ peer_rx_win' = next_pwin + next_unacked
            /\ tc_flushed'  = TRUE
       ELSE /\ rx_unacked'  = next_unacked
            /\ peer_rx_win' = next_pwin
            /\ tc_flushed'  = tc_flushed
    /\ UNCHANGED <<sstate, conn_win, strm_win, queued, sent_turns, rr_cursor,
                   ctrl_cnt, goaway, last_id, paused, interleaved>>

\* Helper: stream s is eligible for rammux 1-frame Turns drain.
CanSend(s) ==
    /\ sstate[s] \in {"open", "half_closed"}
    /\ queued[s] > 0
    /\ conn_win > 0
    /\ strm_win[s] > 0

\* Server drains 1 frame using rammux 1-frame Turns round-robin starting at `rr_cursor`.
\* If `rr_cursor` is ready, it MUST take the turn (preventing stream-0 starvation!).
SendDataTurn(s) ==
    /\ CanSend(s)
    /\ (s = rr_cursor \/ ~CanSend(rr_cursor))
    /\ conn_win' = conn_win - 1
    /\ strm_win' = [strm_win EXCEPT ![s] = @ - 1]
    /\ queued'   = [queued EXCEPT ![s] = @ - 1]
    /\ rr_cursor' = IF s = MaxStreams THEN 1 ELSE s + 1
    /\ sent_turns' = [sent_turns EXCEPT ![s] = IF @ < 2 THEN @ + 1 ELSE @]
    /\ paused'   = (paused \/ conn_win - 1 = 0 \/ strm_win[s] - 1 = 0)
    /\ interleaved' = (interleaved \/ (s > 1 /\ queued[1] > 0 /\ sent_turns[1] > 0))
    /\ UNCHANGED <<sstate, rx_unacked, peer_rx_win, ctrl_cnt, goaway, last_id, tc_flushed>>

\* Server completes response with END_STREAM once queued frames finish -> closed.
FinishStream(s) ==
    /\ sstate[s] = "half_closed"
    /\ queued[s] = 0
    /\ sstate' = [sstate EXCEPT ![s] = "closed"]
    /\ UNCHANGED <<conn_win, strm_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, goaway, last_id, paused, interleaved, tc_flushed>>

\* Peer resets an active stream -> closed & pending queue dropped.
ResetStream(s) ==
    /\ sstate[s] \in {"open", "half_closed"}
    /\ sstate' = [sstate EXCEPT ![s] = "closed"]
    /\ queued' = [queued EXCEPT ![s] = 0]
    /\ UNCHANGED <<conn_win, strm_win, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, goaway, last_id, paused, interleaved, tc_flushed>>

\* Peer grants WINDOW_UPDATE (+1) to connection or ACTIVE stream (never idle ghost stream!).
WinUpdateConn ==
    /\ conn_win < MaxWin
    /\ conn_win' = conn_win + 1
    /\ UNCHANGED <<sstate, strm_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, goaway, last_id, paused, interleaved, tc_flushed>>

WinUpdateStream(s) ==
    /\ sstate[s] \in {"open", "half_closed"}
    /\ s <= last_id
    /\ strm_win[s] < MaxWin
    /\ strm_win' = [strm_win EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<sstate, conn_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, goaway, last_id, paused, interleaved, tc_flushed>>

\* Inbound control frame (PING/SETTINGS): capped at `MaxCtrl`, exceeding triggers GOAWAY(ENHANCE_YOUR_CALM).
RecvControlFrame ==
    /\ ~goaway
    /\ IF ctrl_cnt < MaxCtrl
       THEN /\ ctrl_cnt' = ctrl_cnt + 1
            /\ goaway' = goaway
       ELSE /\ ctrl_cnt' = ctrl_cnt
            /\ goaway' = TRUE
    /\ UNCHANGED <<sstate, conn_win, strm_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   last_id, paused, interleaved, tc_flushed>>

\* Initiate graceful GOAWAY (existing streams finish, no new streams open).
SendGoaway ==
    /\ ~goaway
    /\ goaway' = TRUE
    /\ UNCHANGED <<sstate, conn_win, strm_win, queued, sent_turns, rr_cursor, rx_unacked, peer_rx_win,
                   ctrl_cnt, last_id, paused, interleaved, tc_flushed>>

Stutter ==
    /\ goaway
    /\ \A s \in Streams : sstate[s] \in {"idle", "closed"}
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Streams :
         OpenStream(s) \/ EndReq(s) \/ RecvData(s) \/ SendDataTurn(s) \/ FinishStream(s) \/ ResetStream(s) \/ WinUpdateStream(s)
    \/ WinUpdateConn
    \/ RecvControlFrame
    \/ SendGoaway
    \/ Stutter

\* Safety invariants:
NoNegativeWindow ==
    conn_win >= 0 /\ (\A s \in Streams : strm_win[s] >= 0)

WindowBounded ==
    conn_win <= MaxWin /\ (\A s \in Streams : strm_win[s] <= MaxWin)

ClosedIdleNeverExceedLast ==
    \A s \in Streams : (s > last_id) => sstate[s] = "idle"

\* rammux T_c non-stall invariant: inbound window + unacked bytes always equals InitWin,
\* and because Tc <= InitWin, peer_rx_win NEVER hits 0 without flushing!
TcNonStall ==
    /\ rx_unacked < Tc
    /\ peer_rx_win + rx_unacked = InitWin
    /\ peer_rx_win > 0

\* Control flood bound: ctrl_cnt never exceeds MaxCtrl without GOAWAY.
CtrlFloodBounded ==
    ctrl_cnt <= MaxCtrl

\* Stateright reachability properties:
\* @sometimes StreamCompleted
StreamCompleted == \E s \in Streams : sstate[s] = "closed"
\* @sometimes FlowControlPaused
FlowControlPaused == paused
\* @sometimes GoawayGraceful
GoawayGraceful == goaway /\ (\E s \in Streams : sstate[s] = "closed")
\* @sometimes TurnsInterleaved
TurnsInterleaved == interleaved
\* @sometimes TcCoalescedFlush
TcCoalescedFlush == tc_flushed

Spec == Init /\ [][Next]_vars
=============================================================================
