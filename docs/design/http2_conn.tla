------------------------------ MODULE http2_conn ------------------------------
(* HTTP/2 connection stream state machine & flow-control window safety model
   (RFC 9113 subset) for Goose's Fourneau-class `stdlib/http.goose` codec. *)
EXTENDS Naturals

CONSTANTS MaxStreams, InitWin, MaxWin

Streams == 1..MaxStreams

VARIABLES
    sstate,     \* sstate[s] \in {"idle", "open", "half_closed", "closed"}
    conn_win,   \* connection-level send flow-control window (0..MaxWin)
    strm_win,   \* strm_win[s]: stream-level send flow-control window (0..MaxWin)
    goaway,     \* TRUE once GOAWAY received/sent (no new streams may open)
    last_id,    \* highest opened stream id
    paused      \* TRUE once a stream was blocked by 0 window (for @sometimes)

vars == <<sstate, conn_win, strm_win, goaway, last_id, paused>>

Init ==
    /\ sstate   = [s \in Streams |-> "idle"]
    /\ conn_win = InitWin
    /\ strm_win = [s \in Streams |-> InitWin]
    /\ goaway   = FALSE
    /\ last_id  = 0
    /\ paused   = FALSE

\* Client opens stream s with HEADERS (strictly increasing stream IDs, never after GOAWAY).
OpenStream(s) ==
    /\ ~goaway
    /\ s > last_id
    /\ sstate[s] = "idle"
    /\ sstate'  = [sstate EXCEPT ![s] = "open"]
    /\ last_id' = s
    /\ UNCHANGED <<conn_win, strm_win, goaway, paused>>

\* Receive END_STREAM on an open stream -> half-closed (remote); server can now send DATA.
EndReq(s) ==
    /\ sstate[s] = "open"
    /\ sstate' = [sstate EXCEPT ![s] = "half_closed"]
    /\ UNCHANGED <<conn_win, strm_win, goaway, last_id, paused>>

\* Server sends 1 unit of DATA on half-closed or open stream (requires positive conn & stream windows).
SendData(s) ==
    /\ sstate[s] \in {"open", "half_closed"}
    /\ conn_win > 0
    /\ strm_win[s] > 0
    /\ conn_win' = conn_win - 1
    /\ strm_win' = [strm_win EXCEPT ![s] = @ - 1]
    /\ paused'   = (paused \/ conn_win - 1 = 0 \/ strm_win[s] - 1 = 0)
    /\ UNCHANGED <<sstate, goaway, last_id>>

\* Server completes response with END_STREAM -> closed.
FinishStream(s) ==
    /\ sstate[s] = "half_closed"
    /\ sstate' = [sstate EXCEPT ![s] = "closed"]
    /\ UNCHANGED <<conn_win, strm_win, goaway, last_id, paused>>

\* Peer resets an active stream -> closed.
ResetStream(s) ==
    /\ sstate[s] \in {"open", "half_closed"}
    /\ sstate' = [sstate EXCEPT ![s] = "closed"]
    /\ UNCHANGED <<conn_win, strm_win, goaway, last_id, paused>>

\* Peer grants WINDOW_UPDATE (+1) to connection or active stream, respecting MaxWin.
WinUpdateConn ==
    /\ conn_win < MaxWin
    /\ conn_win' = conn_win + 1
    /\ UNCHANGED <<sstate, strm_win, goaway, last_id, paused>>

WinUpdateStream(s) ==
    /\ sstate[s] \in {"open", "half_closed"}
    /\ strm_win[s] < MaxWin
    /\ strm_win' = [strm_win EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<sstate, conn_win, goaway, last_id, paused>>

\* Initiate graceful GOAWAY (existing streams finish, no new streams open).
SendGoaway ==
    /\ ~goaway
    /\ goaway' = TRUE
    /\ UNCHANGED <<sstate, conn_win, strm_win, last_id, paused>>

Stutter ==
    /\ goaway
    /\ \A s \in Streams : sstate[s] \in {"idle", "closed"}
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Streams :
         OpenStream(s) \/ EndReq(s) \/ SendData(s) \/ FinishStream(s) \/ ResetStream(s) \/ WinUpdateStream(s)
    \/ WinUpdateConn
    \/ SendGoaway
    \/ Stutter

\* Safety invariants:
NoNegativeWindow ==
    conn_win >= 0 /\ (\A s \in Streams : strm_win[s] >= 0)

WindowBounded ==
    conn_win <= MaxWin /\ (\A s \in Streams : strm_win[s] <= MaxWin)

ClosedIdleNeverExceedLast ==
    \A s \in Streams : (s > last_id) => sstate[s] = "idle"

\* Stateright reachability properties:
\* @sometimes StreamCompleted
StreamCompleted == \E s \in Streams : sstate[s] = "closed"
\* @sometimes FlowControlPaused
FlowControlPaused == paused
\* @sometimes GoawayGraceful
GoawayGraceful == goaway /\ (\E s \in Streams : sstate[s] = "closed")

Spec == Init /\ [][Next]_vars
=============================================================================
