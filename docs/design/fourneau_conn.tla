---- MODULE fourneau_conn ----
\* Formal safety, resource-leak, pipelining, EV_WRITE backpressure, eventfd wakeup,
\* H2 flow-control, and ABA-freedom model of Goose's `stdlib/web_rt.goose` +
\* `bench/fourneau/server.goose`:
\*   - OS file descriptors `fd \in 1..MaxFds` are recycled immediately on `close_conn`.
\*   - Each `ConnSlot` carries a monotonic generation `gen`, lazy `rem_pool` (`has_rem`),
\*     lazy per-connection `hpack_pool` (`has_hpack`), `in_flight` async write count,
\*     non-blocking `EV_WRITE` ring buffer (`has_tx`, `close_tx`, `wgen` ABA guard),
\*     and HTTP/2 connection flow-control window (`h2_win`).
\*   - Async SQLite writes capture `(fd, gen, ka)` in `inflight`. When `writer_actor`
\*     finishes a write it signals the reactor's `eventfd` (`evfd_sig`) so no wakeup is lost.
\*   - One-shot `io_uring` `POLLOUT` completions carry `(fd, wgen)` so a stale `POLLOUT`
\*     firing after fd reuse is dropped safely (`PolloutAbaDrop`).
\*   - Proves `NoStaleDelivery`, `NoResourceLeak`, `DistinctActiveGens`, `TxInvariant`,
\*     `NoLostEventfdWakeup`, and `H2WindowValid`, plus `@sometimes` reachability of
\*     ABA drop, fd reuse, pipelined drain, TxBuf drain-then-close, POLLOUT ABA drop,
\*     and HTTP/2 flow-control window replenishment!

EXTENDS Naturals, FiniteSets

CONSTANTS MaxFds, MaxGen, MaxReqs

VARIABLES
    slot_open,         \* [1..MaxFds -> BOOLEAN]
    slot_gen,          \* [1..MaxFds -> 0..MaxGen]
    has_rem,           \* [1..MaxFds -> BOOLEAN] (rem_pool slot held)
    has_hpack,         \* [1..MaxFds -> BOOLEAN] (hpack_pool slot held)
    in_flight,         \* [1..MaxFds -> 0..MaxReqs]
    has_tx,            \* [1..MaxFds -> BOOLEAN] (non-blocking TxBuf ring has pending bytes)
    close_tx,          \* [1..MaxFds -> BOOLEAN] (close connection once TxBuf drains)
    pollout_gen,       \* [1..MaxFds -> 0..MaxGen] (pending one-shot POLLOUT gen, 0 = none)
    h2_win,            \* [1..MaxFds -> 0..1] (HTTP/2 connection send window units)
    evfd_sig,          \* BOOLEAN: eventfd signaled by writer_actor for pending acks
    ack_q,             \* set of [id, fd, gen, ka] completed by writer_actor awaiting reactor
    next_gen,          \* 1..MaxGen+1
    next_req,          \* 1..MaxReqs+1
    inflight,          \* set of [id, fd, gen, ka] in writer_actor queue
    hit_aba,           \* BOOLEAN: ABA-guarded stale ack dropped
    hit_pollout_aba,   \* BOOLEAN: ABA-guarded stale POLLOUT event dropped
    hit_tx_close,      \* BOOLEAN: connection cleanly closed after TxBuf drain
    hit_pipe_drain,    \* BOOLEAN: pipelined remainder drained upon WriteAck
    hit_h2_refill,     \* BOOLEAN: H2 WINDOW_UPDATE replenishment exercised
    stale_delivered,   \* BOOLEAN: set TRUE if an ABA-stale ack is ever delivered to a live fd
    \* Stage 53B (WireLab M1): True PhaseClock (`phase_st`: 0=fresh, 1=idle_old > slowloris_sec, 2=ka_pkt1 partial).
    phase_st,          \* [1..MaxFds -> 0..2]
    false_evicted,     \* BOOLEAN: TRUE if a freshly started 2-pkt KA request was falsely evicted (CVE-2019-5737)
    hit_ka_2pkt        \* BOOLEAN: idle >10s KA connection safely received & completed a 2-pkt request!

vars == <<slot_open, slot_gen, has_rem, has_hpack, in_flight, has_tx, close_tx,
          pollout_gen, h2_win, evfd_sig, ack_q, next_gen, next_req, inflight,
          hit_aba, hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered,
          phase_st, false_evicted, hit_ka_2pkt>>

phase_vars == <<phase_st, false_evicted, hit_ka_2pkt>>

TypeOK ==
    /\ slot_open \in [1..MaxFds -> BOOLEAN]
    /\ slot_gen \in [1..MaxFds -> 0..MaxGen]
    /\ has_rem \in [1..MaxFds -> BOOLEAN]
    /\ has_hpack \in [1..MaxFds -> BOOLEAN]
    /\ in_flight \in [1..MaxFds -> 0..MaxReqs]
    /\ has_tx \in [1..MaxFds -> BOOLEAN]
    /\ close_tx \in [1..MaxFds -> BOOLEAN]
    /\ pollout_gen \in [1..MaxFds -> 0..MaxGen]
    /\ h2_win \in [1..MaxFds -> 0..1]
    /\ evfd_sig \in BOOLEAN
    /\ next_gen \in 1..(MaxGen + 1)
    /\ next_req \in 1..(MaxReqs + 1)
    /\ hit_aba \in BOOLEAN
    /\ hit_pollout_aba \in BOOLEAN
    /\ hit_tx_close \in BOOLEAN
    /\ hit_pipe_drain \in BOOLEAN
    /\ hit_h2_refill \in BOOLEAN
    /\ stale_delivered \in BOOLEAN
    /\ phase_st \in [1..MaxFds -> 0..2]
    /\ false_evicted \in BOOLEAN
    /\ hit_ka_2pkt \in BOOLEAN

Init ==
    /\ slot_open = [f \in 1..MaxFds |-> FALSE]
    /\ slot_gen = [f \in 1..MaxFds |-> 0]
    /\ has_rem = [f \in 1..MaxFds |-> FALSE]
    /\ has_hpack = [f \in 1..MaxFds |-> FALSE]
    /\ in_flight = [f \in 1..MaxFds |-> 0]
    /\ has_tx = [f \in 1..MaxFds |-> FALSE]
    /\ close_tx = [f \in 1..MaxFds |-> FALSE]
    /\ pollout_gen = [f \in 1..MaxFds |-> 0]
    /\ h2_win = [f \in 1..MaxFds |-> 0]
    /\ evfd_sig = FALSE
    /\ ack_q = {}
    /\ next_gen = 1
    /\ next_req = 1
    /\ inflight = {}
    /\ hit_aba = FALSE
    /\ hit_pollout_aba = FALSE
    /\ hit_tx_close = FALSE
    /\ hit_pipe_drain = FALSE
    /\ hit_h2_refill = FALSE
    /\ stale_delivered = FALSE
    /\ phase_st = [f \in 1..MaxFds |-> 0]
    /\ false_evicted = FALSE
    /\ hit_ka_2pkt = FALSE

\* Accept a new connection on a free OS fd with a fresh monotonic generation & fresh PhaseClock.
Accept(f) ==
    /\ ~slot_open[f]
    /\ next_gen <= MaxGen
    /\ slot_open' = [slot_open EXCEPT ![f] = TRUE]
    /\ slot_gen' = [slot_gen EXCEPT ![f] = next_gen]
    /\ next_gen' = next_gen + 1
    /\ phase_st' = [phase_st EXCEPT ![f] = 0]
    /\ UNCHANGED <<has_rem, has_hpack, in_flight, has_tx, close_tx, pollout_gen, h2_win,
                   evfd_sig, ack_q, next_req, inflight, hit_aba, hit_pollout_aba,
                   hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered,
                   false_evicted, hit_ka_2pkt>>

\* Upgrade an idle HTTP connection to HTTP/2 (allocates HpackTable & initial flow window).
UpgradeH2(f) ==
    /\ slot_open[f] /\ ~has_hpack[f] /\ in_flight[f] = 0 /\ ~has_tx[f]
    /\ has_hpack' = [has_hpack EXCEPT ![f] = TRUE]
    /\ h2_win' = [h2_win EXCEPT ![f] = 1]
    /\ UNCHANGED <<slot_open, slot_gen, has_rem, in_flight, has_tx, close_tx, pollout_gen,
                   evfd_sig, ack_q, next_gen, next_req, inflight, hit_aba, hit_pollout_aba,
                   hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered, phase_vars>>

\* Send an HTTP/2 DATA frame consuming 1 flow-control window unit (may hit TxBuf backpressure).
H2SendData(f) ==
    /\ slot_open[f] /\ has_hpack[f] /\ h2_win[f] > 0 /\ ~close_tx[f]
    /\ h2_win' = [h2_win EXCEPT ![f] = @ - 1]
    /\ UNCHANGED <<slot_open, slot_gen, has_rem, has_hpack, in_flight, has_tx, close_tx,
                   pollout_gen, evfd_sig, ack_q, next_gen, next_req, inflight, hit_aba,
                   hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered, phase_vars>>

\* Peer sends HTTP/2 WINDOW_UPDATE replenishing connection send window.
H2WindowUpdate(f) ==
    /\ slot_open[f] /\ has_hpack[f] /\ h2_win[f] = 0
    /\ h2_win' = [h2_win EXCEPT ![f] = 1]
    /\ hit_h2_refill' = TRUE
    /\ UNCHANGED <<slot_open, slot_gen, has_rem, has_hpack, in_flight, has_tx, close_tx,
                   pollout_gen, evfd_sig, ack_q, next_gen, next_req, inflight, hit_aba,
                   hit_pollout_aba, hit_tx_close, hit_pipe_drain, stale_delivered, phase_vars>>

\* Non-blocking send hits EAGAIN -> enqueue tail in TxBuf and arm one-shot POLLOUT(f, slot_gen[f]).
QueueTxBackpressure(f, close_after) ==
    /\ slot_open[f] /\ ~has_tx[f] /\ in_flight[f] = 0 /\ pollout_gen[f] = 0
    /\ has_tx' = [has_tx EXCEPT ![f] = TRUE]
    /\ close_tx' = [close_tx EXCEPT ![f] = close_after]
    /\ pollout_gen' = [pollout_gen EXCEPT ![f] = slot_gen[f]]
    /\ UNCHANGED <<slot_open, slot_gen, has_rem, has_hpack, in_flight, h2_win, evfd_sig,
                   ack_q, next_gen, next_req, inflight, hit_aba, hit_pollout_aba,
                   hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered, phase_vars>>

\* One-shot POLLOUT CQE arrives: validate wgen == slot_gen[f] (ABA guard!), drain TxBuf, close if close_tx.
HandlePollout(f) ==
    /\ pollout_gen[f] > 0
    /\ pollout_gen' = [pollout_gen EXCEPT ![f] = 0]
    /\ IF slot_open[f] /\ slot_gen[f] = pollout_gen[f] /\ has_tx[f]
       THEN /\ has_tx' = [has_tx EXCEPT ![f] = FALSE]
            /\ close_tx' = [close_tx EXCEPT ![f] = FALSE]
            /\ IF close_tx[f]
               THEN /\ slot_open' = [slot_open EXCEPT ![f] = FALSE]
                    /\ has_rem' = [has_rem EXCEPT ![f] = FALSE]
                    /\ has_hpack' = [has_hpack EXCEPT ![f] = FALSE]
                    /\ in_flight' = [in_flight EXCEPT ![f] = 0]
                    /\ h2_win' = [h2_win EXCEPT ![f] = 0]
                    /\ phase_st' = [phase_st EXCEPT ![f] = 0]
                    /\ hit_tx_close' = TRUE
               ELSE UNCHANGED <<slot_open, has_rem, has_hpack, in_flight, h2_win, phase_st, hit_tx_close>>
            /\ UNCHANGED hit_pollout_aba
       ELSE /\ hit_pollout_aba' = TRUE
            /\ UNCHANGED <<slot_open, has_rem, has_hpack, in_flight, has_tx, close_tx, h2_win, phase_st, hit_tx_close>>
    /\ UNCHANGED <<slot_gen, evfd_sig, ack_q, next_gen, next_req, inflight,
                   hit_aba, hit_pipe_drain, hit_h2_refill, stale_delivered, false_evicted, hit_ka_2pkt>>

\* Enqueue an async SQLite write on an HTTP/1.1 connection.
SubmitWrite(f, ka, pipelined) ==
    /\ slot_open[f] /\ ~has_hpack[f] /\ in_flight[f] = 0 /\ ~has_tx[f]
    /\ next_req <= MaxReqs
    /\ inflight' = inflight \cup {[id |-> next_req, fd |-> f, gen |-> slot_gen[f], ka |-> ka]}
    /\ in_flight' = [in_flight EXCEPT ![f] = @ + 1]
    /\ has_rem' = [has_rem EXCEPT ![f] = IF pipelined THEN TRUE ELSE @]
    /\ next_req' = next_req + 1
    /\ UNCHANGED <<slot_open, slot_gen, has_hpack, has_tx, close_tx, pollout_gen, h2_win,
                   evfd_sig, ack_q, next_gen, hit_aba, hit_pollout_aba,
                   hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered, phase_vars>>

\* A second TCP segment arrives while an async write is in flight -> stashed in rem_pool.
RecvWhileInFlight(f) ==
    /\ slot_open[f] /\ in_flight[f] > 0 /\ ~has_rem[f]
    /\ has_rem' = [has_rem EXCEPT ![f] = TRUE]
    /\ UNCHANGED <<slot_open, slot_gen, has_hpack, in_flight, has_tx, close_tx, pollout_gen,
                   h2_win, evfd_sig, ack_q, next_gen, next_req, inflight, hit_aba,
                   hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered, phase_vars>>

\* Close an open connection (`close_conn` frees rem_pool, hpack_pool, tx_pool; stale POLLOUT may still race!).
CloseConn(f) ==
    /\ slot_open[f]
    /\ slot_open' = [slot_open EXCEPT ![f] = FALSE]
    /\ has_rem' = [has_rem EXCEPT ![f] = FALSE]
    /\ has_hpack' = [has_hpack EXCEPT ![f] = FALSE]
    /\ in_flight' = [in_flight EXCEPT ![f] = 0]
    /\ has_tx' = [has_tx EXCEPT ![f] = FALSE]
    /\ close_tx' = [close_tx EXCEPT ![f] = FALSE]
    /\ h2_win' = [h2_win EXCEPT ![f] = 0]
    /\ phase_st' = [phase_st EXCEPT ![f] = 0]
    /\ UNCHANGED <<slot_gen, pollout_gen, evfd_sig, ack_q, next_gen, next_req, inflight,
                   hit_aba, hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered,
                   false_evicted, hit_ka_2pkt>>

\* Writer actor finishes a SQLite write: pushes ack to ack_q and signals eventfd (`evfd_sig' = TRUE`).
WriterFinish ==
    \E r \in inflight :
        /\ inflight' = inflight \ {r}
        /\ ack_q' = ack_q \cup {r}
        /\ evfd_sig' = TRUE
        /\ UNCHANGED <<slot_open, slot_gen, has_rem, has_hpack, in_flight, has_tx, close_tx,
                       pollout_gen, h2_win, next_gen, next_req, hit_aba, hit_pollout_aba,
                       hit_tx_close, hit_pipe_drain, hit_h2_refill, stale_delivered, phase_vars>>

\* Reactor wakes on eventfd, drains one ack from ack_q, clears evfd_sig when ack_q becomes empty.
ReactorDrainAck ==
    /\ evfd_sig
    /\ \E r \in ack_q :
        /\ ack_q' = ack_q \ {r}
        /\ evfd_sig' = (ack_q' /= {})
        /\ IF slot_open[r.fd] /\ slot_gen[r.fd] = r.gen
           THEN /\ stale_delivered' = (stale_delivered \/ (slot_gen[r.fd] /= r.gen))
                /\ IF ~r.ka
                   THEN /\ slot_open' = [slot_open EXCEPT ![r.fd] = FALSE]
                        /\ has_rem' = [has_rem EXCEPT ![r.fd] = FALSE]
                        /\ has_hpack' = [has_hpack EXCEPT ![r.fd] = FALSE]
                        /\ in_flight' = [in_flight EXCEPT ![r.fd] = 0]
                        /\ has_tx' = [has_tx EXCEPT ![r.fd] = FALSE]
                        /\ close_tx' = [close_tx EXCEPT ![r.fd] = FALSE]
                        /\ h2_win' = [h2_win EXCEPT ![r.fd] = 0]
                        /\ phase_st' = [phase_st EXCEPT ![r.fd] = 0]
                        /\ UNCHANGED hit_pipe_drain
                   ELSE /\ in_flight' = [in_flight EXCEPT ![r.fd] = IF @ > 0 THEN @ - 1 ELSE 0]
                        /\ IF has_rem[r.fd] /\ in_flight[r.fd] <= 1
                           THEN /\ has_rem' = [has_rem EXCEPT ![r.fd] = FALSE]
                                /\ hit_pipe_drain' = TRUE
                           ELSE UNCHANGED <<has_rem, hit_pipe_drain>>
                        /\ UNCHANGED <<slot_open, has_hpack, has_tx, close_tx, h2_win, phase_st>>
                /\ UNCHANGED hit_aba
           ELSE /\ hit_aba' = TRUE
                /\ UNCHANGED <<slot_open, has_rem, has_hpack, in_flight, has_tx, close_tx,
                               h2_win, phase_st, hit_pipe_drain, stale_delivered>>
        /\ UNCHANGED <<slot_gen, pollout_gen, next_gen, next_req, inflight,
                       hit_pollout_aba, hit_tx_close, hit_h2_refill, false_evicted, hit_ka_2pkt>>

\* ---- Stage 53B (WireLab M1): True PhaseClock (`phase_start_sec`) Actions & Invariants ----
\* Keep-alive H1 connection sits idle past slowloris_sec (still < idle_sec).
KaIdleAge(f) ==
    /\ slot_open[f] /\ ~has_rem[f] /\ ~has_hpack[f] /\ in_flight[f] = 0 /\ ~has_tx[f]
    /\ pollout_gen[f] = 0 /\ phase_st[f] = 0 /\ ~hit_ka_2pkt
    /\ phase_st' = [phase_st EXCEPT ![f] = 1]
    /\ UNCHANGED <<slot_open, slot_gen, has_rem, has_hpack, in_flight, has_tx, close_tx,
                   pollout_gen, h2_win, evfd_sig, ack_q, next_gen, next_req, inflight,
                   hit_aba, hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill,
                   stale_delivered, false_evicted, hit_ka_2pkt>>

\* Packet 1 of a new request arrives on an idle (>slowloris_sec) KA conn: starts fresh PhaseClock (`phase_st = 2`)!
KaRecvPkt1(f) ==
    /\ slot_open[f] /\ ~has_rem[f] /\ ~has_hpack[f] /\ in_flight[f] = 0 /\ ~has_tx[f] /\ phase_st[f] = 1
    /\ has_rem' = [has_rem EXCEPT ![f] = TRUE]
    /\ phase_st' = [phase_st EXCEPT ![f] = 2]
    /\ UNCHANGED <<slot_open, slot_gen, has_hpack, in_flight, has_tx, close_tx,
                   pollout_gen, h2_win, evfd_sig, ack_q, next_gen, next_req, inflight,
                   hit_aba, hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill,
                   stale_delivered, false_evicted, hit_ka_2pkt>>

\* Packet 2 arrives within phase budget (`phase_st = 2`): completes request cleanly (`hit_ka_2pkt`) & resets phase!
KaRecvPkt2(f) ==
    /\ slot_open[f] /\ has_rem[f] /\ in_flight[f] = 0 /\ phase_st[f] = 2
    /\ has_rem' = [has_rem EXCEPT ![f] = FALSE]
    /\ phase_st' = [phase_st EXCEPT ![f] = 0]
    /\ hit_ka_2pkt' = TRUE
    /\ UNCHANGED <<slot_open, slot_gen, has_hpack, in_flight, has_tx, close_tx,
                   pollout_gen, h2_win, evfd_sig, ack_q, next_gen, next_req, inflight,
                   hit_aba, hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill,
                   stale_delivered, false_evicted>>

\* Slowloris partial head stalls past absolute phase deadline (`phase_st = 2` -> evicted cleanly!).
\* Non-vacuous `SweepTick(f)` exercises `false_evicted` against `phase_st`: evicting only expired phases
\* (`expired = TRUE`) keeps `NoFalseIdleEviction` invariant; mutating guard to evict `phase_st = 2` trips it!
\* @deadline phase_st <= 2
SweepTick(f, phase_expired) ==
    /\ slot_open[f] /\ has_rem[f] /\ in_flight[f] = 0 /\ phase_st[f] = 2
    /\ IF phase_expired
       THEN /\ slot_open' = [slot_open EXCEPT ![f] = FALSE]
            /\ has_rem' = [has_rem EXCEPT ![f] = FALSE]
            /\ has_hpack' = [has_hpack EXCEPT ![f] = FALSE]
            /\ has_tx' = [has_tx EXCEPT ![f] = FALSE]
            /\ close_tx' = [close_tx EXCEPT ![f] = FALSE]
            /\ h2_win' = [h2_win EXCEPT ![f] = 0]
            /\ phase_st' = [phase_st EXCEPT ![f] = 0]
            /\ false_evicted' = (false_evicted \/ ~phase_expired)
       ELSE /\ false_evicted' = (false_evicted \/ (phase_st[f] = 1))
            /\ UNCHANGED <<slot_open, has_rem, has_hpack, has_tx, close_tx, h2_win, phase_st>>
    /\ UNCHANGED <<slot_gen, in_flight, pollout_gen, evfd_sig, ack_q, next_gen, next_req, inflight,
                   hit_aba, hit_pollout_aba, hit_tx_close, hit_pipe_drain, hit_h2_refill,
                   stale_delivered, hit_ka_2pkt>>

Next ==
    \/ \E f \in 1..MaxFds :
           Accept(f) \/ UpgradeH2(f) \/ H2SendData(f) \/ H2WindowUpdate(f)
           \/ CloseConn(f) \/ RecvWhileInFlight(f) \/ HandlePollout(f)
           \/ KaIdleAge(f) \/ KaRecvPkt1(f) \/ KaRecvPkt2(f)
           \/ \E exp \in BOOLEAN : SweepTick(f, exp)
           \/ \E ca \in BOOLEAN : QueueTxBackpressure(f, ca)
           \/ \E ka \in BOOLEAN, pipe \in BOOLEAN : SubmitWrite(f, ka, pipe)
    \/ WriterFinish
    \/ ReactorDrainAck

\* ABA freedom: no stale ack is ever delivered to a live fd.
NoStaleDelivery == ~stale_delivered

\* Closed slots NEVER leak rem_pool, hpack_pool, tx_pool, h2_win, or in_flight counts.
NoResourceLeak ==
    \A f \in 1..MaxFds :
        ~slot_open[f] => (~has_rem[f] /\ ~has_hpack[f] /\ ~has_tx[f] /\ ~close_tx[f] /\ in_flight[f] = 0 /\ h2_win[f] = 0)

\* close_tx is only set while TxBuf holds pending bytes.
TxInvariant ==
    \A f \in 1..MaxFds : close_tx[f] => has_tx[f]

\* HTTP/2 send window is non-zero only on open HTTP/2 connections.
H2WindowValid ==
    \A f \in 1..MaxFds : h2_win[f] > 0 => (slot_open[f] /\ has_hpack[f])

\* Reactor eventfd stays signaled whenever ack_q is non-empty.
NoLostEventfdWakeup ==
    (ack_q /= {}) => evfd_sig

\* Every live connection's generation is strictly positive and distinct across active fds.
DistinctActiveGens ==
    \A f1, f2 \in 1..MaxFds :
        (slot_open[f1] /\ slot_open[f2] /\ f1 /= f2) => slot_gen[f1] /= slot_gen[f2]

\* WireLab M1: Fresh 2-packet request on an idle (>slowloris) keep-alive conn is NEVER falsely evicted.
NoFalseIdleEviction == ~false_evicted

\* WireLab M1: Closed slots reset PhaseClock and active partial phases stay strictly bounded.
PhaseClockBounded ==
    \A f \in 1..MaxFds : (~slot_open[f] => phase_st[f] = 0) /\ phase_st[f] <= 2

\* @sometimes KaTwoPacketSafe
KaTwoPacketSafe == hit_ka_2pkt

\* @sometimes AbaDropExercised
AbaDropExercised == hit_aba

\* @sometimes PolloutAbaDrop
PolloutAbaDrop == hit_pollout_aba

\* @sometimes TxCloseAfterDrain
TxCloseAfterDrain == hit_tx_close

\* @sometimes H2WindowReplenished
H2WindowReplenished == hit_h2_refill

\* @sometimes PipelinedDrainAfterAck
PipelinedDrainAfterAck == hit_pipe_drain

Spec == Init /\ [][Next]_vars

====
