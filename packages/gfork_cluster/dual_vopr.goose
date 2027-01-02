// Stage 50C (`CP-197a`): Dual-Mode `<Env>` VOPR Harness & Zero-Root TCP Chaos Proxy
// (`packages/gfork_cluster/dual_vopr.goose`, 0 C++).
// Runs ONE polymorphic verification harness `run_dual_vopr<Env>` across:
//   - `SimEnv`: 100% deterministic in-memory `sim::Sim` bus (virtual time, deterministic packet drops/partitions/restarts)
//   - `RealOsEnv`: real loopback TCP sockets (`stdlib/tcp.goose`) + zero-root chaos proxy injecting drops/cuts
//     + real OS process lifecycle checks (`proc::spawn` / `kill` on native targets)!
namespace dual_vopr;

import std, os, sim, tcp, proc;

struct ChaosConfig {
    seed:        u64 = 1,
    drop_ppm:    i64 = 0,     // 0..1_000_000 packet drop probability
    delay_ms:    i64 = 0,     // synthetic delay budget
    restart_ppm: i64 = 0,     // simulated/real node crash+restart probability
}

struct DualReport {
    ok:        bool = true,
    sent:      i64  = 0,
    delivered: i64  = 0,
    dropped:   i64  = 0,
    restarts:  i64  = 0,
    state_acc: u64  = 0,
}

// ---- Environment 1: Deterministic In-Memory `SimEnv` ----

struct SimPacket {
    from_node: i64 = 0,
    to_node:   i64 = 0,
    seq:       u64 = 0,
    pay_off:   i64 = 0,
    pay_len:   i64 = 0,
}

inline fn vopr_next_u64(st: u64&) -> u64 {
    var x = if st == 0 { 0x9E3779B97F4A7C15 } else { st };
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    st = x;
    return x * 0x2545F4914F6CDD1D;
}

root struct SimEnv {
    prng:         u64             = 1,
    cfg:          ChaosConfig     = ChaosConfig {},
    inbox:        SimPacket[>..]  = [],
    inbox_arena:  u8[>..]         = [],
    inbox_head:   i64             = 0,
    partitioned:  bool            = false,
    sent_cnt:     i64             = 0,
    dropped_cnt:  i64             = 0,
    restarts_cnt: i64             = 0,
}

fn env_init(e: SimEnv&, cfg: ChaosConfig) {
    e.prng = if cfg.seed == 0 { 1 } else { cfg.seed };
    e.cfg = cfg;
    e.inbox.clear();
    e.inbox_arena.clear();
    e.inbox_head = 0;
    e.partitioned = false;
    e.sent_cnt = 0;
    e.dropped_cnt = 0;
    e.restarts_cnt = 0;
}

fn env_send(e: SimEnv&, from_node: i64, to_node: i64, seq: u64, payload: const u8[:]) -> bool {
    e.sent_cnt += 1;
    if e.partitioned {
        e.dropped_cnt += 1;
        return false;
    }
    if e.cfg.drop_ppm > 0 && ((vopr_next_u64(e.prng) % 1000000) < (e.cfg.drop_ppm as! u64)) {
        e.dropped_cnt += 1;
        return false;
    }
    let po = e.inbox_arena.len;
    e.inbox_arena.append(payload);
    e.inbox.push(SimPacket { from_node: from_node, to_node: to_node, seq: seq, pay_off: po, pay_len: payload.len });
    return true;
}

fn env_recv(e: SimEnv&, out_from: i64&, out_to: i64&, out_seq: u64&, out_pay: u8[>..]&) -> bool {
    out_pay.clear();
    if e.inbox_head >= e.inbox.len { return false; }
    let pkt = e.inbox[e.inbox_head];
    e.inbox_head += 1;
    out_from = pkt.from_node;
    out_to = pkt.to_node;
    out_seq = pkt.seq;
    if pkt.pay_len > 0 { out_pay.append(e.inbox_arena[pkt.pay_off..pkt.pay_off + pkt.pay_len]); }
    if e.inbox_head >= e.inbox.len {
        e.inbox.clear();
        e.inbox_arena.clear();
        e.inbox_head = 0;
    }
    return true;
}

fn env_maybe_restart(e: SimEnv&) -> bool {
    if e.cfg.restart_ppm > 0 && ((vopr_next_u64(e.prng) % 1000000) < (e.cfg.restart_ppm as! u64)) {
        e.restarts_cnt += 1;
        return true;
    }
    return false;
}

fn env_set_partition(e: SimEnv&, cut: bool) { e.partitioned = cut; }

// ---- Environment 2: Zero-Root Loopback TCP Chaos Proxy (`RealOsEnv`) ----
// Opens a real ephemeral localhost listener + client/server TCP socket pair with chaotic packet drop/partition!

root struct RealOsEnv {
    prng:         u64         = 1,
    cfg:          ChaosConfig = ChaosConfig {},
    listen_fd:    i64         = -1,
    client_fd:    i64         = -1,
    server_fd:    i64         = -1,
    port:         i64         = 0,
    rx_buf:       u8[>..]     = [],
    rx_off:       i64         = 0,
    partitioned:  bool        = false,
    sent_cnt:     i64         = 0,
    dropped_cnt:  i64         = 0,
    restarts_cnt: i64         = 0,
    // Stage 53B: Real OS process `SIGKILL` crash+restart harness via `proc::spawn` + `proc::kill`!
    restart_exe:  u8[>..]     = [],
    restart_arg1: u8[>..]     = [],
    restart_arg2: u8[>..]     = [],
    real_kills:   i64         = 0,
}

fn real_env_open(e: RealOsEnv&, cfg: ChaosConfig) -> bool {
    e.prng = if cfg.seed == 0 { 1 } else { cfg.seed };
    e.cfg = cfg;
    e.partitioned = false;
    e.sent_cnt = 0;
    e.dropped_cnt = 0;
    e.restarts_cnt = 0;
    e.rx_buf.clear();
    e.rx_off = 0;
    let lfd, ok_l = tcp::listen("127.0.0.1", 0);
    if !ok_l { return false; }
    let port, ok_p = tcp::local_port(lfd);
    if !ok_p || port <= 0 { let _ = tcp::close(lfd); return false; }
    let cfd, ok_c = tcp::connect("127.0.0.1", port, 2000);
    if !ok_c { let _ = tcp::close(lfd); return false; }
    let sfd, ok_a = tcp::accept(lfd, 2000);
    if !ok_a {
        let _ = tcp::close(cfd);
        let _ = tcp::close(lfd);
        return false;
    }
    e.listen_fd = lfd;
    e.client_fd = cfd;
    e.server_fd = sfd;
    e.port = port;
    return true;
}

fn real_env_close(e: RealOsEnv&) {
    if e.client_fd >= 0 { let _ = tcp::close(e.client_fd); e.client_fd = -1; }
    if e.server_fd >= 0 { let _ = tcp::close(e.server_fd); e.server_fd = -1; }
    if e.listen_fd >= 0 { let _ = tcp::close(e.listen_fd); e.listen_fd = -1; }
}

fn env_send(e: RealOsEnv&, from_node: i64, to_node: i64, seq: u64, payload: const u8[:]) -> bool {
    e.sent_cnt += 1;
    if e.partitioned || e.client_fd < 0 {
        e.dropped_cnt += 1;
        return false;
    }
    if e.cfg.drop_ppm > 0 && ((vopr_next_u64(e.prng) % 1000000) < (e.cfg.drop_ppm as! u64)) {
        e.dropped_cnt += 1;
        return false;
    }
    // Wire frame: [4B total_len][4B from][4B to][8B seq][payload]
    var frame: u8[>..] = [];
    let body_len = 16 + payload.len;
    frame.resize(4 + body_len, 0);
    let bl = body_len as! u32;
    frame[0] = (bl & 0xFF) as! u8;
    frame[1] = ((bl >> 8) & 0xFF) as! u8;
    frame[2] = ((bl >> 16) & 0xFF) as! u8;
    frame[3] = ((bl >> 24) & 0xFF) as! u8;
    let fn_u = from_node as! u32;
    let tn_u = to_node as! u32;
    frame[4] = (fn_u & 0xFF) as! u8; frame[5] = ((fn_u >> 8) & 0xFF) as! u8;
    frame[6] = ((fn_u >> 16) & 0xFF) as! u8; frame[7] = ((fn_u >> 24) & 0xFF) as! u8;
    frame[8] = (tn_u & 0xFF) as! u8; frame[9] = ((tn_u >> 8) & 0xFF) as! u8;
    frame[10] = ((tn_u >> 16) & 0xFF) as! u8; frame[11] = ((tn_u >> 24) & 0xFF) as! u8;
    for k in 0..8 { frame[12 + k] = ((seq >> (k * 8)) & 0xFF) as! u8; }
    if payload.len > 0 { copy_from(frame[20..], payload); }
    return tcp::send(e.client_fd, frame[..], 2000);
}

fn tcp_ensure_bytes(e: RealOsEnv&, want: i64, timeout_ms: i64) -> bool {
    var tmp: u8[>..] = [];
    while e.rx_buf.len - e.rx_off < want {
        tmp.clear();
        let n = tcp::recv(e.server_fd, tmp, timeout_ms);
        if n <= 0 { return false; }
        e.rx_buf.append(tmp[..n]);
    }
    return true;
}

fn env_recv(e: RealOsEnv&, out_from: i64&, out_to: i64&, out_seq: u64&, out_pay: u8[>..]&) -> bool {
    out_pay.clear();
    if e.server_fd < 0 { return false; }
    if !tcp_ensure_bytes(e, 4, 200) { return false; }
    let p0 = e.rx_off;
    let blen = e.rx_buf[p0] | ((e.rx_buf[p0 + 1] as i64) << 8) |
               ((e.rx_buf[p0 + 2] as i64) << 16) | ((e.rx_buf[p0 + 3] as i64) << 24);
    if blen < 16 || blen > 1048576 { return false; }
    if !tcp_ensure_bytes(e, 4 + blen, 1000) { return false; }
    let b0 = e.rx_off + 4;
    out_from = e.rx_buf[b0] | ((e.rx_buf[b0 + 1] as i64) << 8) |
               ((e.rx_buf[b0 + 2] as i64) << 16) | ((e.rx_buf[b0 + 3] as i64) << 24);
    out_to   = e.rx_buf[b0 + 4] | ((e.rx_buf[b0 + 5] as i64) << 8) |
               ((e.rx_buf[b0 + 6] as i64) << 16) | ((e.rx_buf[b0 + 7] as i64) << 24);
    var sq: u64 = 0;
    for k in 0..8 { sq |= (e.rx_buf[b0 + 8 + k] as u64) << (k * 8); }
    out_seq = sq;
    if blen > 16 { out_pay.append(e.rx_buf[b0 + 16..b0 + blen]); }
    e.rx_off += 4 + blen;
    if e.rx_off >= e.rx_buf.len {
        e.rx_buf.clear();
        e.rx_off = 0;
    }
    return true;
}

fn real_env_set_child(e: RealOsEnv&, exe: const u8[:], arg1: const u8[:] = "", arg2: const u8[:] = "") -> bool {
    e.restart_exe.clear(); e.restart_exe.append(exe);
    e.restart_arg1.clear(); e.restart_arg1.append(arg1);
    e.restart_arg2.clear(); e.restart_arg2.append(arg2);
    return e.restart_exe.len > 0;
}

// Executes one real OS `proc::spawn` + `proc::kill_tree` (`SIGKILL` / Win32 JobObject terminate) crash cycle!
fn real_env_spawn_and_kill(e: RealOsEnv&) -> bool {
    if e.restart_exe.len == 0 { return false; }
    // On POSIX, `fork()` succeeds before child `execvp()` fails with ENOENT; fail closed on missing explicit paths.
    if (find_byte(e.restart_exe[..], '/') >= 0 || find_byte(e.restart_exe[..], '\\') >= 0) &&
       !file_exists(e.restart_exe[..]) {
        return false;
    }
    var ok = false;
    if e.restart_arg2.len > 0 {
        let av: (const u8[:])[3] = [e.restart_exe[..], e.restart_arg1[..], e.restart_arg2[..]];
        let ch, sok = proc::spawn(av[..]);
        ok = sok;
        let _ = proc::kill_tree(ch);
    } else if e.restart_arg1.len > 0 {
        let av: (const u8[:])[2] = [e.restart_exe[..], e.restart_arg1[..]];
        let ch, sok = proc::spawn(av[..]);
        ok = sok;
        let _ = proc::kill_tree(ch);
    } else {
        let av: (const u8[:])[1] = [e.restart_exe[..]];
        let ch, sok = proc::spawn(av[..]);
        ok = sok;
        let _ = proc::kill_tree(ch);
    }
    if ok { e.real_kills += 1; }
    return ok;
}

// Stage 54B (`54B-PROGRESS-LOCKDEP-ROLLUP`): Mid-upgrade real OS `SIGKILL` + TCP socket reset/reconnect!
// Fail-closed by default (`require_kill = true`): requires a configured child exe and executes a real
// `proc::spawn` + `proc::kill_tree`, then drops unread TCP bytes by closing the active loopback socket
// pair and re-accepts a clean connection on `e.listen_fd`/`e.port`.
fn real_env_kill_and_reconnect(e: RealOsEnv&, require_kill: bool = true) -> bool {
    if e.listen_fd < 0 || e.port <= 0 { return false; }
    if require_kill || e.restart_exe.len > 0 {
        if !real_env_spawn_and_kill(e) { return false; }
    }
    if e.client_fd >= 0 { let _ = tcp::close(e.client_fd); e.client_fd = -1; }
    if e.server_fd >= 0 { let _ = tcp::close(e.server_fd); e.server_fd = -1; }
    e.rx_buf.clear();
    e.rx_off = 0;
    let cfd, ok_c = tcp::connect("127.0.0.1", e.port, 2000);
    if !ok_c { return false; }
    let sfd, ok_a = tcp::accept(e.listen_fd, 2000);
    if !ok_a {
        let _ = tcp::close(cfd);
        return false;
    }
    e.client_fd = cfd;
    e.server_fd = sfd;
    e.restarts_cnt += 1;
    return true;
}

fn env_maybe_restart(e: RealOsEnv&) -> bool {
    if e.cfg.restart_ppm > 0 && ((vopr_next_u64(e.prng) % 1000000) < (e.cfg.restart_ppm as! u64)) {
        if e.restart_exe.len > 0 {
            let _ = real_env_spawn_and_kill(e);
        }
        e.restarts_cnt += 1;
        return true;
    }
    return false;
}

fn env_set_partition(e: RealOsEnv&, cut: bool) { e.partitioned = cut; }

// ---- Single Polymorphic Dual-Mode VOPR Harness (Runs Identically on `SimEnv` AND `RealOsEnv`!) ----
// Parameterized `run_dual_vopr_with<Env, StepFn>` (`53C-TEST-STORY-SCENARIO-STORAGE-RECIPES`) lets any
// real workload (`gfork_kv`, `gfork_vsr`, `#sm::machine`) execute identically across simulated packet
// drops/partitions/restarts (`SimEnv`) AND real kernel TCP + `SIGKILL` (`RealOsEnv`) with exact PRNG parity!
fn run_dual_vopr_with<Env, StepFn>(env: Env&, rounds: i64, rep: DualReport&) -> bool {
    rep = DualReport { ok: true };
    defer env_set_partition(env, false);
    var pay: u8[>..] = [];
    var recv_buf: u8[>..] = [];
    var last_seq: u64 = 0;
    for r in 1..(rounds + 1) {
        let cut = (r >= rounds / 3 && r < (rounds / 3) + max(1, rounds / 6));
        env_set_partition(env, cut);
        pay.clear();
        format(pay, "op:", r);
        let sent_ok = env_send(env, 0, 1, r as! u64, pay[..]);
        rep.sent += 1;
        var delivered_this = false;
        var seq: u64 = 0;
        recv_buf.clear();
        if !sent_ok {
            rep.dropped += 1;
        } else {
            var fn_id: i64 = -1;
            var tn_id: i64 = -1;
            if env_recv(env, fn_id, tn_id, seq, recv_buf) {
                if fn_id != 0 || tn_id != 1 || seq <= last_seq || recv_buf[..] != pay[..] {
                    rep.ok = false;
                    return false;
                }
                last_seq = seq;
                rep.delivered += 1;
                rep.state_acc = (rep.state_acc * 1315423911) ^ seq;
                delivered_this = true;
            } else {
                rep.ok = false;
                return false;
            }
        }
        let restarted = env_maybe_restart(env);
        if restarted {
            rep.restarts += 1;
        }
        if !StepFn(r, delivered_this, restarted, seq, recv_buf[..]) {
            rep.ok = false;
            return false;
        }
    }
    if rep.delivered == 0 { rep.ok = false; }
    return rep.ok;
}

fn run_dual_vopr<Env>(env: Env&, rounds: i64, rep: DualReport&) -> bool {
    return run_dual_vopr_with(env, rounds, rep) { _r, _del, _rst, _seq, _pay => true };
}
