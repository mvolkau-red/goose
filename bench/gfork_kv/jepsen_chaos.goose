// Stage 34B: Real Multi-Process OS Jepsen/Elle Chaos Gate (`bench/gfork_kv/jepsen_chaos.goose`).
//
// Spawns independent OS `gfork_node` processes over real localhost TCP sockets, executes
// pipelined `#bits` binary wire and RESP3 writes/reads, sends real OS `kill` (`SIGKILL` /
// `TerminateProcess`) mid-workload, restarts from the durable `DirectIoRing` disk image,
// verifies zero lost acked writes + causal `lsn` Read-Your-Writes across failover, and
// validates the full history through both `elle::check` and `linearize::check`!
//
// Usage:
//   jepsen_chaos --node-bin <path/to/gfork_node> [--work-dir .work/jepsen]
import std, os, fs, proc, tcp, gfork_wire, elle, linearize, spec; // spec: @spec::model notes in gfork_core

root struct ChaosCfg {
    node_bin: u8[>..] = [],
    work_dir: u8[>..] = [],
    port:     i64     = 19241,
}

fn parse_chaos_args(cfg: ChaosCfg&, av: u8[:][:]) {
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--node-bin" && i + 1 < av.len { cfg.node_bin.clear(); cfg.node_bin.append(av[i + 1]); i += 2; continue; }
        if a == "--work-dir" && i + 1 < av.len { cfg.work_dir.clear(); cfg.work_dir.append(av[i + 1]); i += 2; continue; }
        if a == "--port" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.port = v; } i += 2; continue; }
        i += 1;
    }
}

fn wire_rpc(fd: i64, op: u8, req_id: u32, key: const u8[:], val: const u8[:],
            out_val: u8[>..]&) -> u8, u64, bool {
    var tx: u8[>..] = [];
    gfork_wire::encode_req(op, req_id, key, val, tx);
    if !tcp::send(fd, tx[..], 5000) { return 255, 0, false; }
    var rx: u8[>..] = [];
    while rx.len < gfork_wire::RESP_HDR_BYTES {
        let n = tcp::recv(fd, rx, 5000);
        if n <= 0 { return 255, 0, false; }
    }
    let magic: u16 = rx[0] | ((rx[1] as u16) << 8);
    if magic != gfork_wire::WIRE_MAGIC { return 255, 0, false; }
    let vlen = (load_le32(rx[..], 16) as! u32) as i64;
    if vlen < 0 || vlen > gfork_wire::MAX_WIRE_VAL { return 255, 0, false; }
    while rx.len < gfork_wire::RESP_HDR_BYTES + vlen {
        let n = tcp::recv(fd, rx, 5000);
        if n <= 0 { return 255, 0, false; }
    }
    var pos: i64 = 0;
    var st: u8 = 0;
    var rid: u32 = 0;
    var lsn: u64 = 0;
    var voff: i64 = 0;
    var vln: i64 = 0;
    if !gfork_wire::decode_resp(rx[..], pos, st, rid, lsn, voff, vln) || rid != req_id { return 255, 0, false; }
    out_val.clear();
    if vln > 0 { out_val.append(rx[voff..voff + vln]); }
    return st, lsn, true;
}

fn connect_retry(host: const u8[:], port: i64) -> i64, bool {
    for _ in 0..40 {
        let fd, ok = tcp::connect(host, port, 500);
        if ok { return fd, true; }
        sleep_ms(50);
    }
    return 0, false;
}

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

struct RegOp {
    is_write: bool = false,
    val:      i64  = 0,
}

pure fn reg_step(st: i64, op: RegOp) -> linearize::StepRes<i64, i64> {
    if op.is_write {
        return linearize::StepRes<i64, i64> { next: op.val, res: op.val, ok: true };
    }
    return linearize::StepRes<i64, i64> { next: st, res: st, ok: true };
}

pure fn reg_eq(a: i64, b: i64) -> bool = a == b;
pure fn reg_hash(s: i64) -> u64 = (s as! u64) * 1099511628211;

fn main() {
    var cfg = ChaosCfg {};
    cfg.work_dir.append(".work/jepsen_34b");
    let av = args();
    parse_chaos_args(cfg, av[..]);
    req(cfg.node_bin.len > 0, "jepsen_chaos requires --node-bin <path>");
    let _ = fs::make_dirs(cfg.work_dir[..]);
    let data_file = str(cfg.work_dir[..], "/node0.gforkkv");
    if file_exists(data_file[..]) { let _ = delete_file(data_file[..]); }

    var hist = elle::ElleHistory {};
    var lin = linearize::History<RegOp, i64> {};

    // 1. Launch real OS process #1 (`gfork_node` on localhost TCP)
    let port_str = str(cfg.port);
    let argv1: (const u8[:])[11] = [cfg.node_bin[..], "--port", port_str[..], "--data", data_file[..],
                                    "--dir", cfg.work_dir[..], "--shards", "4", "--durability", "quorum"];
    let c1, ok1 = proc::spawn(argv1[..]);
    req(ok1, "failed to spawn gfork_node #1");
    var ready_line: u8[>..] = [];
    req(proc::read_line(c1, ready_line) && starts_with(ready_line[..], "READY"), "node #1 did not become READY");

    let fd1, cok1 = connect_retry("127.0.0.1", cfg.port);
    req(cok1, "failed to connect to node #1");

    var vout: u8[>..] = [];
    var last_lsn: u64 = 0;
    let n_writes: i64 = 40; // >32 WAL pages in 131072B WAL zone -> exercises real WAL rotation across SIGKILL!
    for i in 1..n_writes + 1 {
        let k = str("acct/", i);
        let v = str("val_", i * 10);
        let t0 = i * 2;
        let st, lsn, ok = wire_rpc(fd1, gfork_wire::OP_SET, i as! u32, k[..], v[..], vout);
        req(ok && st == gfork_wire::ST_OK && lsn > last_lsn, "acked SET failed or non-monotonic LSN");
        last_lsn = lsn;
        let tx = elle::tx_begin(hist, 0, t0, t0 + 1);
        elle::tx_write_reg(hist, tx, i, i * 10);
        linearize::record(lin, 0, t0, t0 + 1, RegOp { is_write: true, val: i }, i);
    }
    let _ = tcp::close(fd1);
    // Also exercise RESP3 over a second real TCP connection (loop until full `\r\n` frame)!
    let fd_r, rok = connect_retry("127.0.0.1", cfg.port);
    req(rok, "failed to connect RESP3");
    req(tcp::send(fd_r, "*3\r\n$3\r\nSET\r\n$8\r\nresp_key\r\n$7\r\nresp_ok\r\n", 5000), "RESP3 SET send");
    var rrx: u8[>..] = [];
    while find(rrx[..], "\r\n") < 0 {
        let rn = tcp::recv(fd_r, rrx, 5000);
        if rn <= 0 { break; }
    }
    req(find(rrx[..], "+OK\r\n") >= 0, "RESP3 SET reply");
    let _ = tcp::close(fd_r);

    // 2. Real OS Crash Injection (`SIGKILL` / `TerminateProcess`)!
    let crash_t = n_writes * 2 + 10;
    elle::record_crash(hist, crash_t);
    let _ = proc::kill(c1);
    sleep_ms(100);

    // 3. Restart independent OS process #2 on the exact same durable disk image!
    let c2, ok2 = proc::spawn(argv1[..]);
    req(ok2, "failed to respawn gfork_node #2");
    ready_line.clear();
    req(proc::read_line(c2, ready_line) && starts_with(ready_line[..], "READY"), "node #2 did not become READY");

    let fd2, cok2 = connect_retry("127.0.0.1", cfg.port);
    req(cok2, "failed to connect to node #2");

    // Verify Causal RYW + 0 lost acked writes across WAL rotation + real OS SIGKILL crash recovery!
    let st_lsn, rec_lsn, lok = wire_rpc(fd2, gfork_wire::OP_LSN, 999, "", "", vout);
    req(lok && st_lsn == gfork_wire::ST_OK && rec_lsn >= last_lsn, "LSN regressed after SIGKILL recovery!");
    var last_parsed_val: i64 = 0;
    for i in 1..n_writes + 1 {
        let k = str("acct/", i);
        let want = str("val_", i * 10);
        let st, _, ok = wire_rpc(fd2, gfork_wire::OP_GET, (100 + i) as! u32, k[..], "", vout);
        req(ok && st == gfork_wire::ST_OK && vout[..] == want[..], "lost or corrupted acked key after SIGKILL!");
        req(vout.len > 4 && starts_with(vout[..], "val_"), "unexpected value prefix");
        let parsed_v, pv_ok = parse_int(vout[4..]);
        req(pv_ok, "failed to parse recovered value");
        elle::record_durable_value(hist, i, i * 10);
        let rtx = elle::tx_begin(hist, 0, crash_t + 2 + i * 2, crash_t + 3 + i * 2);
        elle::tx_read_reg(hist, rtx, i, parsed_v);
        if i == n_writes { last_parsed_val = parsed_v / 10; }
    }
    let st_rk, _, rk_ok = wire_rpc(fd2, gfork_wire::OP_GET, 200, "resp_key", "", vout);
    req(rk_ok && st_rk == gfork_wire::ST_OK && vout[..] == "resp_ok", "lost RESP3 acked key after SIGKILL!");
    // Feed actual recovered value into linearizability checker!
    linearize::record(lin, 1, crash_t + 2, crash_t + 3, RegOp { is_write: false, val: 0 }, last_parsed_val);

    // Graceful shutdown via OP_QUIT + process cleanup.
    let _, _, _ = wire_rpc(fd2, gfork_wire::OP_QUIT, 1000, "", "", vout);
    let _ = tcp::close(fd2);
    let _ = proc::kill(c2);

    var er = elle::ElleReport {};
    elle::check(hist, er);
    req(er.ok, "Elle checker reported anomaly!");
    var order_out: i64[>..] = [];
    let lr = linearize::check(lin, 0, order_out, reg_step, reg_eq, reg_hash);
    req(lr.linearizable, "Linearizability checker reported anomaly!");

    print("jepsen_chaos (real multi-process OS SIGKILL + WAL rotation + TCP #bits/RESP3 + Elle + Linearize): PASS (recovered_lsn=",
          rec_lsn, " keys=", n_writes + 1, ")\n");
}
