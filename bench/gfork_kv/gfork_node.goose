// Stage 34B: Standalone Multi-Process `GforkKV` TCP Server Node (`bench/gfork_kv/gfork_node.goose`).
//
// Serves both native `#bits` binary wire (`0x474B`, pipelined P1..P16) and RESP3 over TCP
// backed by crash-safe `DirectIoRing` (`O_DIRECT` + CRC32C WAL + BLAKE3 Cold segments).
//
// Usage:
//   gfork_node --port 19101 --data .work/node1.img --dir .work --shards 4 --durability quorum|volatile
import std, os, fs, sim, storage_sim, gfork_core, gfork_kv, gfork_wire, tcp, spec; // spec: @spec::model notes in gfork_core

root struct NodeConfig {
    host:       u8[>..] = [],
    port:       i64     = 19101,
    data:       u8[>..] = [],
    dir:        u8[>..] = [],
    shards:     i64     = 1,
    durability: u8[>..] = [],
    max_conns:  i64     = 0,
}

fn parse_node_args(cfg: NodeConfig&, av: u8[:][:]) {
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--host" && i + 1 < av.len { cfg.host.clear(); cfg.host.append(av[i + 1]); i += 2; continue; }
        if a == "--port" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.port = v; } i += 2; continue; }
        if a == "--data" && i + 1 < av.len { cfg.data.clear(); cfg.data.append(av[i + 1]); i += 2; continue; }
        if a == "--dir" && i + 1 < av.len { cfg.dir.clear(); cfg.dir.append(av[i + 1]); i += 2; continue; }
        if a == "--shards" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.shards = v; } i += 2; continue; }
        if a == "--durability" && i + 1 < av.len { cfg.durability.clear(); cfg.durability.append(av[i + 1]); i += 2; continue; }
        if a == "--max-conns" && i + 1 < av.len { let v, ok = parse_int(av[i + 1]); if ok { cfg.max_conns = v; } i += 2; continue; }
        i += 1;
    }
}

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

fn main() {
    var cfg = NodeConfig {};
    cfg.host.append("127.0.0.1");
    cfg.dir.append(".");
    cfg.durability.append("quorum");
    let av = args();
    parse_node_args(cfg, av[..]);

    let dur = if cfg.durability[..] == "volatile" {
        gfork_kv::Durability.Volatile
    } else if cfg.durability[..] == "async" {
        gfork_kv::Durability.AsyncWal
    } else {
        gfork_kv::Durability.QuorumSync
    };
    let kcfg = gfork_kv::KvConfig {
        n_shards:       cfg.shards,
        durability:     dur,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 131072,
    };

    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::DirectIoRing {};
    var sdev = storage_sim::SimBlockDev {};
    let use_disk = cfg.data.len > 0 && dur != gfork_kv::Durability.Volatile;
    if use_disk {
        let _ = fs::make_dirs(cfg.dir[..]);
        let existed = file_exists(cfg.data[..]);
        let ok_open = if existed {
            // Fail closed on corrupt existing image: never silently wipe durable user data!
            gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, cfg.dir[..], cfg.data[..], false)
        } else {
            gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, cfg.dir[..], cfg.data[..], true)
        };
        req(ok_open, "gfork_node: kv_open_direct failed (fail-closed on corrupt image)");
    } else {
        storage_sim::sim_dev_init(sdev, 65536);
        req(gfork_kv::kv_open_sim(kv, core, sdev, s, kcfg), "gfork_node: mem init failed");
    }

    let lfd, lok = tcp::listen(cfg.host[..], cfg.port);
    req(lok, "gfork_node: tcp::listen failed");
    let bound_port, _ = tcp::local_port(lfd);
    print("READY port=", bound_port, " lsn=", kv.global_lsn, "\n");
    flush_stdout();

    var handled: i64 = 0;
    while cfg.max_conns == 0 || handled < cfg.max_conns {
        let cfd, aok = tcp::accept(lfd, 5000);
        if !aok { continue; }
        if use_disk {
            gfork_wire::serve_connection(kv, core, dev, s, cfd);
        } else {
            gfork_wire::serve_connection(kv, core, sdev, s, cfd);
        }
        handled += 1;
    }
    let _ = tcp::close(lfd);
    if use_disk { storage_sim::direct_close(dev); }
}
