// Stage 34B / Wave 3B: Standalone Multi-Client `io_ring` `GforkKV` Server Node (`bench/gfork_kv/gfork_node.goose`).
//
// Serves concurrent multi-client native `#bits` binary wire (`0x474B`, coalesced P1..P64 post-`fdatasync`
// batch commit) and RESP3 over completion-based `io_ring` (`io_uring` / Windows IOCP) backed by crash-safe
// `DirectIoRing` (`O_DIRECT` + linked `WRITE_FIXED -> FDATASYNC` + CRC32C WAL + BLAKE3 Cold segments).
//
// Usage:
//   gfork_node --port 19101 --data .work/node1.img --dir .work --shards 4 --durability quorum|volatile
import std, os, fs, sim, storage_sim, gfork_core, gfork_kv, gfork_wire, io_ring;

const NODE_MAX_SLOTS: i64 = 1024;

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

fn clear_slot_rem(sl: i64, rem_off: i64[:], rem_len: i64[:], rem_live: i64&) {
    if rem_len[sl] > 0 {
        rem_live -= rem_len[sl];
        rem_len[sl] = 0;
        rem_off[sl] = 0;
    }
}

fn save_slot_rem(sl: i64, tail: const u8[:], rem_slab: u8[>..]&,
                 rem_off: i64[:], rem_len: i64[:], rem_live: i64&) {
    rem_off[sl] = rem_slab.len;
    rem_len[sl] = tail.len;
    rem_slab.append(tail);
    rem_live += tail.len;
}

fn compact_rem_slab(rem_slab: u8[>..]&, scratch: u8[>..]&,
                    rem_off: i64[:], rem_len: i64[:], rem_live: i64) {
    if rem_live == 0 {
        if rem_slab.len > 0 { rem_slab.clear(); }
        return;
    }
    if rem_slab.len < 65536 || rem_live * 2 > rem_slab.len { return; }
    scratch.clear();
    for s_i in 0..rem_len.len {
        let rl = rem_len[s_i];
        if rl > 0 {
            let ro = rem_off[s_i];
            rem_off[s_i] = scratch.len;
            scratch.append(rem_slab[ro..ro + rl]);
        }
    }
    rem_slab.clear();
    rem_slab.append(scratch[..]);
}

fn serve_loop<D>(ring: i64, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                 dev: D&, s: sim::Sim&, max_conns: i64) {
    var kinds: i64[>..] = [];
    var slots: i64[>..] = [];
    var gens:  i64[>..] = [];
    var aux:   i64[>..] = [];
    var lens:  i64[>..] = [];
    var tx:    u8[>..]  = [];
    var scratch: u8[>..] = [];
    // Flat partial-frame remainder slab indexed per slot (0 copy on full-frame fast path,
    // watermark-compacted so 1 slow client cannot grow `rem_slab` unboundedly).
    var rem_slab: u8[>..] = [];
    var rem_off:  i64[NODE_MAX_SLOTS] = [0; NODE_MAX_SLOTS];
    var rem_len:  i64[NODE_MAX_SLOTS] = [0; NODE_MAX_SLOTS];
    var slot_gen:     i64[NODE_MAX_SLOTS]  = [-1; NODE_MAX_SLOTS];
    var slot_closing: bool[NODE_MAX_SLOTS] = [false; NODE_MAX_SLOTS];
    var rem_live: i64 = 0;
    var handled:  i64 = 0;

    while max_conns == 0 || handled < max_conns {
        let n = io_ring::wait(ring, kinds, slots, gens, aux, lens, 50);
        if n < 0 { break; }
        for i in 0..n {
            let k = kinds[i];
            let sl = slots[i];
            let g = gens[i];
            if sl < 0 || sl >= NODE_MAX_SLOTS { continue; }
            if k == io_ring::EV_ACCEPT {
                clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                slot_gen[sl] = g;
                slot_closing[sl] = false;
                let _ = io_ring::submit_recv(ring, sl, g);
            } else if k == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, sl, aux[i], lens[i]);
                // Drop trailing multishot RX events for a slot already closing/closed/reused in this batch.
                if slot_gen[sl] != g || slot_closing[sl] {
                    io_ring::release(lease);
                    continue;
                }
                tx.clear();
                var quit = false;
                var over_limit = false;
                if rem_len[sl] == 0 {
                    // Zero-copy fast path: dispatch directly over the kernel RX buffer slice!
                    io_ring::with_rx_slice(lease) { v =>
                        if v.len > gfork_wire::MAX_RX_BUF {
                            over_limit = true;
                        } else {
                            let c, q = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, v, tx);
                            quit = q;
                            if !quit && c < v.len {
                                save_slot_rem(sl, v[c..], rem_slab, rem_off[..], rem_len[..], rem_live);
                            }
                        }
                    };
                    io_ring::release(lease);
                } else {
                    scratch.clear();
                    let ro = rem_off[sl];
                    let rl = rem_len[sl];
                    scratch.append(rem_slab[ro..ro + rl]);
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    let _ = io_ring::consume_into(lease, scratch);
                    if scratch.len > gfork_wire::MAX_RX_BUF {
                        over_limit = true;
                    } else {
                        let c, q = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, scratch[..], tx);
                        quit = q;
                        if !quit && c < scratch.len {
                            save_slot_rem(sl, scratch[c..], rem_slab, rem_off[..], rem_len[..], rem_live);
                        }
                    }
                }
                compact_rem_slab(rem_slab, scratch, rem_off[..], rem_len[..], rem_live);
                if over_limit {
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    slot_gen[sl] = -1;
                    slot_closing[sl] = false;
                    handled += 1;
                    io_ring::submit_close(ring, sl, g);
                } else if quit {
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    if tx.len > 0 && tx.len <= gfork_wire::MAX_RX_BUF {
                        slot_closing[sl] = true;
                        if !io_ring::submit_send_close(ring, sl, g, tx[..]) {
                            slot_gen[sl] = -1;
                            slot_closing[sl] = false;
                            handled += 1;
                            io_ring::submit_close(ring, sl, g);
                        }
                    } else {
                        slot_gen[sl] = -1;
                        slot_closing[sl] = false;
                        handled += 1;
                        io_ring::submit_close(ring, sl, g);
                    }
                } else if tx.len > 0 {
                    let _ = io_ring::submit_send_recv(ring, sl, g, tx[..]);
                } else {
                    let _ = io_ring::submit_recv(ring, sl, g);
                }
            } else if k == io_ring::EV_CLOSE {
                if slot_gen[sl] == g {
                    clear_slot_rem(sl, rem_off[..], rem_len[..], rem_live);
                    slot_gen[sl] = -1;
                    slot_closing[sl] = false;
                    handled += 1;
                    compact_rem_slab(rem_slab, scratch, rem_off[..], rem_len[..], rem_live);
                }
            }
        }
    }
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

    let rx_bufs = if TARGET_OS == "windows" { 1024 } else { 512 };
    let ring = io_ring::ring_new(NODE_MAX_SLOTS, rx_bufs, 8192);
    req(ring > 0, "gfork_node: io_ring::ring_new failed");
    defer io_ring::ring_free(ring);
    let _ = io_ring::set_tx_cap(ring, gfork_wire::MAX_RX_BUF);
    let lfd = io_ring::listen(ring, cfg.host[..], cfg.port, false);
    let bound_port = io_ring::local_port(ring);
    req(lfd >= 0 && bound_port > 0, "gfork_node: io_ring::listen failed");
    print("READY port=", bound_port, " lsn=", kv.global_lsn, "\n");
    flush_stdout();

    if use_disk {
        serve_loop(ring, kv, core, dev, s, cfg.max_conns);
        storage_sim::direct_close(dev);
    } else {
        serve_loop(ring, kv, core, sdev, s, cfg.max_conns);
    }
}
