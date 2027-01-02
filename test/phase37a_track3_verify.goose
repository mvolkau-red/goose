// Phase 37 / Stage 37A Track 3 Verification Suite:
//   1. AWS SigV4 official test vector, `endpoint_host` port/path rules & shared `<C>` ObjectStore seam.
//   2. `SimS3` fault injection (`AmbiguousPut`, `412` CAS races, stale LIST, bit-flipped/truncated ranged GET)
//      + 1,000-seed deterministic VOPR + `ContentStore` zero split-brain check.
//   3. Lifted `SB_MAX_SEGS=48` ceiling: 60 cold segments persisted via BLAKE3 indirect manifest page,
//      full crash/recovery + A/B fallback on tampered indirect manifest.
//   4. `packages/gfork_cluster/s3_dr.goose`: `<100 ms` lazy-hydrating writable RTO, Bloom negative skip,
//      Ed25519 anti-rollback, chunk-stripping forgery rejection, cross-branch manifest substitution rejection,
//      monotonic LSN older-chunk hydration, per-chunk AEAD subkey + AAD tamper rejection, `<10 ms` CoW branch,
//      and verified `max_created` `WallSec` grace-window GC.
//   5. `packages/gfork_cluster/gfork_stream.goose`: exact-once producer dedup, delayed `visible_at_wall_ns` jobs,
//      competing-consumer leases (`claim`/`ack`/`nack`/`extend_lease`), monotonic `fence_token`, auto-DLQ,
//      S3-tiered cold segment sealing (rejecting active msgs + arena compaction + BLAKE3 verify) &
//      non-tautological `@spec::model("gfork_stream")` with `TEMP_INEVITABLE`.
//   6. `stdlib/pgwire.goose`: RFC 5802/7677 SCRAM-SHA-256 + `ct_eq` + Extended Query + NULL cell +
//      `cdc_upsert_kv` SQLi/BIGINT guard + cleartext downgrade block + embedded-NUL block.
//   7. `packages/gfork_cluster/sidecar.goose`: live pipelined (2-frame coalesced) `#bits` `0x474B` binary
//      protocol server + `OP_DEL`/`ST_NOT_FOUND` + lock-free `AtomicSnap<WarmMvccSlot>` SHM MVCC & >16 KiB fallback.
//   8. Optional live real MinIO/VersityGW (`GOOSE_TEST_S3_URL`) & real Postgres (`GOOSE_TEST_PG_PORT`) CI gates!
import std;
import os;
import test;
import sim;
import time;
import base64;
import binary;
import blake3;
import merkle_log;
import crypto;
import spec;
import storage_sim;
import gfork_core;
import gfork_kv;
import tls_crypto;
import s3;
import s3_dr;
import gfork_stream;
import pgwire;
import sidecar;
import tcp;

// ---- Loopback Mock Postgres SCRAM-SHA-256 + Extended Query Server ----

struct MockPgCfg {
    caller_tid: i64,
    listener:   i64,
    mode:       i64 = 0, // 0=SCRAM-SHA-256 + Extended Query, 1=Cleartext downgrade attempt
}

fn pg_send_frame(sock: i64, tag: u8, payload: const u8[:]) {
    var wire: u8[>..] = [];
    wire.push(tag);
    binary::write_u32be(wire, (payload.len + 4) as! u32);
    wire.append(payload);
    let _ = tcp::send(sock, wire[..], 3000);
}

fn pg_read_exact_srv(sock: i64, buf: u8[>..]&, pos: i64&, need: i64) -> bool {
    while buf.len - pos < need {
        let n = tcp::recv(sock, buf, 3000);
        if n <= 0 { return false; }
    }
    return true;
}

fn extract_scram_kv(msg: const u8[:], key: u8, out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < msg.len {
        var end = p;
        while end < msg.len && msg[end] != ',' { end += 1; }
        if end - p >= 2 && msg[p] == key && msg[p + 1] == '=' {
            out.append(msg[p + 2..end]);
            return true;
        }
        p = end + 1;
    }
    return false;
}

thread_fn mock_pg_scram_server(wid: i64) {
    let _ = wid;
    let cfg = mget<MockPgCfg>();
    var ok_srv: i64 = 0;
    let c, ok_a = tcp::accept(cfg.listener, 5000);
    if ok_a {
        var rx: u8[>..] = [];
        var pos: i64 = 0;
        if pg_read_exact_srv(c, rx, pos, 4) {
            let slen = binary::u32be(rx[..], pos) as i64;
            if slen >= 8 && slen <= 4096 && pg_read_exact_srv(c, rx, pos, slen) {
                pos += slen;
                if cfg.mode == 1 {
                    // Attempt MITM cleartext password downgrade (code == 3) -> client MUST reject!
                    var clr: u8[>..] = [];
                    binary::write_u32be(clr, 3);
                    pg_send_frame(c, 'R', clr[..]);
                    ok_srv = 1;
                } else {
                    var sasl: u8[>..] = [];
                    binary::write_u32be(sasl, 10);
                    sasl.append("SCRAM-SHA-256"); sasl.push(0); sasl.push(0);
                    pg_send_frame(c, 'R', sasl[..]);

                    if pg_read_exact_srv(c, rx, pos, 5) && rx[pos] == 'p' {
                        let mlen = binary::u32be(rx[..], pos + 1) as i64;
                        pos += 5;
                        if mlen >= 4 && mlen <= 65536 && pg_read_exact_srv(c, rx, pos, mlen - 4) {
                            let init_pl = rx[pos..pos + mlen - 4];
                            pos += mlen - 4;
                            let cfirst_off = 14 + 4;
                            if init_pl.len > cfirst_off + 8 {
                                let c_bare = init_pl[cfirst_off + 3..];
                                let c_nonce = init_pl[cfirst_off + 8..];
                                let full_nonce = str(c_nonce, "srvnonce42");
                                let salt_raw = "0123456789abcdef";
                                var salt_b64: u8[>..] = [];
                                base64::encode(salt_b64, salt_raw);
                                let srv_first = str("r=", full_nonce[..], ",s=", salt_b64[..], ",i=4096");
                                var cont: u8[>..] = [];
                                binary::write_u32be(cont, 11);
                                cont.append(srv_first[..]);
                                pg_send_frame(c, 'R', cont[..]);

                                let salted = pgwire::pbkdf2_hmac_sha256_32("gforkpass", salt_raw, 4096);
                                let ckey = crypto::hmac_sha256(salted[..], "Client Key");
                                let skey = crypto::hmac_sha256(salted[..], "Server Key");
                                let stored = crypto::sha256(ckey[..]);
                                let auth_msg = str(c_bare, ",", srv_first[..], ",c=biws,r=", full_nonce[..]);
                                let csig = crypto::hmac_sha256(stored[..], auth_msg[..]);
                                var exp_proof: u8[32] = [0; 32];
                                for i in 0..32 { exp_proof[i] = ckey[i] ^ csig[i]; }
                                var exp_pb64: u8[>..] = [];
                                base64::encode(exp_pb64, exp_proof[..]);
                                let ssig = crypto::hmac_sha256(skey[..], auth_msg[..]);
                                var ssig_b64: u8[>..] = [];
                                base64::encode(ssig_b64, ssig[..]);

                                if pg_read_exact_srv(c, rx, pos, 5) && rx[pos] == 'p' {
                                    let flen = binary::u32be(rx[..], pos + 1) as i64;
                                    pos += 5;
                                    if flen >= 4 && flen <= 65536 && pg_read_exact_srv(c, rx, pos, flen - 4) {
                                        let fin_pl = rx[pos..pos + flen - 4];
                                        pos += flen - 4;
                                        var got_p: u8[>..] = [];
                                        if extract_scram_kv(fin_pl, 'p', got_p) &&
                                           crypto::ct_eq(got_p[..], exp_pb64[..]) {
                                            var sfin: u8[>..] = [];
                                            binary::write_u32be(sfin, 12);
                                            sfin.append("v=");
                                            sfin.append(ssig_b64[..]);
                                            pg_send_frame(c, 'R', sfin[..]);
                                            var auth_ok: u8[>..] = [];
                                            binary::write_u32be(auth_ok, 0);
                                            pg_send_frame(c, 'R', auth_ok[..]);
                                            pg_send_frame(c, 'Z', "I");

                                            // Handle 1 Extended Query (`P` `B` `D` `E` `S`) returning 2 cols ("answer", "opt_null")
                                            var saw_sync = false;
                                            while !saw_sync {
                                                if !pg_read_exact_srv(c, rx, pos, 5) { break; }
                                                let t = rx[pos];
                                                let ml = binary::u32be(rx[..], pos + 1) as i64;
                                                pos += 5;
                                                if ml < 4 || ml > 65536 { break; }
                                                if ml > 4 && !pg_read_exact_srv(c, rx, pos, ml - 4) { break; }
                                                pos += ml - 4;
                                                if t == 'S' { saw_sync = true; }
                                            }
                                            if saw_sync {
                                                var td: u8[>..] = [];
                                                binary::write_u16be(td, 2);
                                                td.append("answer"); td.push(0);
                                                for _ in 0..18 { td.push(0); }
                                                td.append("opt_null"); td.push(0);
                                                for _ in 0..18 { td.push(0); }
                                                pg_send_frame(c, 'T', td[..]);
                                                var dr: u8[>..] = [];
                                                binary::write_u16be(dr, 2);
                                                binary::write_u32be(dr, 2);
                                                dr.append("42");
                                                binary::write_u32be(dr, 0xFFFFFFFF); // NULL (-1)
                                                pg_send_frame(c, 'D', dr[..]);
                                                pg_send_frame(c, 'C', "SELECT 1\0");
                                                pg_send_frame(c, 'Z', "I");
                                                ok_srv = 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = tcp::close(c);
    }
    let _ = tcp::close(cfg.listener);
    let _ = mput(cfg.caller_tid, ok_srv);
}

// ---- Loopback Pipelined `#bits` `0x474B` Sidecar Server Thread ----

struct SidecarSrvCfg {
    caller_tid: i64,
    listener:   i64,
}

thread_fn sidecar_server_worker(wid: i64) {
    let _ = wid;
    let cfg = mget<SidecarSrvCfg>();
    var ok_srv: i64 = 0;
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    sim::init_seed(s, 37301, 1000000);
    let kcfg = gfork_kv::KvConfig { n_shards: 2, durability: gfork_kv::Durability.QuorumSync, .. };
    if gfork_kv::kv_open_sim(kv, core, dev, s, kcfg) {
        var snap = atomic_snap_init(gfork_sidecar::WarmMvccSlot {});
        let sock, ok_a = tcp::accept(cfg.listener, 5000);
        if ok_a {
            var sconn = gfork_sidecar::SidecarConn {};
            gfork_sidecar::conn_init(sconn, sock);
            // Serve 5 frames (including 2 pipelined frames arriving in a single TCP segment!):
            // PUT, GET, SNAP_INFO, DEL, GET(not-found)
            let f1 = gfork_sidecar::serve_one_frame(sconn, kv, core, dev, s, snap, 3000);
            let f2 = gfork_sidecar::serve_one_frame(sconn, kv, core, dev, s, snap, 3000);
            var shm_v: u8[>..] = [];
            var shm_lsn: u64 = 0;
            let shm_st = gfork_sidecar::shm_mvcc_get(snap, "sidecar:k1", shm_v, shm_lsn);
            let f3 = gfork_sidecar::serve_one_frame(sconn, kv, core, dev, s, snap, 3000);
            let f4 = gfork_sidecar::serve_one_frame(sconn, kv, core, dev, s, snap, 3000);
            let f5 = gfork_sidecar::serve_one_frame(sconn, kv, core, dev, s, snap, 3000);

            // Also verify >16 KiB SHM snapshot truncation sets `complete == false` -> SHM_FALLBACK!
            var big_v: u8[>..] = [];
            big_v.resize(2048, 'X');
            var ok_big = true;
            for bi in 0..10 {
                let bk = str("big:", bi);
                let _, pok = gfork_kv::kv_put(kv, core, dev, s, bk[..], big_v[..]);
                if !pok { ok_big = false; break; }
            }
            let _ = gfork_sidecar::shm_publish_kv(snap, kv);
            var miss_v: u8[>..] = [];
            var miss_lsn: u64 = 0;
            let fb_st = gfork_sidecar::shm_mvcc_get(snap, "big:9", miss_v, miss_lsn);

            if f1 && f2 && f3 && f4 && f5 &&
               shm_st == gfork_sidecar::SHM_HIT && shm_v[..] == "hello-gk" && shm_lsn > 0 &&
               ok_big && fb_st == gfork_sidecar::SHM_FALLBACK {
                ok_srv = 1;
            }
            let _ = tcp::close(sock);
        }
    }
    let _ = tcp::close(cfg.listener);
    let _ = mput(cfg.caller_tid, ok_srv);
}

fn main() {
    var r = test::begin(20261216);
    print("=== Phase 37 / Stage 37A Track 3 Verification Suite ===\n");

    // ------------------------------------------------------------------------
    // 1. AWS SigV4 Official Vector, `endpoint_host` & Shared `<C>` ObjectStore Seam
    // ------------------------------------------------------------------------
    {
        var empty_sha: u8[>..] = [];
        crypto::sha256_hex("", empty_sha);
        var auth: u8[>..] = [];
        s3::sigv4_authorization(
            "GET", "/test.txt", "",
            "examplebucket.s3.amazonaws.com", "us-east-1", "s3",
            "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524T000000Z", "20130524", empty_sha[..],
            "range:bytes=0-9\n", "range", "", auth
        );
        let want_sig = "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
        var amz_d: u8[>..] = [];
        var dstamp: u8[>..] = [];
        s3::format_amz_dates(time::wall_from_sec(1369353600), amz_d, dstamp);
        let host_ok = s3::endpoint_host("https://s3.amazonaws.com:443/") == "s3.amazonaws.com" &&
                      s3::endpoint_host("http://127.0.0.1:80") == "127.0.0.1" &&
                      s3::endpoint_host("http://127.0.0.1:9000/badpath") == "";
        test::check(r, "s3_aws_sigv4_official_vector_and_amz_date",
                    test::contains(auth[..], want_sig) &&
                    amz_d[..] == "20130524T000000Z" && dstamp[..] == "20130524" && host_ok);

        var cs = gfork_core::ContentStore {};
        var et1: u8[>..] = [];
        var et2: u8[>..] = [];
        var got: u8[>..] = [];
        var rng: u8[>..] = [];
        let ok_p1 = ::obj_put_if_absent(cs, "k/a", "0123456789", et1) == storage_sim::OBJ_OK;
        let ok_412 = ::obj_put_if_absent(cs, "k/a", "dup", et2) == storage_sim::OBJ_412;
        let ok_cas = ::obj_put_cas(cs, "k/a", et1[..], "abcdefghij", et2) == storage_sim::OBJ_OK;
        let ok_bad_cas = ::obj_put_cas(cs, "k/a", et1[..], "stale", et2) == storage_sim::OBJ_412;
        let ok_g = ::obj_get(cs, "k/a", got, et1) && got[..] == "abcdefghij";
        let ok_r = ::obj_get_range(cs, "k/a", 2, 4, rng) && rng[..] == "cdef";
        let ok_bad_r = !::obj_get_range(cs, "k/a", 10, 1, rng) && !::obj_get_range(cs, "k/a", 0, 0, rng);
        var keys: u8[][>..] = [];
        var has_ka = false;
        let ok_ls_call = ::obj_list(cs, "k/", keys);
        for k in keys { if k[..] == "k/a" { has_ka = true; } }
        let ok_ls = ok_ls_call && keys.len == 1 && has_ka;
        let ok_del = ::obj_del(cs, "k/a") && !::obj_has(cs, "k/a") && ::obj_del(cs, "k/a");
        test::check(r, "object_store_seam_content_store_cas_and_range",
                    ok_p1 && ok_412 && ok_cas && ok_bad_cas && ok_g && ok_r && ok_bad_r && ok_ls && ok_del);
    }

    // ------------------------------------------------------------------------
    // 2. Lift `SB_MAX_SEGS=48` via Indirect BLAKE3 Manifest (60 Cold Segments + A/B Fallback!)
    // ------------------------------------------------------------------------
    {
        var core = gfork_core::GforkCore {};
        var dev = storage_sim::SimBlockDev {};
        var s = sim::Sim {};
        sim::init_seed(s, 37302, 1000000);
        let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 2097152, .. };
        let ok_open = gfork_core::open_sim(core, dev, s, cfg);
        var flushes_ok = ok_open;
        for i in 0..60 {
            let k = str("segk_", i);
            let v = str("segv_", i);
            let _, pok = gfork_core::put(core, dev, s, 1, k[..], v[..], (i + 1) as! u64);
            if !pok { flushes_ok = false; break; }
            gfork_core::freeze_warm(core);
            if !gfork_core::flush_cold(core, dev, s) { flushes_ok = false; break; }
            if ((i + 1) % 24) == 0 {
                if !gfork_core::rotate_wal(core, dev, s) { flushes_ok = false; break; }
            }
        }
        var rec_core = gfork_core::GforkCore {};
        gfork_core::reset_core_state(rec_core, cfg);
        let ok_rec = gfork_core::recover(rec_core, dev, s);
        var val59: u8[>..] = [];
        let f59, ok59 = gfork_core::get(rec_core, dev, s, 1, "segk_59", val59);
        let ok_read59 = ok_rec && ok59 && f59 && val59[..] == "segv_59";
        var val0: u8[>..] = [];
        let f0, ok0 = gfork_core::get(rec_core, dev, s, 1, "segk_0", val0);
        let ok_read0 = ok_rec && ok0 && f0 && val0[..] == "segv_0";

        // Corrupt the newest indirect manifest page on disk -> `recover` MUST fall back to previous A/B slot!
        let newest_ind_off = core.ind_off as i64;
        dev.durable[newest_ind_off + 16] ^= 0xFF;
        var fb_core = gfork_core::GforkCore {};
        gfork_core::reset_core_state(fb_core, cfg);
        let ok_ab_fb = gfork_core::recover(fb_core, dev, s) && fb_core.cold_segs.len == 59;
        test::check(r, "gfork_core_indirect_manifest_60_cold_segments_crash_recover",
                    flushes_ok && core.cold_segs.len == 60 && ok_rec && rec_core.cold_segs.len == 60 &&
                    ok_read0 && ok_read59 && ok_ab_fb);
    }

    // ------------------------------------------------------------------------
    // 3. `s3_dr.goose` + `SimS3`: Lazy `<100ms` RTO, AEAD AAD, Security Forgery & Monotonicity
    // ------------------------------------------------------------------------
    {
        var core = gfork_core::GforkCore {};
        var dev = storage_sim::SimBlockDev {};
        var s = sim::Sim {};
        sim::init_seed(s, 37303, 1000000);
        let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288, .. };
        let _ = gfork_core::open_sim(core, dev, s, cfg);
        // Write "acct:0" in chunk 0 ("bal:0"), then OVERWRITE "acct:0" in chunk 2 ("bal:UPDATED")
        // so hydrating chunk 0 later MUST NOT overwrite the newer value from chunk 2!
        for seg in 0..3 {
            for j in 0..5 {
                let id = seg * 5 + j;
                let k = str("acct:", id);
                let v = str("bal:", id * 100);
                let _, _ = gfork_core::put(core, dev, s, 1, k[..], v[..], (id + 1) as! u64);
            }
            if seg == 2 {
                let _, _ = gfork_core::put(core, dev, s, 1, "acct:0", "bal:UPDATED", 99);
            }
            gfork_core::freeze_warm(core);
            let _ = gfork_core::flush_cold(core, dev, s);
        }

        var sim_s3 = storage_sim::SimS3 {};
        storage_sim::sim_s3_init(sim_s3, 4242, storage_sim::SimS3Faults { ambiguous_put_ppm: 250000, .. });

        let signer, ok_sig = tls_crypto::ed25519_signer_generate();
        defer tls_crypto::ed25519_signer_zeroize(signer);

        var aead = s3_dr::AeadCfg { enabled: tls_crypto::available() != 0, tenant_id: 77, epoch: 3 };
        for i in 0..32 { aead.key32[i] = (0xA0 + i) as! u8; }

        var man = s3_dr::DrManifest {};
        let t_wall = time::wall_from_sec(1700000000);
        let ok_bak = ok_sig && s3_dr::backup_to_s3(core, dev, s, sim_s3, signer, aead, "main", t_wall, man);

        // Fresh node: open writable immediately via lazy restore (0 cold chunks fetched on open!)
        var core2 = gfork_core::GforkCore {};
        var dev2 = storage_sim::SimBlockDev {};
        let _ = gfork_core::open_sim(core2, dev2, s, cfg);
        var lh = s3_dr::LazyDrHandle {};
        let t0 = clock_ns();
        let ok_open = s3_dr::open_lazy_restore(lh, core2, dev2, s, sim_s3, signer, aead, "main", man.max_lsn);
        let rto_ms = (clock_ns() - t0) / 1000000;
        let zero_chunks_on_open = lh.s3_fetches == 0 && core2.bounds.tail >= man.max_lsn;

        // Anti-rollback check: expecting higher LSN MUST fail closed!
        var lh_rb = s3_dr::LazyDrHandle {};
        let rb_rejected = !s3_dr::open_lazy_restore(lh_rb, core2, dev2, s, sim_s3, signer, aead, "main", man.max_lsn + 1);

        // Bloom negative skip -> 0 S3 GETs!
        var miss_v: u8[>..] = [];
        let mf, mok = s3_dr::lazy_get(lh, sim_s3, 1, "definitely-not-in-bloom-key-xyz-9999", miss_v);
        let bloom_ok = mok && !mf && lh.s3_fetches == 0 && lh.bloom_skips == 1;

        // Hydrate chunk 2 first (`acct:0` -> "bal:UPDATED"), then hydrate chunk 0 (`acct:1`),
        // then re-read `acct:0` -> MUST still be "bal:UPDATED" (monotonic = true)!
        var got_v0: u8[>..] = [];
        let gf0, gok0 = s3_dr::lazy_get(lh, sim_s3, 1, "acct:0", got_v0);
        var got_v1: u8[>..] = [];
        let gf1, gok1 = s3_dr::lazy_get(lh, sim_s3, 1, "acct:1", got_v1);
        var got_v0_after: u8[>..] = [];
        let gf0a, gok0a = s3_dr::lazy_get(lh, sim_s3, 1, "acct:0", got_v0_after);
        let lazy_hit = gok0 && gf0 && got_v0[..] == "bal:UPDATED" &&
                       gok1 && gf1 && got_v1[..] == "bal:100" &&
                       gok0a && gf0a && got_v0_after[..] == "bal:UPDATED" && lh.s3_fetches >= 2;

        // AEAD AAD tamper check: decrypting with wrong tenant_id/epoch/chunk_idx MUST fail!
        var ct: u8[>..] = [];
        var pt: u8[>..] = [];
        let plain_dig = blake3::hash("secret-cold-chunk");
        var aad_guard_ok = true;
        if aead.enabled {
            let enc_ok = s3_dr::seal_chunk_aead(aead, 10, 0, plain_dig, "secret-cold-chunk", ct);
            var bad_aead = aead;
            bad_aead.tenant_id = 999;
            let bad_dec_ok = s3_dr::open_chunk_aead(bad_aead, 10, 0, plain_dig, ct[..], pt);
            let good_dec_ok = s3_dr::open_chunk_aead(aead, 10, 0, plain_dig, ct[..], pt) && pt[..] == "secret-cold-chunk";
            aad_guard_ok = enc_ok && !bad_dec_ok && good_dec_ok;
        }

        // Cross-branch manifest substitution attack: copying signed `main` manifest onto `prod` MUST fail!
        var main_raw: u8[>..] = [];
        var main_et: u8[>..] = [];
        let _ = ::obj_get(sim_s3, "manifests/main/head", main_raw, main_et);
        var dummy_et: u8[>..] = [];
        let _ = ::obj_put(sim_s3, "manifests/prod/head", main_raw[..], dummy_et);
        var lh_sub = s3_dr::LazyDrHandle {};
        let sub_rejected = !s3_dr::open_lazy_restore(lh_sub, core2, dev2, s, sim_s3, signer, aead, "prod", 0);
        let _ = ::obj_del(sim_s3, "manifests/prod/head");

        // Manifest chunk-stripping forgery check: decrementing `nch` in wire header MUST fail `decode_manifest`!
        var forged_raw: u8[>..] = [];
        forged_raw.append(main_raw[..]);
        binary::put_u32le(forged_raw[..], 56, (man.chunks.len - 1) as! u32);
        var forged_man = s3_dr::DrManifest {};
        let strip_rejected = !s3_dr::decode_manifest(forged_raw[..], forged_man);

        // Zero-copy CoW branching `< 10 ms` (created later at t=1700001000 to verify `max_created` GC!)
        let tb0 = clock_ns();
        let ok_br = s3_dr::branch_from_s3(sim_s3, signer, "main", "staging", time::wall_from_sec(1700001000));
        let br_ms = (clock_ns() - tb0) / 1000000;
        let br_dup_412 = !s3_dr::branch_from_s3(sim_s3, signer, "main", "staging", time::wall_from_sec(1700001000));

        // Safe `WallSec` grace-window GC (`max_created = 1700001000` from `staging`):
        var orphan_et: u8[>..] = [];
        let _ = ::obj_put(sim_s3, "chunks/00000000000000000000000000000000000000000000000000000000deadbeef", "orphan", orphan_et);
        let branches: (const u8[:])[2] = ["main", "staging"];
        // At 1700003700: main is 3700s old (>= 3600) BUT staging is only 2700s old (< 3600) -> MUST NOT GC!
        let gc_early = s3_dr::gc_unreferenced_chunks(sim_s3, signer, branches[..], time::wall_from_sec(1700003700), 3600);
        // At 1700005000: BOTH main & staging >= 3600s old -> deletes ONLY the orphan chunk!
        let gc_after = s3_dr::gc_unreferenced_chunks(sim_s3, signer, branches[..], time::wall_from_sec(1700005000), 3600);
        print("  [s3_dr: lazy RTO=", rto_ms, " ms, branch=", br_ms, " ms, ambiguous_reconciled=", sim_s3.ambiguous_injected, "]\n");
        test::check(r, "s3_dr_lazy_rto_aead_aad_ambiguous_put_cow_branch_and_gc",
                    ok_bak && ok_open && rto_ms < 100 && zero_chunks_on_open && rb_rejected &&
                    bloom_ok && lazy_hit && aad_guard_ok && sub_rejected && strip_rejected &&
                    ok_br && br_ms < 10 && br_dup_412 && gc_early == 0 && gc_after == 1);

        // Non-tautological corrupt-manifest & corrupt-chunk rejection tests!
        sim_s3.inject_corrupt_next = true; // corrupts manifest GET
        var lh_cman = s3_dr::LazyDrHandle {};
        let cman_rejected = !s3_dr::open_lazy_restore(lh_cman, core2, dev2, s, sim_s3, signer, aead, "main", man.max_lsn);
        var lh_cor = s3_dr::LazyDrHandle {};
        let ok_cor_open = s3_dr::open_lazy_restore(lh_cor, core2, dev2, s, sim_s3, signer, aead, "main", man.max_lsn);
        sim_s3.inject_corrupt_next = true; // corrupts chunk GET on an OPEN handle!
        var cv: u8[>..] = [];
        let _, cor_ok = s3_dr::lazy_get(lh_cor, sim_s3, 1, "acct:0", cv);
        test::check(r, "s3_dr_sim_s3_corrupt_manifest_and_chunk_rejected_fail_closed",
                    cman_rejected && ok_cor_open && !cor_ok);

        // Generic `kv_dr_restore_verified_obj<D, C, S>` + `kv_sync_s3_batch` + non-empty target guard!
        {
            var kv_src = gfork_kv::GforkKV {};
            var c_src = gfork_core::GforkCore {};
            var d_src = storage_sim::SimBlockDev {};
            var s_src = sim::Sim {};
            sim::init_seed(s_src, 37331, 1000000);
            let kcfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.S3BatchSync, .. };
            let ok_kv_open = gfork_kv::kv_open_sim(kv_src, c_src, d_src, s_src, kcfg);
            let l1, p1 = gfork_kv::kv_put(kv_src, c_src, d_src, s_src, "s3kv:a", "alpha");
            let l2, p2 = gfork_kv::kv_put(kv_src, c_src, d_src, s_src, "s3kv:b", "beta");

            var snap_s3 = storage_sim::SimS3 {};
            storage_sim::sim_s3_init(snap_s3, 888, storage_sim::SimS3Faults { .. });
            let pre_sync_false = !gfork_kv::kv_is_s3_durable(kv_src, l2);
            var batch_snap = gfork_core::SnapshotManifest {};
            let ok_sync = ok_kv_open && p1 && p2 &&
                          gfork_kv::kv_sync_s3_batch(kv_src, c_src, d_src, s_src, snap_s3, batch_snap) &&
                          gfork_kv::kv_is_s3_durable(kv_src, l2);

            let wsig = merkle_log::witness_signer_init(1, "track3-kv-dr");
            var sman = gfork_core::SnapshotManifest {};
            var mlog = merkle_log::MerkleLog {};
            var arch = gfork_kv::DrArchive {};
            let ok_sn = ok_sync && gfork_kv::kv_dr_backup_obj(kv_src, c_src, mlog, d_src, s_src, wsig, 1, sman, snap_s3, arch);
            let l3, p3 = gfork_kv::kv_put(kv_src, c_src, d_src, s_src, "s3kv:c", "gamma");
            gfork_kv::kv_dr_archive_put(arch, l3, 0, "s3kv:c", "gamma");
            gfork_kv::kv_dr_seal_archive(arch, mlog, wsig, 1);
            let ok_seal = ok_sn && p3 && arch.is_sealed;

            // Non-empty target `c_src` MUST be rejected fail-closed!
            var kv_bad = gfork_kv::GforkKV {};
            let nonempty_rejected = !gfork_kv::kv_dr_restore_verified_obj(kcfg, d_src, s_src, sman, snap_s3, arch, wsig, l3, 0, kv_bad, c_src);

            var kv_dst = gfork_kv::GforkKV {};
            var c_dst = gfork_core::GforkCore {};
            var d_dst = storage_sim::SimBlockDev {};
            let ok_d_open = gfork_core::open_sim(c_dst, d_dst, s_src,
                gfork_core::CoreConfig { wal_zone_bytes: kcfg.wal_zone_bytes, disk_cap_bytes: kcfg.disk_cap_bytes, .. });
            let ok_rest = ok_seal && ok_d_open &&
                gfork_kv::kv_dr_restore_verified_obj(kcfg, d_dst, s_src, sman, snap_s3, arch, wsig, l3, 0, kv_dst, c_dst);
            var out_a: u8[>..] = [];
            var out_c: u8[>..] = [];
            let fa, oka = gfork_kv::kv_get(kv_dst, c_dst, d_dst, s_src, "s3kv:a", out_a);
            let fc, okc = gfork_kv::kv_get(kv_dst, c_dst, d_dst, s_src, "s3kv:c", out_c);
            test::check(r, "gfork_kv_s3_batch_sync_and_generic_dr_restore_obj",
                        pre_sync_false && ok_sync && nonempty_rejected && ok_rest &&
                        oka && fa && out_a[..] == "alpha" && okc && fc && out_c[..] == "gamma" && l1 < l2 && l2 < l3);
        }

        // 1,000-seed deterministic SimS3 VOPR loop
        {
            var vopr_ok = true;
            var total_ambig: i64 = 0;
            var total_412: i64 = 0;
            var total_corrupt_caught: i64 = 0;
            var total_stale_list: i64 = 0;
            for seed in 1..1001 {
                var vs3 = storage_sim::SimS3 {};
                storage_sim::sim_s3_init(vs3, (seed * 7919) as u64, storage_sim::SimS3Faults {
                    ambiguous_put_ppm: 200000,
                    cas_race_ppm:      150000,
                    stale_list_ppm:    150000,
                    corrupt_range_ppm: 150000,
                });
                let payload = str("vopr-seed-", seed, "-payload-0123456789");
                let dig = blake3::hash(payload[..]);
                let k_obj = str("chunks/seed-", seed);
                var et: u8[>..] = [];
                var placed = false;
                for _ in 0..8 {
                    let rc1 = ::obj_put_if_absent(vs3, k_obj[..], payload[..], et);
                    if rc1 == storage_sim::OBJ_OK { placed = true; break; }
                    if ::obj_has(vs3, k_obj[..]) { placed = true; break; }
                }
                if !placed { vopr_ok = false; break; }
                var et_race: u8[>..] = [];
                let rc2 = ::obj_put_if_absent(vs3, k_obj[..], "rogue-overwrite", et_race);
                if rc2 != storage_sim::OBJ_412 { vopr_ok = false; break; }
                total_412 += 1;

                var got_b: u8[>..] = [];
                var got_et: u8[>..] = [];
                if !::obj_get(vs3, k_obj[..], got_b, got_et) { vopr_ok = false; break; }
                let gdig = blake3::hash(got_b[..]);
                if !blake3::digest_eq(gdig, dig) || got_b[..] != payload[..] { vopr_ok = false; break; }

                var rng_b: u8[>..] = [];
                if !::obj_get_range(vs3, k_obj[..], 5, 10, rng_b) { vopr_ok = false; break; }
                if rng_b.len != 10 || rng_b[..] != payload[5..15] {
                    if vs3.corrupt_injected == 0 { vopr_ok = false; break; }
                    total_corrupt_caught += 1;
                }
                var lkeys: u8[][>..] = [];
                if !::obj_list(vs3, "chunks/", lkeys) { vopr_ok = false; break; }
                if lkeys.len == 0 { total_stale_list += 1; }
                total_ambig += vs3.ambiguous_injected;
            }
            print("  [SimS3 1000-seed VOPR: ambig=", total_ambig, " cas412=", total_412,
                  " corrupt_caught=", total_corrupt_caught, " stale_list=", total_stale_list, "]\n");
            test::check(r, "sim_s3_vopr_1000_seeds_fault_invariants",
                        vopr_ok && total_ambig > 50 && total_412 == 1000 && total_corrupt_caught > 50 && total_stale_list > 50);
        }
    }

    // ------------------------------------------------------------------------
    // 4. `gfork_stream.goose`: Dedup, Delayed Jobs, Lease Fencing, DLQ, S3 Tiering & `@spec`
    // ------------------------------------------------------------------------
    {
        var part = gfork_stream::StreamPartition {};
        let bad_pname = !gfork_stream::partition_init(part, "../escape", 2);
        let ok_pinit = gfork_stream::partition_init(part, "orders", 2);
        let o1, a1, d1 = gfork_stream::produce(part, 100, 1, "job-1", 0);
        let _, a_dup, d_dup = gfork_stream::produce(part, 100, 1, "job-1-dup", 0);
        let _, a_gap, d_gap = gfork_stream::produce(part, 100, 3, "job-gap", 0);
        let o2, a2, _ = gfork_stream::produce(part, 100, 2, "delayed-job", 2000);

        var cm = gfork_stream::ClaimedMsg {};
        let t0 = time::mono_from_ns(1000000000);
        let c1 = gfork_stream::claim(part, t0, 1000, 500, cm);
        let ft1 = cm.fence_token;
        var cm_none = gfork_stream::ClaimedMsg {};
        let c_early = gfork_stream::claim(part, t0, 1000, 500, cm_none);

        // Lease expires at t0+600ms -> worker 2 reclaims with higher fence_token!
        let t1 = time::mono_add_ms(t0, 600);
        var cm2 = gfork_stream::ClaimedMsg {};
        let c2 = gfork_stream::claim(part, t1, 1000, 500, cm2);
        let ft2 = cm2.fence_token;
        let stale_ack = gfork_stream::ack(part, o1, ft1, t1);
        let ext_ok = gfork_stream::extend_lease(part, o1, ft2, t1, 1000);
        let nack_ok = gfork_stream::nack(part, o1, ft2, t1);
        let in_dlq = part.dlq_offsets.len == 1 && part.dlq_offsets[0] == o1;

        // Sealing while `o2` is still `Ready` MUST fail closed!
        var ss3 = storage_sim::SimS3 {};
        storage_sim::sim_s3_init(ss3, 99, storage_sim::SimS3Faults { .. });
        let seal_active_rejected = !gfork_stream::seal_cold_segment(part, ss3, o2);

        // Delayed job becomes visible at wall_ns=2500 -> claim & ack!
        var cm3 = gfork_stream::ClaimedMsg {};
        let c3 = gfork_stream::claim(part, t1, 2500, 500, cm3);
        let ack3 = gfork_stream::ack(part, o2, cm3.fence_token, t1);

        // Produce a 3rd message ("hot-job-3"), seal `[o1..o2]` to SimS3 (with `cas_race` fault check!),
        // verify `payload_arena` compacted, and seamlessly tail `[1..3]` across Cold S3 -> Hot RAM!
        let o3, a3, _ = gfork_stream::produce(part, 100, 3, "hot-job-3", 0);
        let arena_before = part.payload_arena.len;
        // Inject 412 race before object exists -> seal MUST fail closed without losing messages!
        ss3.inject_412_next = true;
        let seal_412_safe = !gfork_stream::seal_cold_segment(part, ss3, o2) && part.msgs.len == 3;
        let ok_seal = gfork_stream::seal_cold_segment(part, ss3, o2);
        let arena_compacted = part.payload_arena.len < arena_before && part.payload_arena.len == 9;
        var w_offs: u64[>..] = [];
        var w_pl: u8[][>..] = [];
        let ok_watch = gfork_stream::watch_from(part, ss3, 1, 10, w_offs, w_pl);
        var saw_job1 = false;
        var saw_hot3 = false;
        for wp in w_pl {
            if wp[..] == "job-1" { saw_job1 = true; }
            if wp[..] == "hot-job-3" { saw_hot3 = true; }
        }

        var srep = spec::VerifyReport {};
        gfork_stream::verify_stream_spec(srep);
        print("  [@spec gfork_stream: ok=", srep.ok, " states=", srep.states, " trans=", srep.transitions, "]\n");
        test::check(r, "gfork_stream_dedup_delayed_fencing_dlq_s3_watch_and_spec",
                    bad_pname && ok_pinit && a1 && !d1 && !a_dup && d_dup && !a_gap && !d_gap && a2 && a3 &&
                    c1 && !c_early && c2 && ft2 > ft1 && !stale_ack && ext_ok && nack_ok && in_dlq &&
                    seal_active_rejected && c3 && ack3 && seal_412_safe && ok_seal && arena_compacted &&
                    part.msgs.len == 1 && ok_watch && w_offs.len == 3 &&
                    w_offs[0] == o1 && w_offs[1] == o2 && w_offs[2] == o3 &&
                    saw_job1 && saw_hot3 && srep.ok);
    }

    // ------------------------------------------------------------------------
    // 5. `stdlib/pgwire.goose`: Loopback SCRAM-SHA-256 + NULL Cell + Downgrade/NUL/SQLi Guards
    // ------------------------------------------------------------------------
    {
        let plst, ok_pl = tcp::listen("127.0.0.1", 0);
        let pport, ok_pp = tcp::local_port(plst);
        var ok_pg_all = false;
        if ok_pl && ok_pp {
            let psid = thread_spawn(mock_pg_scram_server, 1);
            let _ = mput(psid, MockPgCfg { caller_tid: worker_id(), listener: plst, mode: 0 });

            var pg = pgwire::PgConn {};
            let ok_conn = pgwire::connect(pg, pgwire::PgConfig {
                host: "127.0.0.1", port: pport, user: "gfork", password: "gforkpass", database: "testdb",
            });
            var qres = pgwire::QueryResult {};
            let prms: (const u8[:])[1] = ["42"];
            let ok_q = ok_conn && pgwire::query_params(pg, "SELECT $1::int AS answer, NULL::text AS opt_null", prms[..], qres);
            let cell0, c_ok = pgwire::cell_text(qres, 0, 0);
            let _, null_not_text = pgwire::cell_text(qres, 0, 1);
            // Embedded NUL in SQL, SQLi identifier, and BIGINT overflow MUST all be blocked!
            var bad_q = pgwire::QueryResult {};
            let nul_blocked = !pgwire::query_simple(pg, "SELECT 1\0; DROP TABLE x", bad_q);
            let cdc_sqli_blocked = !pgwire::cdc_upsert_kv(pg, "kv; DROP TABLE users;--", "k", "v", 1, bad_q);
            let cdc_bigint_blocked = !pgwire::cdc_upsert_kv(pg, "kv_tbl", "k", "v", 0xFFFFFFFFFFFFFFFF, bad_q);
            pgwire::close(pg);
            let psrv_ok = mget<i64>();
            let _ = thread_wait(psid);

            // Cleartext password downgrade attack (mode == 1) MUST be rejected by default!
            let plst2, ok_pl2 = tcp::listen("127.0.0.1", 0);
            let pport2, ok_pp2 = tcp::local_port(plst2);
            var downgrade_blocked = false;
            if ok_pl2 && ok_pp2 {
                let psid2 = thread_spawn(mock_pg_scram_server, 2);
                let _ = mput(psid2, MockPgCfg { caller_tid: worker_id(), listener: plst2, mode: 1 });
                var pg2 = pgwire::PgConn {};
                let ok_clr = pgwire::connect(pg2, pgwire::PgConfig {
                    host: "127.0.0.1", port: pport2, user: "gfork", password: "secret", database: "testdb",
                });
                let psrv2_ok = mget<i64>();
                let _ = thread_wait(psid2);
                downgrade_blocked = !ok_clr && psrv2_ok == 1;
            }
            ok_pg_all = ok_conn && ok_q && qres.nrows == 1 && qres.ncols == 2 &&
                        c_ok && cell0 == "42" && !null_not_text && qres.cells[1].is_null &&
                        nul_blocked && cdc_sqli_blocked && cdc_bigint_blocked &&
                        psrv_ok == 1 && downgrade_blocked;
        }
        test::check(r, "pgwire_live_scram_sha256_extended_query_and_security_guards", ok_pg_all);
    }

    // ------------------------------------------------------------------------
    // 6. `packages/gfork_cluster/sidecar.goose`: Pipelined `#bits` `0x474B` + SHM MVCC Fallback
    // ------------------------------------------------------------------------
    {
        let slst, ok_sl = tcp::listen("127.0.0.1", 0);
        let sport, ok_sp = tcp::local_port(slst);
        if ok_sl && ok_sp {
            let ssid = thread_spawn(sidecar_server_worker, 1);
            let _ = mput(ssid, SidecarSrvCfg { caller_tid: worker_id(), listener: slst });
            let csock, ok_cc = tcp::connect("127.0.0.1", sport, 3000);
            var ok_sidecar = false;
            if ok_cc {
                var cconn = gfork_sidecar::SidecarConn {};
                gfork_sidecar::conn_init(cconn, csock);
                // Pipeline PUT + GET in ONE single TCP write to prove zero dropped coalesced frames!
                var f_put: u8[>..] = [];
                var f_get: u8[>..] = [];
                let ep1 = gfork_sidecar::encode_req(gfork_sidecar::OP_PUT, 1, "sidecar:k1", "hello-gk", f_put);
                let ep2 = gfork_sidecar::encode_req(gfork_sidecar::OP_GET, 2, "sidecar:k1", "", f_get);
                var pipe_buf: u8[>..] = [];
                pipe_buf.append(f_put[..]);
                pipe_buf.append(f_get[..]);
                let sent_pipe = tcp::send(csock, pipe_buf[..], 3000);
                var v1: u8[>..] = []; var l1: u64 = 0; var st1: u8 = 2;
                let r1 = ep1 && ep2 && sent_pipe &&
                         gfork_sidecar::recv_resp_frame(cconn, 1, v1, l1, st1);
                var v2: u8[>..] = []; var l2: u64 = 0; var st2: u8 = 2;
                let r2 = gfork_sidecar::recv_resp_frame(cconn, 2, v2, l2, st2);
                var v3: u8[>..] = []; var l3: u64 = 0; var st3: u8 = 2;
                let r3 = gfork_sidecar::client_roundtrip(cconn, gfork_sidecar::OP_SNAP_INFO, 3, "", "", v3, l3, st3);
                var v4: u8[>..] = []; var l4: u64 = 0; var st4: u8 = 2;
                let r4 = gfork_sidecar::client_roundtrip(cconn, gfork_sidecar::OP_DEL, 4, "sidecar:k1", "", v4, l4, st4);
                var v5: u8[>..] = []; var l5: u64 = 0; var st5: u8 = 2;
                let r5 = gfork_sidecar::client_roundtrip(cconn, gfork_sidecar::OP_GET, 5, "sidecar:k1", "", v5, l5, st5);
                let _ = tcp::close(csock);
                ok_sidecar = r1 && st1 == gfork_sidecar::ST_OK && l1 > 0 &&
                             r2 && st2 == gfork_sidecar::ST_OK && v2[..] == "hello-gk" &&
                             r3 && st3 == gfork_sidecar::ST_OK && v3.len == 16 &&
                             r4 && st4 == gfork_sidecar::ST_OK && l4 > l1 &&
                             r5 && st5 == gfork_sidecar::ST_NOT_FOUND;
            }
            let ssrv_ok = mget<i64>();
            let _ = thread_wait(ssid);
            test::check(r, "sidecar_live_pipelined_0x474B_protocol_and_shm_mvcc_fallback", ok_sidecar && ssrv_ok == 1);
        } else {
            test::check(r, "sidecar_live_pipelined_0x474B_protocol_and_shm_mvcc_fallback", false);
        }
    }

    // ------------------------------------------------------------------------
    // 7. Live Real S3/MinIO/VersityGW Integration Gate (`GOOSE_TEST_S3_URL`)
    // ------------------------------------------------------------------------
    {
        var s3_url: u8[>..] = [];
        if env("GOOSE_TEST_S3_URL", s3_url) && s3_url.len > 0 {
            var cli = s3::S3Client {};
            s3::client_init(cli, s3::S3Config {
                endpoint:    str(s3_url[..]),
                region:      "us-east-1",
                bucket:      "gfork-ci",
                access_key:  "minioadmin",
                secret_key:  "minioadmin",
                allow_local: true,
                timeout_ms:  10000,
            });
            let ok_bkt = s3::ensure_bucket(cli);
            var et1: u8[>..] = [];
            var et2: u8[>..] = [];
            var got: u8[>..] = [];
            var got_et: u8[>..] = [];
            var rng: u8[>..] = [];
            let key = str("ci/obj-", clock_ns());
            let ok_p1 = ok_bkt && ::obj_put_if_absent(cli, key[..], "gfork-minio-live", et1) == s3::OBJ_OK;
            let ok_412 = ::obj_put_if_absent(cli, key[..], "conflict", et2) == s3::OBJ_412;
            let ok_g = ::obj_get(cli, key[..], got, got_et) && got[..] == "gfork-minio-live";
            let ok_r = ::obj_get_range(cli, key[..], 6, 5, rng) && rng[..] == "minio";
            let ok_cas = ::obj_put_cas(cli, key[..], got_et[..], "gfork-minio-v2", et2) == s3::OBJ_OK;
            var listed: u8[][>..] = [];
            let ok_ls = ::obj_list(cli, "ci/", listed) && listed.len >= 1;
            let ok_del = ::obj_del(cli, key[..]);
            print("  [LIVE MinIO S3 gate: bucket=", ok_bkt, " put_if_absent=", ok_p1,
                  " 412=", ok_412, " get=", ok_g, " range=", ok_r, " cas=", ok_cas, " list=", ok_ls, "]\n");
            test::check(r, "live_minio_s3_sigv4_cas_range_list_delete",
                        ok_bkt && ok_p1 && ok_412 && ok_g && ok_r && ok_cas && ok_ls && ok_del);
        }
    }

    // ------------------------------------------------------------------------
    // 8. Live Real Postgres Integration Gate (`GOOSE_TEST_PG_PORT`)
    // ------------------------------------------------------------------------
    {
        var pg_port_s: u8[>..] = [];
        if env("GOOSE_TEST_PG_PORT", pg_port_s) && pg_port_s.len > 0 {
            let pport, ok_pp = pgwire::parse_pos_int(pg_port_s[..]);
            var pg = pgwire::PgConn {};
            let ok_c = ok_pp && pgwire::connect(pg, pgwire::PgConfig {
                host: "127.0.0.1", port: pport, user: "postgres", password: "gforkpgpassword", database: "postgres",
            });
            var qr1 = pgwire::QueryResult {};
            let ok_ddl = ok_c && pgwire::query_simple(pg,
                "CREATE TABLE IF NOT EXISTS gfork_cdc_ci (k TEXT PRIMARY KEY, v TEXT NOT NULL, lsn BIGINT NOT NULL)", qr1);
            var qr2 = pgwire::QueryResult {};
            let ok_cdc1 = ok_ddl && pgwire::cdc_upsert_kv(pg, "gfork_cdc_ci", "user:1", "Ada", 10, qr2);
            let ok_cdc_old = ok_cdc1 && pgwire::cdc_upsert_kv(pg, "gfork_cdc_ci", "user:1", "Stale", 5, qr2);
            var qr3 = pgwire::QueryResult {};
            let prms: (const u8[:])[1] = ["user:1"];
            let ok_sel = ok_cdc_old && pgwire::query_params(pg, "SELECT v, lsn::text FROM gfork_cdc_ci WHERE k = $1", prms[..], qr3);
            let v0, v0_ok = pgwire::cell_text(qr3, 0, 0);
            let l0, l0_ok = pgwire::cell_text(qr3, 0, 1);
            pgwire::close(pg);
            print("  [LIVE Postgres pgwire gate: conn=", ok_c, " cdc=", ok_cdc_old, " row=(", v0, ",", l0, ")]\n");
            test::check(r, "live_postgres_pgwire_scram_sha256_and_lsn_guarded_cdc",
                        ok_c && ok_ddl && ok_cdc1 && ok_cdc_old && ok_sel && v0_ok && l0_ok && v0 == "Ada" && l0 == "10");
        }
    }

    if test::finish(r, "phase37a_track3_verify") != 0 { abort("phase37a_track3_verify failed"); }
}
