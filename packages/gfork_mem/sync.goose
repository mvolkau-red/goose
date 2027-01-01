// Stage 49B: Live Multi-Agent Sharing (SPSC -> `commit_batch` -> HoL-Free `"GWAL"` `SharedPage<u8>`),
// Git-Branch Fork, `gfork_crdt` `AWSet`/`AWMap`/`MVReg<u8[32]>` Conflict Surfacing (NEVER silent LWW!),
// and Scrubbed + Authenticated Portable `.gfmem` Merkle-DAG Export/Import!
// (`packages/gfork_mem/sync.goose`, 0 C++, 0 new `stdlib/` files).
namespace gfork_mem;

import std, os, binary, blake3, crypto, sim, storage_sim, gfork_core, gfork_columns, gfork_crdt;
import gfork_pack.riblt;
import mem_store;

const GFMEM_MAGIC:         u32 = 0x4D4D4647; // "GFMM"
const GFMEM_VERSION:       u16 = 1;
const GFMEM_FLAG_TEMPORAL: u16 = 1; // preserves `valid_from_lsn`, `valid_to_lsn`, & `supersedes_id` per node

// Contradictory sibling claim surfaced by `MVReg` / `AWMap` (NEVER silently overwritten!).
struct ClaimConflict {
    claim_key:   u64 = 0,
    n_siblings:  i64 = 0,
    dig_a:       u8[32] = [0; 32],
    dig_b:       u8[32] = [0; 32],
}

// Replicated memory metadata replica backed by `gfork_crdt::AWSet<u64>` (live node IDs) and
// `gfork_crdt::AWMap<u64, u8[32]>` + `MVReg<u8[32]>` (preserving EVERY concurrent contradictory sibling!).
root struct MemSyncReplica {
    replica_id: u16 = 1,
    branch_id:  u64 = 0,
    live_nodes: gfork_crdt::AWSet<u64> = gfork_crdt::AWSet<u64> {},
    claims:     gfork_crdt::AWMap<u64, u8[32]> = gfork_crdt::AWMap<u64, u8[32]> {},
    head_reg:   gfork_crdt::MVReg<u8[32]> = gfork_crdt::MVReg<u8[32]> {},
    last_hlc:   u64 = 0,
}

fn sync_replica_init(r: MemSyncReplica&, replica_id: u16, branch_id: u64 = 0) {
    r.replica_id = replica_id;
    r.branch_id = branch_id;
    r.live_nodes = gfork_crdt::AWSet<u64> {};
    r.claims = gfork_crdt::AWMap<u64, u8[32]> {};
    r.head_reg = gfork_crdt::MVReg<u8[32]> {};
    r.last_hlc = 0;
}

// Forks a git-branch replica (`O(N)` exact causal state copy with a new distinct `replica_id`!).
fn sync_replica_fork(src: const MemSyncReplica&, new_replica_id: u16, new_branch_id: u64,
                     dst: MemSyncReplica&) -> bool {
    sync_replica_init(dst, new_replica_id, new_branch_id);
    if !gfork_crdt::awset_join(dst.live_nodes, src.live_nodes) { return false; }
    if !gfork_crdt::awmap_join(dst.claims, src.claims) { return false; }
    if !gfork_crdt::mvreg_join(dst.head_reg, src.head_reg) { return false; }
    dst.last_hlc = src.last_hlc;
    return true;
}

fn sync_add_node(r: MemSyncReplica&, node_id: u64) -> bool {
    var delta = gfork_crdt::AWSet<u64> {};
    return gfork_crdt::awset_add(r.live_nodes, r.replica_id, node_id, delta);
}

fn sync_remove_node(r: MemSyncReplica&, node_id: u64) -> bool {
    var delta = gfork_crdt::AWSet<u64> {};
    return gfork_crdt::awset_remove(r.live_nodes, node_id, delta);
}

// Records a claim `claim_key -> BLAKE3(claim_text)` into BOTH `AWMap<u64, u8[32]>` and `head_reg: MVReg<u8[32]>`.
// Concurrent writes on different replicas produce distinct causal dots -> 100% preserved & surfaced!
fn sync_put_claim(r: MemSyncReplica&, claim_key: u64, claim_digest: u8[32]) -> bool {
    var dmap = gfork_crdt::AWMap<u64, u8[32]> {};
    if !gfork_crdt::awmap_put(r.claims, r.replica_id, claim_key, claim_digest, dmap) {
        return false;
    }
    var dreg = gfork_crdt::MVReg<u8[32]> {};
    return gfork_crdt::mvreg_write(r.head_reg, r.replica_id, claim_digest, dreg);
}

// Commutative, associative, idempotent CRDT join (Strong Eventual Consistency!).
fn sync_merge(dst: MemSyncReplica&, src: const MemSyncReplica&) -> bool {
    if !gfork_crdt::awset_join(dst.live_nodes, src.live_nodes) { return false; }
    if !gfork_crdt::awmap_join(dst.claims, src.claims) { return false; }
    if !gfork_crdt::mvreg_join(dst.head_reg, src.head_reg) { return false; }
    if src.last_hlc > dst.last_hlc { dst.last_hlc = src.last_hlc; }
    return true;
}

// Surfaces ALL contradictory concurrent claims (`>= 2` distinct sibling digests for the same `claim_key`)!
fn sync_list_conflicts(r: const MemSyncReplica&, out: ClaimConflict[>..]&) -> i64 {
    out.clear();
    let ents = r.claims.dk.entries[..];
    var seen_keys: u64[>..] = [];
    for i in 0..ents.len {
        let k = ents[i].val.key;
        var already = false;
        for sk in seen_keys { if sk == k { already = true; break; } }
        if already { continue; }
        seen_keys.push(k);

        // Order-independent deduplication of sibling digests so `[A, B, B]` and `[B, B, A]`
        // always report exact `n_siblings == 2` across all replicas!
        var uniq: u8[32][>..] = [];
        for j in 0..ents.len {
            if ents[j].val.key != k { continue; }
            let d = ents[j].val.val;
            var dup = false;
            for u in uniq {
                if u[..] == d[..] { dup = true; break; }
            }
            if !dup { uniq.push(d); }
        }
        if uniq.len >= 2 {
            out.push(ClaimConflict { claim_key: k, n_siblings: uniq.len, dig_a: uniq[0], dig_b: uniq[1] });
        }
    }
    return out.len;
}

// ---- Live Multi-Agent HoL-Free `"GWAL"` `SharedPage<u8>` Fan-Out (RYW for Concurrent Subagents) ----
// Eliminates `OptMem`'s subagent write ban: each subagent stages into its own SPSC `worker_id` slot on
// `GforkCore`, a single atomic `commit_batch` seals the WAL, and committed deltas fan out as immutable
// `"GWAL"` `SharedPage<u8>` frames so slow readers NEVER block writers!
fn hub_publish_gwal_frame(base_lsn: u64, raw_payload: const u8[:]) -> linear SharedPage<u8>, bool {
    var frame: u8[>..] = [];
    binary::write_u32le(frame, gfork_core::SHARED_WAL_MAGIC); // "GWAL"
    binary::write_u64le(frame, base_lsn);
    binary::write_u64le(frame, 0);
    binary::write_u64le(frame, raw_payload.len as! u64);
    frame.append(raw_payload);
    return build_shared<u8>(frame.len) { pb =>
        page_write_bytes(pb, 0, frame[..])
    };
}

fn hub_verify_gwal_frame(sp: const SharedPage<u8>&) -> u64, i64, bool {
    let v = shared_view<u8>(sp);
    if v.len < gfork_core::SHARED_WAL_HDR_BYTES { return 0, 0, false; }
    let mag = binary::u32le(v, 0);
    if mag != gfork_core::SHARED_WAL_MAGIC { return 0, 0, false; }
    let lsn = binary::u64le(v, 4);
    let rlen = binary::u64le(v, 20) as! i64;
    if rlen < 0 || rlen > v.len - gfork_core::SHARED_WAL_HDR_BYTES { return 0, 0, false; }
    return lsn, rlen, true;
}

// Multi-agent atomic write + HoL-free `"GWAL"` fan-out: commits 2+ subagent writes via distinct SPSC
// worker rings in ONE `gfork_core::commit_batch` and returns an immutable `linear SharedPage<u8>` delta!
fn hub_commit_multi_agent<D>(st: MemStore&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             agent_ids: const i64[:], tenant_id: u32,
                             titles: const (const u8[:])[:], payloads: const (const u8[:])[:],
                             now_ms: u64, out_nids: u32[>..]&) -> linear SharedPage<u8>, u64, bool {
    out_nids.clear();
    let m = min(agent_ids.len, min(titles.len, payloads.len));
    var delta_raw: u8[>..] = [];
    for i in 0..m {
        let nid, ok = mem_put_node(st, tenant_id, TrustTier.SessionDraft, 0,
                                   titles[i], payloads[i], payloads[i], 0, 0, now_ms, false);
        if !ok {
            gfork_core::init_workers(core);
            for prev_n in out_nids { st.chunk_live[prev_n] = 0; }
            out_nids.clear();
            return shared_empty<u8>(), 0, false;
        }
        out_nids.push(nid);
        var kbuf: u8[8] = [0; 8];
        store_le64(kbuf[..], 0, nid);
        let l1 = mem_node_l1(st, nid);
        if !gfork_core::enqueue_put(core, agent_ids[i], MEM_TBL_NODES, kbuf[..], l1) {
            gfork_core::init_workers(core);
            for prev_n in out_nids { st.chunk_live[prev_n] = 0; }
            out_nids.clear();
            return shared_empty<u8>(), 0, false;
        }
        binary::write_u32le(delta_raw, nid);
        binary::write_u32le(delta_raw, l1.len as! u32);
        delta_raw.append(l1);
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok {
        gfork_core::init_workers(core);
        for prev_n in out_nids { st.chunk_live[prev_n] = 0; }
        out_nids.clear();
        return shared_empty<u8>(), 0, false;
    }
    let sp, ok_sp = hub_publish_gwal_frame(cr.last_lsn, delta_raw[..]);
    return sp, cr.last_lsn, ok_sp;
}

// ---- Portable Scrubbed & Authenticated `.gfmem` Merkle-DAG Bundle Export / Import ----
// Format:
//   [4B "GFMM"][2B ver=1][2B flags][8B cur_lsn][32B mmr_root][4B n_nodes]
//   per-node: [1B trust][1B flags][4B tenant][8B ast_hash][8B hlc]
//             [optional GFMEM_FLAG_TEMPORAL: 8B valid_from_lsn + 8B valid_to_lsn + 4B supersedes]
//             [4B l0_len][l0][4B l1_len][l1]
//   [32B keyed-BLAKE3 auth tag over entire preceding payload]
fn gfmem_export(st: const MemStore&, auth_key32: const u8[32]&, out: u8[>..]&) -> bool {
    out.clear();
    binary::write_u32le(out, GFMEM_MAGIC);
    binary::write_u16le(out, GFMEM_VERSION);
    binary::write_u16le(out, GFMEM_FLAG_TEMPORAL);
    binary::write_u64le(out, st.cur_lsn);
    var live_cnt: u32 = 0;
    var orig_to_exp: u32[>..] = [];
    orig_to_exp.resize(st.spans.len, MEM_NO_SUPERSEDE);
    var bundle_mmr = gfork_columns::RgCompactMmr {};
    gfork_columns::rg_mmr_init(bundle_mmr);
    var sc0: u8[>..] = [];
    var sc1: u8[>..] = [];
    var rec_buf: u8[>..] = [];
    for i in 0..st.spans.len {
        if st.chunk_live[i] == 0 || (st.spans[i].flags & MEM_FLAG_STALE_AST) != 0 { continue; }
        orig_to_exp[i] = live_cnt;
        live_cnt += 1;
        let sp = st.spans[i];
        let pv = st.provs[i];
        // Belt-and-suspenders scrub on export: guarantees 0 raw secret/PII bytes in `.gfmem`!
        let _ = mem_scrub_text(mem_node_l0(st, i), sc0);
        let _ = mem_scrub_text(mem_node_l1(st, i), sc1);
        var ndig: u8[32] = [0; 32];
        blake3::hash_into(sc1[..], ndig);
        let _ = gfork_columns::rg_mmr_append(bundle_mmr, ndig);
        rec_buf.push(sp.trust);
        rec_buf.push(sp.flags & (~MEM_FLAG_FSST_COMP));
        binary::write_u32le(rec_buf, pv.tenant_id);
        binary::write_u64le(rec_buf, pv.ast_hash);
        binary::write_u64le(rec_buf, pv.hlc);
        binary::write_u64le(rec_buf, pv.valid_from_lsn);
        binary::write_u64le(rec_buf, pv.valid_to_lsn);
        let raw_sup = if i < st.supersedes.len { st.supersedes[i] } else { MEM_NO_SUPERSEDE };
        let mapped_sup = if raw_sup != MEM_NO_SUPERSEDE && raw_sup < i {
            orig_to_exp[raw_sup]
        } else {
            MEM_NO_SUPERSEDE
        };
        binary::write_u32le(rec_buf, mapped_sup);
        binary::write_u32le(rec_buf, sc0.len as! u32);
        rec_buf.append(sc0[..]);
        binary::write_u32le(rec_buf, sc1.len as! u32);
        rec_buf.append(sc1[..]);
    }
    let root = gfork_columns::rg_mmr_root(bundle_mmr);
    out.append(root[..]);
    binary::write_u32le(out, live_cnt);
    out.append(rec_buf[..]);
    let tag = blake3::keyed_hash(auth_key32, out[..]);
    out.append(tag[..]);
    return true;
}

// Fail-closed `.gfmem` import: verifies magic, version, header flags (v1 or v1+TEMPORAL),
// constant-time keyed-BLAKE3 signature, HLC drift bounds, chronology invariants, & TrustTier barriers!
fn gfmem_import(bundle: const u8[:], auth_key32: const u8[32]&, st: MemStore&, now_ms: u64) -> i64, bool {
    // Min size: 4+2+2+8+32+4 = 52 header + 32 tag = 84 bytes.
    if bundle.len < 84 { return 0, false; }
    let body_len = bundle.len - 32;
    let expect_tag = blake3::keyed_hash(auth_key32, bundle[..body_len]);
    if !crypto::ct_eq(expect_tag[..], bundle[body_len..]) { return 0, false; }

    if binary::u32le(bundle, 0) != GFMEM_MAGIC { return 0, false; }
    if binary::u16le(bundle, 4) != GFMEM_VERSION { return 0, false; }
    let hdr_flags = binary::u16le(bundle, 6);
    if (hdr_flags & (~GFMEM_FLAG_TEMPORAL)) != 0 { return 0, false; }
    let has_temporal = (hdr_flags & GFMEM_FLAG_TEMPORAL) != 0;
    let hdr_lsn = binary::u64le(bundle, 8);
    if hdr_lsn >= 0xFFFFFFFFFFFFFF00 { return 0, false; }
    let n_nodes = binary::u32le(bundle, 48) as i64;
    if n_nodes < 0 || st.spans.len + n_nodes >= MEM_NO_SUPERSEDE { return 0, false; }
    let tla_flags: u8 = MEM_FLAG_TLA_IND | MEM_FLAG_TLA_BUG | MEM_FLAG_TLA_TYPE;
    let priv_flags: u8 = MEM_FLAG_ESSENTIAL | MEM_FLAG_PINNED | tla_flags;
    let rec_hdr_sz: i64 = if has_temporal { 46 } else { 26 };

    // Pass 1 (Atomic Validation): verify ALL record bounds, exact EOF, `mmr_root`, chronology, tenant/trust DAG, HLC drift & TrustTier BEFORE mutating `st`!
    var vmmr = gfork_columns::RgCompactMmr {};
    gfork_columns::rg_mmr_init(vmmr);
    var rec_tenants: u32[>..] = [];
    var rec_trusts: i64[>..] = [];
    var vpos: i64 = 52;
    for ri in 0..n_nodes {
        if vpos + rec_hdr_sz + 4 > body_len { return 0, false; }
        let trust_b = bundle[vpos];
        let flags_b = bundle[vpos + 1] & (~(MEM_FLAG_FSST_COMP | MEM_FLAG_STALE_AST));
        let tenant  = binary::u32le(bundle, vpos + 2);
        let hlc     = binary::u64le(bundle, vpos + 14);
        let tier_r  = trust_rank(trust_from_u8(trust_b));
        rec_tenants.push(tenant);
        rec_trusts.push(tier_r);
        if has_temporal {
            let vf = binary::u64le(bundle, vpos + 22);
            let vt = binary::u64le(bundle, vpos + 30);
            let sup = binary::u32le(bundle, vpos + 38);
            if vf >= 0xFFFFFFFFFFFFFF00 || vt >= 0xFFFFFFFFFFFFFF00 { return 0, false; }
            if vt != 0 && vt < vf { return 0, false; }
            if sup != MEM_NO_SUPERSEDE {
                if sup >= ri { return 0, false; }
                if rec_tenants[sup] != tenant { return 0, false; }
                if tier_r < rec_trusts[sup] { return 0, false; }
            }
        }
        let l0_len = binary::u32le(bundle, vpos + rec_hdr_sz - 4) as i64;
        vpos += rec_hdr_sz;
        if l0_len < 0 || l0_len > body_len - vpos - 4 { return 0, false; }
        vpos += l0_len;
        let l1_len = binary::u32le(bundle, vpos) as i64;
        vpos += 4;
        if l1_len < 0 || l1_len > body_len - vpos { return 0, false; }
        var ndig: u8[32] = [0; 32];
        blake3::hash_into(bundle[vpos..vpos + l1_len], ndig);
        let _ = gfork_columns::rg_mmr_append(vmmr, ndig);
        vpos += l1_len;
        if hlc != 0 && !gfork_crdt::hlc_within_drift(hlc, now_ms, 5000) { return 0, false; }
        let tier = trust_from_u8(trust_b);
        if tier == TrustTier.UntrustedTool && (flags_b & priv_flags) != 0 { return 0, false; }
        if tier != TrustTier.VerifierProved && (flags_b & tla_flags) != 0 { return 0, false; }
    }
    if vpos != body_len { return 0, false; }
    let got_root = gfork_columns::rg_mmr_root(vmmr);
    if !crypto::ct_eq(got_root[..], bundle[16..48]) { return 0, false; }

    // Pass 2 (Commit): all records validated -> admit cleanly into `st` and restore chronology.
    let base_nid = st.spans.len as! u32;
    var max_lsn = if hdr_lsn > st.cur_lsn { hdr_lsn } else { st.cur_lsn };
    var pos: i64 = 52;
    var imported: i64 = 0;
    for _ in 0..n_nodes {
        let trust_b = bundle[pos];
        let flags_b = bundle[pos + 1];
        let tenant  = binary::u32le(bundle, pos + 2);
        let ast_h   = binary::u64le(bundle, pos + 6);
        let hlc     = binary::u64le(bundle, pos + 14);
        var vf: u64 = 0;
        var vt: u64 = 0;
        var sup: u32 = MEM_NO_SUPERSEDE;
        if has_temporal {
            vf  = binary::u64le(bundle, pos + 22);
            vt  = binary::u64le(bundle, pos + 30);
            sup = binary::u32le(bundle, pos + 38);
        }
        let l0_len = binary::u32le(bundle, pos + rec_hdr_sz - 4) as i64;
        pos += rec_hdr_sz;
        let l0 = bundle[pos..pos + l0_len];
        pos += l0_len;
        let l1_len = binary::u32le(bundle, pos) as i64;
        pos += 4;
        let l1 = bundle[pos..pos + l1_len];
        pos += l1_len;

        let tier = trust_from_u8(trust_b);
        let nid, ok = mem_put_node(st, tenant, tier, flags_b, l0, l1, l1, ast_h, hlc, now_ms, false);
        if !ok { return imported, false; }
        if has_temporal {
            st.provs[nid].valid_from_lsn = vf;
            st.provs[nid].valid_to_lsn = vt;
            st.spans[nid].valid_to_lsn = (if vt > 0xFFFFFFFF { 0xFFFFFFFF } else { vt }) as! u32;
            st.supersedes[nid] = if sup == MEM_NO_SUPERSEDE { MEM_NO_SUPERSEDE } else { base_nid + sup };
            if vf > max_lsn { max_lsn = vf; }
            if vt > max_lsn { max_lsn = vt; }
        }
        imported += 1;
    }
    if max_lsn > st.cur_lsn { st.cur_lsn = max_lsn; }
    return imported, true;
}

// `CP-195r`: 1-RTT $O(d)$-wire `RIBLT` set reconciliation over `AWSet` live node IDs.
fn sync_collect_live_ids(r: const MemSyncReplica&, out: u64[>..]&) {
    out.clear();
    for e in r.live_nodes.dk.entries {
        var dup = false;
        for x in out { if x == e.val { dup = true; break; } }
        if !dup { out.push(e.val); }
    }
}

fn sync_riblt_sketch(r: const MemSyncReplica&, n_syms: i64, out_syms: riblt::CodedSymbol[>..]&) {
    var ids: u64[>..] = [];
    sync_collect_live_ids(r, ids);
    riblt::encode_prefix(ids[..], n_syms, out_syms);
}

fn sync_riblt_reconcile(local_r: const MemSyncReplica&, remote_r: const MemSyncReplica&,
                        only_local: u64[>..]&, only_remote: u64[>..]&,
                        max_syms: i64 = 4096) -> i64, bool {
    var l_ids: u64[>..] = [];
    var r_ids: u64[>..] = [];
    sync_collect_live_ids(local_r, l_ids);
    sync_collect_live_ids(remote_r, r_ids);
    return riblt::reconcile_adaptive(l_ids[..], r_ids[..], only_local, only_remote, max_syms);
}
