// Stage 49B: Anti-Poisoned Merkle-Zoom Memory Store, Isolated Mutable Scratchpad & GforkCore/CAS Bridge
// (`packages/gfork_mem/mem_store.goose`, 0 C++, 0 new `stdlib/` files).
namespace gfork_mem;

import std, os, fs, binary, blake3, cas, json, sim, storage_sim, gfork_core, gfork_kv, gfork_columns;
import gfork_crdt, gfork_decide;
import gfork_search.code_features;
import sketch;
import code_index;

// GforkCore table IDs mounted at `.gfork/mem/core.gfc` (`table_id`s 1..5).
const MEM_TBL_NODES:    u8 = 1;
const MEM_TBL_EDGES:    u8 = 2;
const MEM_TBL_RECEIPTS: u8 = 3;
const MEM_TBL_TLA:      u8 = 4;
const MEM_TBL_SCRATCH:  u8 = 5;

// Node flags (bitmask in `MemSpanRef.flags`).
const MEM_FLAG_ESSENTIAL: u8 = 1 << 0; // included in `wake` pack
const MEM_FLAG_STALE_AST: u8 = 1 << 1; // semantic `ast_hash` edit invalidated this node
const MEM_FLAG_FSST_COMP: u8 = 1 << 2; // L1/L2 payload compressed with `FsstTable`
const MEM_FLAG_PINNED:    u8 = 1 << 3; // pinned by `nap` (head/tail/essential)
const MEM_FLAG_TLA_IND:   u8 = 1 << 4; // `CP-179` proved `tla_ind1` inductive sub-lemma
const MEM_FLAG_TLA_BUG:     u8 = 1 << 5; // `CP-179` `tla_bug1` pre-BFS replay trace
const MEM_FLAG_TLA_TYPE:    u8 = 1 << 6; // `CP-179` inferred `TypeOK`
const MEM_FLAG_PERF_LESSON: u8 = 1 << 7; // `CP-199` 3-Bar Anti-Overfit universal `perf_lesson1` rule

// Monotonic OWASP ASI06 Trust Hierarchy (`UntrustedTool` can NEVER auto-promote to `wake`/`Essential`!).
enum TrustTier {
    UntrustedTool,
    SessionDraft,
    UserAuthored,
    VerifierProved,
}

pure inline fn trust_rank(t: TrustTier) -> i64 {
    return match t {
        TrustTier.UntrustedTool  => 0,
        TrustTier.SessionDraft   => 1,
        TrustTier.UserAuthored   => 2,
        TrustTier.VerifierProved => 3,
    };
}

pure inline fn trust_from_u8(v: u8) -> TrustTier {
    // Fail-closed: only exact 1/2/3 map above `UntrustedTool`; unknown >=4 degrades safely to `UntrustedTool`!
    if v == 3 { return TrustTier.VerifierProved; }
    if v == 2 { return TrustTier.UserAuthored; }
    if v == 1 { return TrustTier.SessionDraft; }
    return TrustTier.UntrustedTool;
}

// Single-use unforgeable `sealed` + `linear` capability required to explicitly promote an `UntrustedTool`
// memory node into `UserAuthored` / `Essential` (`wake`) memory without a deterministic `VerifierProved` receipt.
sealed struct UserPromoteCap {
    sealed agent_id:  u64 = 0,
    sealed tenant_id: u32 = 0,
    sealed issued_ms: u64 = 0,
}

trusted fn issue_user_promote_cap(agent_id: u64, tenant_id: u32, now_ms: u64) -> linear UserPromoteCap {
    return UserPromoteCap { agent_id: agent_id, tenant_id: tenant_id, issued_ms: now_ms };
}

trusted fn consume_user_promote_cap(cap: linear UserPromoteCap) -> u64, u32 {
    let who = cap.agent_id;
    let tid = cap.tenant_id;
    let _ .= cap;
    return who, tid;
}

// Zoom granularity levels (`L0 -> L1 -> L2 -> Raw`).
const ZOOM_L0_TITLE:    u8  = 0;
const ZOOM_L1_SUMMARY:  u8  = 1;
const ZOOM_L2_DETAIL:   u8  = 2;
const ZOOM_L3_RAW:      u8  = 3;
const MEM_NO_SUPERSEDE: u32 = 0xFFFFFFFF;

pure inline fn clamp_lsn32(lsn: u64) -> u32 {
    return (if lsn > 0xFFFFFFFF { 0xFFFFFFFF } else { lsn }) as! u32;
}

// 16-byte L1-cache-hot descriptor (`4+4+2+1+1+4 = 16 B`).
struct MemSpanRef {
    node_id:      u32 = 0,
    chunk_id:     u32 = 0,
    tok_est:      u16 = 0,
    trust:        u8  = 0,
    flags:        u8  = 0,
    valid_to_lsn: u32 = 0, // 0 = currently valid; > 0 = non-destructively closed at LSN
}

// 104-byte full provenance anchor (`32+8+32+8+8+8+4+4 = 104 B`).
struct ProvenancePtr {
    blake3_hash:    u8[32] = [0; 32],
    ast_hash:       u64    = 0,
    receipt_hash:   u8[32] = [0; 32],
    valid_from_lsn: u64    = 0,
    valid_to_lsn:   u64    = 0,
    hlc:            u64    = 0,
    tenant_id:      u32    = 0,
    byte_len:       u32    = 0,
}

struct MemRecallHit {
    node_id: u32 = 0,
    score:   f64 = 0.0,
    trust:   u8  = 0,
    tok_est: u16 = 0,
}

// Derives a deployment-scoped BLAKE3 scrubbing key (prefers `GFORK_MEM_SCRUB_KEY` env override over a
// host/process domain key so no hardcoded plaintext key is reused across deployments!).
fn mem_runtime_scrub_key() -> u8[32] {
    var env_k: u8[>..] = [];
    if env("GFORK_MEM_SCRUB_KEY", env_k) && env_k.len > 0 {
        let k = blake3::derive_key("gfork.mem.scrub.env.v2", env_k[..]);
        secure_zero(env_k[..]);
        return k;
    }
    var seed_mat: u8[>..] = [];
    let _ = env("USERNAME", seed_mat);
    let _ = env("USER", seed_mat);
    let _ = env("HOSTNAME", seed_mat);
    let _ = env("COMPUTERNAME", seed_mat);
    return blake3::derive_key("gfork.mem.scrub.host.v2", seed_mat[..]);
}

pure fn mem_is_alnum(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

pure fn mem_is_tok_val(b: u8) -> bool {
    return mem_is_alnum(b) || b == '_' || b == '-' || b == '.' || b == '/' || b == '+' || b == '=';
}

pure fn mem_is_email_ch(b: u8) -> bool {
    return mem_is_alnum(b) || b == '_' || b == '-' || b == '.' || b == '+';
}

pure fn mem_ci_prefix(s: const u8[:], pfx: const u8[:]) -> bool {
    if s.len < pfx.len { return false; }
    for i in 0..pfx.len {
        var a = s[i];
        var b = pfx[i];
        if a >= 'A' && a <= 'Z' { a += 32; }
        if b >= 'A' && b <= 'Z' { b += 32; }
        if a != b { return false; }
    }
    return true;
}

fn mem_append_redacted(out: u8[>..]&, kind: const u8[:], raw: const u8[:]) {
    var sk = mem_runtime_scrub_key();
    let dig = blake3::keyed_hash(sk, raw);
    secure_zero(sk[..]);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    out.append("[REDACTED:");
    out.append(kind);
    out.push(':');
    if hx.len >= 8 { out.append(hx[..8]); }
    out.push(']');
}

// Strict O(N) runtime PII/secret scrubber (OWASP ASI06 + GDPR firewall before any memory write or `.gfmem` export).
fn mem_scrub_text(src: const u8[:], dst: u8[>..]&) -> bool {
    dst.clear();
    var scrubbed = false;
    var i: i64 = 0;
    let n = src.len;
    var next_at: i64 = find_byte(src, '@');
    while i < n {
        let c = src[i];
        // 1. High-signal API secrets (`sk-`, `ghp_`, `gho_`, `AKIA`, `Bearer `)
        if (c == 's' && i + 12 <= n && src[i..i + 3] == "sk-") ||
           (c == 'g' && i + 12 <= n && (src[i..i + 4] == "ghp_" || src[i..i + 4] == "gho_")) ||
           (c == 'A' && i + 16 <= n && src[i..i + 4] == "AKIA") {
            let st = i;
            i += 3;
            while i < n && mem_is_tok_val(src[i]) { i += 1; }
            if i - st >= 12 {
                mem_append_redacted(dst, "SECRET", src[st..i]);
                scrubbed = true;
                continue;
            }
            dst.append(src[st..i]);
            continue;
        }
        if (c == 'B' || c == 'b') && i + 12 <= n && mem_ci_prefix(src[i..], "bearer ") {
            dst.append(src[i..i + 7]);
            let st = i + 7;
            var e = st;
            while e < n && mem_is_tok_val(src[e]) { e += 1; }
            if e - st >= 8 {
                mem_append_redacted(dst, "SECRET", src[st..e]);
                scrubbed = true;
                i = e;
                continue;
            }
            i += 7;
            continue;
        }
        // 2. Key-value secret fields (`password=`, `db.password=`, `api_key=`, `secret=`, `auth_token=`)
        if c == 'p' || c == 'P' || c == 'a' || c == 'A' || c == 's' || c == 'S' || c == 't' || c == 'T' {
            var klen: i64 = 0;
            if mem_ci_prefix(src[i..], "password") { klen = 8; }
            else if mem_ci_prefix(src[i..], "api_key") { klen = 7; }
            else if mem_ci_prefix(src[i..], "secret") { klen = 6; }
            else if mem_ci_prefix(src[i..], "token") { klen = 5; }
            if klen > 0 && (i == 0 || !mem_is_alnum(src[i - 1])) {
                var p = i + klen;
                if p < n && (src[p] == '"' || src[p] == '\'') { p += 1; }
                while p < n && (src[p] == ' ' || src[p] == '\t') { p += 1; }
                if p < n && (src[p] == '=' || src[p] == ':') {
                    p += 1;
                    while p < n && (src[p] == ' ' || src[p] == '\t') { p += 1; }
                    var q: u8 = 0;
                    if p < n && (src[p] == '"' || src[p] == '\'') { q = src[p]; p += 1; }
                    let vs = p;
                    if q != 0 {
                        while p < n && src[p] != q && src[p] != '\n' { p += 1; }
                    } else {
                        while p < n && mem_is_tok_val(src[p]) { p += 1; }
                    }
                    if p > vs {
                        dst.append(src[i..vs]);
                        mem_append_redacted(dst, "SECRET", src[vs..p]);
                        scrubbed = true;
                        if q != 0 && p < n && src[p] == q { dst.push(q); p += 1; }
                        i = p;
                        continue;
                    }
                }
            }
        }
        // 3. SSN `DDD-DD-DDDD`
        if c >= '0' && c <= '9' && i + 11 <= n &&
           src[i + 3] == '-' && src[i + 6] == '-' &&
           src[i + 1] >= '0' && src[i + 1] <= '9' && src[i + 2] >= '0' && src[i + 2] <= '9' &&
           src[i + 4] >= '0' && src[i + 4] <= '9' && src[i + 5] >= '0' && src[i + 5] <= '9' &&
           src[i + 7] >= '0' && src[i + 7] <= '9' && src[i + 8] >= '0' && src[i + 8] <= '9' &&
           src[i + 9] >= '0' && src[i + 9] <= '9' && src[i + 10] >= '0' && src[i + 10] <= '9' &&
           (i == 0 || src[i - 1] < '0' || src[i - 1] > '9') &&
           (i + 11 == n || src[i + 11] < '0' || src[i + 11] > '9') {
            mem_append_redacted(dst, "PII", src[i..i + 11]);
            scrubbed = true;
            i += 11;
            continue;
        }
        // 4. O(N) email `user@domain.tld`
        if next_at >= 0 && i > next_at {
            let rel_at = find_byte(src[i..], '@');
            next_at = if rel_at >= 0 { i + rel_at } else { -1 };
        }
        if next_at > i && next_at - i <= 64 && mem_is_email_ch(c) && (i == 0 || !mem_is_email_ch(src[i - 1])) {
            var all_em = true;
            for j in i..next_at {
                if !mem_is_email_ch(src[j]) { all_em = false; break; }
            }
            if all_em && next_at + 3 < n {
                var k = next_at + 1;
                var has_dot = false;
                while k < n && mem_is_email_ch(src[k]) {
                    if src[k] == '.' { has_dot = true; }
                    k += 1;
                }
                if has_dot && k > next_at + 3 && src[k - 1] != '.' {
                    mem_append_redacted(dst, "PII", src[i..k]);
                    scrubbed = true;
                    i = k;
                    continue;
                }
            }
        }
        dst.push(c);
        i += 1;
    }
    return scrubbed;
}

// ---- Primary Immutable Memory Store (`MemStore`) ----
// Shares `.gfork/` store root (`.gfork/mem/core.gfc` + `.gfork/cas` `cas.v2`), `RgCompactMmr` (1.7 KiB),
// FSST-compressed L1/L2 zoom payloads, `Sketch256` sidecars, and `T-Search` `ChunkRegistry` ACL!
root struct MemStore {
    store_root:      u8[>..],
    cas_dir:         u8[>..],
    cur_lsn:         u64 = 0,
    last_hlc:        u64 = 0,
    mmr:             gfork_columns::RgCompactMmr = gfork_columns::RgCompactMmr {},
    fsst:            gfork_columns::FsstTable    = gfork_columns::FsstTable {},
    fsst_trained:    bool = false,
    // Parallel per-node SoA arrays (`0..spans.len`, zero nested `root struct`s!)
    spans:           MemSpanRef[>..],
    provs:           ProvenancePtr[>..],
    sketches:        Sketch256[>..],
    salience:        f32[>..],
    supersedes:      u32[>..], // `MEM_NO_SUPERSEDE` (0xFFFFFFFF) or node_id superseded by this node
    // Zoom text slabs (`L0` title, `L1` summary, `L2` detail [optionally FSST-compressed], `L3` CAS hex64)
    l0_text:         u8[>..],
    l0_lc:           u8[>..],
    l0_offs:         i32[>..],
    l0_lens:         i32[>..],
    l1_text:         u8[>..],
    l1_lc:           u8[>..],
    l1_offs:         i32[>..],
    l1_lens:         i32[>..],
    l2_text:         u8[>..],
    l2_offs:         i32[>..],
    l2_lens:         i32[>..],
    cas_hexes:       u8[>..], // 64 bytes per node pointing into `.gfork/cas` `cas.v2`
    // Grounding & Tenant ACL mirror (`gfork_decide::ChunkMeta` flat slab)
    chunk_tenants:   u32[>..],
    chunk_lens:      u32[>..],
    chunk_live:      u8[>..],
    // Stats & Security Audit counters
    rejected_drift:  i64 = 0,
    rejected_trust:  i64 = 0,
    scrubbed_writes: i64 = 0,
}

fn mem_store_init(st: MemStore&, root_dir: const u8[:]) {
    st.store_root.clear();
    st.cas_dir.clear();
    if root_dir.len > 0 {
        fs::join(st.store_root, root_dir, ".gfork");
        fs::join(st.cas_dir, st.store_root[..], "cas");
        let _ = fs::make_dirs(str(st.store_root[..], "/mem")[..]);
        let _ = fs::make_dirs(st.cas_dir[..]);
    } else {
        cas::base_dir(st.cas_dir);
    }
    st.cur_lsn = 0;
    st.last_hlc = 0;
    gfork_columns::rg_mmr_init(st.mmr);
    st.fsst_trained = false;
    st.spans.clear(); st.provs.clear(); st.sketches.clear(); st.salience.clear(); st.supersedes.clear();
    st.l0_text.clear(); st.l0_lc.clear(); st.l0_offs.clear(); st.l0_lens.clear();
    st.l1_text.clear(); st.l1_lc.clear(); st.l1_offs.clear(); st.l1_lens.clear();
    st.l2_text.clear(); st.l2_offs.clear(); st.l2_lens.clear();
    st.cas_hexes.clear();
    st.chunk_tenants.clear(); st.chunk_lens.clear(); st.chunk_live.clear();
    st.rejected_drift = 0;
    st.rejected_trust = 0;
    st.scrubbed_writes = 0;
}

pure fn mem_estimate_tokens(bytes: i64) -> u16 {
    if bytes <= 0 { return 1; }
    let t = (bytes + 3) / 4;
    return (if t > 65535 { 65535 } else { t }) as! u16;
}

pure fn mem_node_l0(st: const MemStore&, nid: i64) -> const u8[:] {
    let o = st.l0_offs[nid];
    return st.l0_text[o..o + st.l0_lens[nid]];
}

pure fn mem_node_l1(st: const MemStore&, nid: i64) -> const u8[:] {
    let o = st.l1_offs[nid];
    return st.l1_text[o..o + st.l1_lens[nid]];
}

pure fn mem_node_cas_hex(st: const MemStore&, nid: i64) -> const u8[:] {
    let o = nid * 64;
    if o < 0 || o + 64 > st.cas_hexes.len { return ""; }
    return st.cas_hexes[o..o + 64];
}

// Layer-3a Deterministic Grounding & Tenant ACL Check (`0%` fabrication, `0%` cross-tenant leak!).
pure fn mem_verify_grounded(st: const MemStore&, caller_tenant: u32, node_id: u32,
                            byte_start: u32, byte_end: u32) -> bool {
    let idx = node_id as i64;
    if idx < 0 || idx >= st.spans.len { return false; }
    if st.chunk_live[idx] == 0 { return false; }
    if st.chunk_tenants[idx] != caller_tenant { return false; }
    if byte_start >= byte_end || byte_end > st.chunk_lens[idx] { return false; }
    return true;
}

// Appends a memory node with full OWASP ASI06 guards:
//   - Clamped HLC drift (`±5,000 ms`) via `gfork_crdt::hlc_within_drift`
//   - Monotonic `TrustTier` (blocks `UntrustedTool` from setting `MEM_FLAG_ESSENTIAL` / `wake`!)
//   - Strict O(N) runtime PII/secret scrubbing before persisting
//   - BLAKE3 digest + RFC-6962 `RgCompactMmr` append + optional `.gfork/cas` raw blob publish
// Returns `(node_id, ok)`.
fn mem_put_node(st: MemStore&, tenant_id: u32, tier: TrustTier, flags_in: u8,
                title_in: const u8[:], summary_in: const u8[:], raw_in: const u8[:],
                ast_hash: u64, remote_hlc: u64, now_ms: u64,
                write_cas: bool = true) -> u32, bool {
    // 1. OWASP ASI06: Strip internal-only flags & block flag-smuggling across TrustTiers!
    let tla_flags: u8 = MEM_FLAG_TLA_IND | MEM_FLAG_TLA_BUG | MEM_FLAG_TLA_TYPE;
    let priv_flags: u8 = MEM_FLAG_ESSENTIAL | MEM_FLAG_PINNED | tla_flags;
    let clean_flags_in: u8 = flags_in & (~(MEM_FLAG_FSST_COMP | MEM_FLAG_STALE_AST));
    if tier == TrustTier.UntrustedTool && (clean_flags_in & priv_flags) != 0 {
        st.rejected_trust += 1;
        return 0, false;
    }
    if tier != TrustTier.VerifierProved && (clean_flags_in & tla_flags) != 0 {
        st.rejected_trust += 1;
        return 0, false;
    }
    // 2. OWASP ASI06: Block fake-future timestamp poisoning (`+5 s` drift clamp via `gfork_crdt::hlc_recv`)!
    var next_hlc: u64 = 0;
    var ok_h = false;
    if remote_hlc != 0 {
        next_hlc, ok_h = gfork_crdt::hlc_recv(st.last_hlc, remote_hlc, now_ms, 5000);
    } else {
        next_hlc, ok_h = gfork_crdt::hlc_tick(st.last_hlc, now_ms);
    }
    if !ok_h {
        st.rejected_drift += 1;
        return 0, false;
    }
    st.last_hlc = next_hlc;

    // 3. Runtime secret/PII scrubbing across ALL zoom levels (0 raw secret bytes ever stored!).
    var t_clean: u8[>..] = [];
    var s_clean: u8[>..] = [];
    var r_clean: u8[>..] = [];
    let sc0 = mem_scrub_text(title_in, t_clean);
    let sc1 = mem_scrub_text(summary_in, s_clean);
    let sc2 = mem_scrub_text(raw_in, r_clean);
    if sc0 || sc1 || sc2 { st.scrubbed_writes += 1; }

    let nid = st.spans.len as! u32;
    st.cur_lsn += 1;
    let lsn = st.cur_lsn;

    var dig: u8[32] = [0; 32];
    blake3::hash_into(r_clean[..], dig);
    let _ = gfork_columns::rg_mmr_append(st.mmr, dig);

    var chex: u8[>..] = [];
    cas::key_hex("mem_raw1", r_clean[..], chex);
    if write_cas && st.cas_dir.len > 0 && r_clean.len > 0 {
        let _ = cas::put(chex[..], "mem", r_clean[..], st.cas_dir[..]);
    }
    if chex.len == 64 {
        st.cas_hexes.append(chex[..]);
    } else {
        for _ in 0..64 { st.cas_hexes.push('0'); }
    }

    var flags = clean_flags_in;
    st.l0_offs.push(st.l0_text.len as! i32);
    st.l0_lens.push(t_clean.len as! i32);
    st.l0_text.append(t_clean[..]);
    for b in t_clean { st.l0_lc.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }

    st.l1_offs.push(st.l1_text.len as! i32);
    st.l1_lens.push(s_clean.len as! i32);
    st.l1_text.append(s_clean[..]);
    for b in s_clean { st.l1_lc.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }

    st.l2_offs.push(st.l2_text.len as! i32);
    if st.fsst_trained && r_clean.len >= 32 {
        let before = st.l2_text.len;
        gfork_columns::fsst_compress_one(st.fsst, r_clean[..], st.l2_text);
        st.l2_lens.push((st.l2_text.len - before) as! i32);
        flags |= MEM_FLAG_FSST_COMP;
    } else {
        st.l2_lens.push(r_clean.len as! i32);
        st.l2_text.append(r_clean[..]);
    }

    let tok_est = mem_estimate_tokens(s_clean.len);
    st.spans.push(MemSpanRef {
        node_id: nid, chunk_id: nid, tok_est: tok_est,
        trust: trust_rank(tier) as! u8, flags: flags, valid_to_lsn: 0,
    });
    st.provs.push(ProvenancePtr {
        blake3_hash: dig, ast_hash: ast_hash, receipt_hash: [0; 32],
        valid_from_lsn: lsn, valid_to_lsn: 0, hlc: next_hlc,
        tenant_id: tenant_id, byte_len: r_clean.len as! u32,
    });
    st.sketches.push(sketch256_from_bytes(r_clean[..]));
    let base_sal: f32 = if (flags & MEM_FLAG_ESSENTIAL) != 0 { 1.0 }
                        else if tier == TrustTier.VerifierProved { 0.95 }
                        else if tier == TrustTier.UserAuthored { 0.80 }
                        else { 0.40 };
    st.salience.push(base_sal);
    st.supersedes.push(MEM_NO_SUPERSEDE);
    st.chunk_tenants.push(tenant_id);
    st.chunk_lens.push(r_clean.len as! u32);
    st.chunk_live.push(1);
    return nid, true;
}

// Non-destructive superseding write (`53C-AGENT-GUARD-HYGIENE`):
// - If `supersedes_id >= 0`: validates same-tenant, live, open, non-stale node AND OWASP ASI06
//   non-inversion (`trust_rank(tier) >= target.trust`) — fails closed otherwise!
// - If `supersedes_id == -1`: zero-LLM auto-matches non-empty normalized L0 title within same tenant
//   for open, non-stale nodes of `<=` trust tier.
// - If `supersedes_id < -1`: fails closed!
fn mem_put_superseding(st: MemStore&, tenant_id: u32, tier: TrustTier, flags_in: u8,
                       title: const u8[:], summary: const u8[:], raw: const u8[:],
                       ast_hash: u64, hlc_in: u64, now_ms: u64, write_cas: bool = true,
                       supersedes_id: i64 = -1) -> u32, bool {
    let tr = trust_rank(tier);
    if supersedes_id < -1 {
        st.rejected_trust += 1;
        return 0, false;
    }
    if supersedes_id >= 0 {
        if supersedes_id >= st.spans.len || st.chunk_live[supersedes_id] == 0 ||
           st.chunk_tenants[supersedes_id] != tenant_id ||
           st.spans[supersedes_id].valid_to_lsn != 0 ||
           (st.spans[supersedes_id].flags & MEM_FLAG_STALE_AST) != 0 ||
           tr < st.spans[supersedes_id].trust {
            st.rejected_trust += 1;
            return 0, false;
        }
    }
    let nid, ok = mem_put_node(st, tenant_id, tier, flags_in, title, summary, raw, ast_hash, hlc_in, now_ms, write_cas);
    if !ok { return 0, false; }
    let new_lsn = st.provs[nid].valid_from_lsn;
    let new_lsn32 = clamp_lsn32(new_lsn);
    if supersedes_id >= 0 {
        st.spans[supersedes_id].valid_to_lsn = new_lsn32;
        st.provs[supersedes_id].valid_to_lsn = new_lsn;
        st.supersedes[nid] = supersedes_id as! u32;
        return nid, true;
    }
    let new_o0 = st.l0_offs[nid];
    let new_l0_lc = st.l0_lc[new_o0..new_o0 + st.l0_lens[nid]];
    var last_sup: u32 = MEM_NO_SUPERSEDE;
    if new_l0_lc.len > 0 {
        for i in 0..(nid as i64) {
            if st.chunk_live[i] == 0 || st.chunk_tenants[i] != tenant_id ||
               st.spans[i].valid_to_lsn != 0 ||
               (st.spans[i].flags & MEM_FLAG_STALE_AST) != 0 ||
               tr < st.spans[i].trust {
                continue;
            }
            let o0 = st.l0_offs[i];
            let old_l0_lc = st.l0_lc[o0..o0 + st.l0_lens[i]];
            if old_l0_lc == new_l0_lc {
                st.spans[i].valid_to_lsn = new_lsn32;
                st.provs[i].valid_to_lsn = new_lsn;
                last_sup = i as! u32;
            }
        }
    }
    st.supersedes[nid] = last_sup;
    return nid, true;
}

// Compile-time `#secret` / `#pii` Barrier (`OWASP ASI06`):
// Any struct or type annotated with `#secret` or `#pii` FAILS TO COMPILE if passed here!
fn mem_put_typed<T>(st: MemStore&, tenant_id: u32, tier: TrustTier, title: const u8[:],
                    val: const T&, ast_hash: u64, now_ms: u64) -> u32, bool
    #requires !holds_note<T, "secret">, "gfork_mem: refusing to persist #secret-annotated type into agent memory"
    #requires !holds_note<T, "pii">,    "gfork_mem: refusing to persist #pii-annotated type into agent memory"
{
    var summary: u8[>..] = [];
    format(summary, title, " (bytes=", sizeof<T>, ")");
    let arr: T[1] = [val];
    let raw = bytes_of(arr[..]);
    return mem_put_node(st, tenant_id, tier, 0, title, summary[..], raw, ast_hash, 0, now_ms, false);
}

// Explicit tenant-bound linear-capability promotion (`UntrustedTool` -> `UserAuthored` + optional `Essential`).
// Consumes `linear UserPromoteCap` so promotion cannot be forged, replayed, or escalated cross-tenant!
fn mem_promote_with_cap(st: MemStore&, nid: u32, make_essential: bool, cap: linear UserPromoteCap) -> bool {
    let _who, cap_tenant = consume_user_promote_cap(cap);
    let idx = nid as i64;
    if idx < 0 || idx >= st.spans.len || st.chunk_live[idx] == 0 { return false; }
    if st.chunk_tenants[idx] != cap_tenant {
        st.rejected_trust += 1;
        return false;
    }
    if (st.spans[idx].flags & MEM_FLAG_STALE_AST) != 0 || st.spans[idx].valid_to_lsn != 0 {
        return false;
    }
    if st.spans[idx].trust < 2 { st.spans[idx].trust = 2; }
    if make_essential { st.spans[idx].flags |= MEM_FLAG_ESSENTIAL; }
    return true;
}

// Direct durable commit through `GforkCore` WAL (`table_id = MEM_TBL_NODES`, `<200 us`, 0 LLM calls!).
fn mem_put_durable<D>(st: MemStore&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                      worker_id: i64, tenant_id: u32, tier: TrustTier, flags: u8,
                      title: const u8[:], summary: const u8[:], raw: const u8[:],
                      ast_hash: u64, now_ms: u64) -> u32, u64, bool {
    let nid, ok = mem_put_node(st, tenant_id, tier, flags, title, summary, raw, ast_hash, 0, now_ms, false);
    if !ok { return 0, 0, false; }
    var kbuf: u8[8] = [0; 8];
    store_le64(kbuf[..], 0, nid);
    var vbuf: u8[>..] = [];
    vbuf.push(st.spans[nid].trust);
    vbuf.push(st.spans[nid].flags);
    binary::write_u64le(vbuf, ast_hash);
    binary::write_u64le(vbuf, st.provs[nid].hlc);
    vbuf.append(mem_node_l1(st, nid));
    if !gfork_core::enqueue_put(core, worker_id, MEM_TBL_NODES, kbuf[..], vbuf[..]) {
        st.chunk_live[nid] = 0;
        return nid, 0, false;
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok {
        st.chunk_live[nid] = 0;
        return nid, 0, false;
    }
    return nid, cr.last_lsn, true;
}

// Reads node payload at requested zoom level (`L0` / `L1` / `L2` [auto FSST-decompress] / `L3` CAS raw)
// gated by Layer-3a tenant ACL (`mem_verify_grounded`).
fn mem_zoom_read(st: const MemStore&, caller_tenant: u32, nid: u32, level: u8, out: u8[>..]&) -> bool {
    out.clear();
    let idx = nid as i64;
    if idx < 0 || idx >= st.spans.len { return false; }
    if st.chunk_live[idx] == 0 || st.chunk_tenants[idx] != caller_tenant { return false; }
    if level == ZOOM_L0_TITLE {
        out.append(mem_node_l0(st, idx));
        return true;
    }
    if level == ZOOM_L1_SUMMARY {
        out.append(mem_node_l1(st, idx));
        return true;
    }
    if level == ZOOM_L3_RAW && st.cas_dir.len > 0 {
        let hex = mem_node_cas_hex(st, idx);
        if hex.len == 64 && cas::get(hex, "mem", out, st.cas_dir[..]) { return true; }
    }
    let lo = st.l2_offs[idx];
    let ll = st.l2_lens[idx];
    let slice = st.l2_text[lo..lo + ll];
    if (st.spans[idx].flags & MEM_FLAG_FSST_COMP) != 0 && st.fsst_trained {
        return gfork_columns::fsst_decompress_one(st.fsst, slice, out);
    }
    out.append(slice);
    return true;
}

// Trains `gfork_columns::FsstTable` ONCE across current L2 zoom payloads (`43D` FSST compression).
// Frozen once trained so subsequent `mem_nap_fast` calls NEVER corrupt earlier FSST-compressed nodes!
fn mem_train_fsst(st: MemStore&) -> bool {
    if st.fsst_trained { return true; }
    if st.spans.len == 0 { return false; }
    var samples: (const u8[:])[>..] = [];
    for i in 0..st.spans.len {
        if st.chunk_live[i] != 0 && (st.spans[i].flags & MEM_FLAG_FSST_COMP) == 0 && st.l2_lens[i] > 0 {
            let lo = st.l2_offs[i];
            samples.push(st.l2_text[lo..lo + st.l2_lens[i]]);
        }
    }
    if samples.len == 0 { return false; }
    st.fsst = gfork_columns::fsst_train(samples[..]);
    st.fsst_trained = true;
    return true;
}

// `<1 us` `ast_hash` staleness check (given precomputed `new_ast_hash`):
//   - Equal `ast_hash` (comment/formatting/line-shift edit): returns `false` (0% false invalidation, auto-reanchors!).
//   - Changed `ast_hash` (semantic edit): flips `MEM_FLAG_STALE_AST` & non-destructively closes `valid_to_lsn`, returns `true`.
fn mem_invalidate_if_ast_changed(st: MemStore&, nid: u32, new_ast_hash: u64) -> bool {
    let idx = nid as i64;
    if idx < 0 || idx >= st.spans.len { return false; }
    let old_h = st.provs[idx].ast_hash;
    if old_h == 0 || old_h == new_ast_hash { return false; }
    st.cur_lsn += 1;
    st.spans[idx].flags |= MEM_FLAG_STALE_AST;
    st.spans[idx].valid_to_lsn = clamp_lsn32(st.cur_lsn);
    st.provs[idx].valid_to_lsn = st.cur_lsn;
    return true;
}

fn mem_check_source_staleness(st: MemStore&, nid: u32, new_src: const u8[:], lang: i64) -> bool {
    let h = code_features::ast_structural_hash(new_src, lang);
    return mem_invalidate_if_ast_changed(st, nid, h);
}

// Direct Tier-2 `gfork.receipt.v1` ingestion -> `TrustTier.VerifierProved` (`<1 us` lookup!).
// `53A-FASTCHECK` (OWASP ASI06 closure): Strictly gates ALL `VerifierProved` receipts on canonical
// `gfork.receipt.v1` verified by `cas::verify_receipt(receipt_json, true)` (exact BLAKE3 `digest`,
// `verdict == "PASS"`, `refused_count == 0`, 0 duplicate/unknown keys, decoded JSON keys)!
fn mem_ingest_receipt(st: MemStore&, tenant_id: u32, receipt_json: const u8[:],
                      ast_hash: u64, now_ms: u64) -> u32, bool {
    if !cas::verify_receipt(receipt_json, true) {
        st.rejected_trust += 1;
        return 0, false;
    }
    var jr = json::reader(receipt_json);
    var tool: u8[>..] = [];
    var tool_seen: i64 = 0;
    var vbuf: u8[>..] = [];
    json::each_member_decoded(jr) { k =>
        if k == "tool" {
            tool_seen += 1;
            tool.clear();
            vbuf.clear();
            tool.append(json::read_string(jr, vbuf));
        } else {
            json::skip(jr);
        }
    };
    if !json::finish(jr) || tool_seen != 1 {
        st.rejected_trust += 1;
        return 0, false;
    }
    var title: u8[>..] = [];
    format(title, "receipt:", if tool.len > 0 { tool[..] } else { "verifier" });
    let nid, ok = mem_put_node(st, tenant_id, TrustTier.VerifierProved, MEM_FLAG_ESSENTIAL,
                               title[..], receipt_json, receipt_json, ast_hash, 0, now_ms, false);
    if ok {
        blake3::hash_into(receipt_json, st.provs[nid].receipt_hash);
    }
    return nid, ok;
}

// `CP-179` Deterministic TLA+ Continuous Learning Hook (`tla_ind1` / `tla_bug1` / `TypeOK`):
// Persists strictly deterministic verifier artifacts as `TrustTier.VerifierProved` (0 wall-ms / 0 bandit floats!).
fn mem_ingest_tla_learning(st: MemStore&, tenant_id: u32, kind_tag: const u8[:],
                           spec_ast_hash: u64, artifact_payload: const u8[:], now_ms: u64) -> u32, bool {
    var flag: u8 = 0;
    if kind_tag == "tla_ind1" { flag = MEM_FLAG_TLA_IND | MEM_FLAG_ESSENTIAL; }
    else if kind_tag == "tla_bug1" { flag = MEM_FLAG_TLA_BUG | MEM_FLAG_ESSENTIAL; }
    else if kind_tag == "tla_typeok1" { flag = MEM_FLAG_TLA_TYPE; }
    else { return 0, false; }
    let nid, ok = mem_put_node(st, tenant_id, TrustTier.VerifierProved, flag,
                               kind_tag, artifact_payload, artifact_payload,
                               spec_ast_hash, 0, now_ms, false);
    return nid, ok;
}

// `<1 ms` pre-BFS lookup for historical `tla_ind1` sub-lemmas or `tla_bug1` bug traces matching `spec_ast_hash`.
fn mem_lookup_tla_learning(st: const MemStore&, caller_tenant: u32, kind_flag: u8,
                           spec_ast_hash: u64, out_ids: u32[>..]&) -> i64 {
    out_ids.clear();
    for i in 0..st.spans.len {
        let sp = st.spans[i];
        if st.chunk_live[i] == 0 || st.chunk_tenants[i] != caller_tenant { continue; }
        if (sp.flags & MEM_FLAG_STALE_AST) != 0 || sp.trust < 3 { continue; }
        if (sp.flags & kind_flag) != 0 && (spec_ast_hash == 0 || st.provs[i].ast_hash == spec_ast_hash) {
            out_ids.push(sp.node_id);
        }
    }
    return out_ids.len;
}

// `CP-199` 3-Bar Anti-Overfit Generalization Gate for universal `perf_lesson1` rules (`MEM_FLAG_PERF_LESSON`).
// A discovered optimization stays local (`SessionDraft`) and can ONLY promote to `TrustTier.VerifierProved`
// universal `perf_lesson1` memory when ALL 3 mechanical bars pass:
//   Bar 1: Structural-only predicate (`W1..W10` / `metal_profile` / AST/MCA — ZERO file/symbol path overfitting!)
//   Bar 2: >=2 disjoint workload families (`cosine_sim256(vec_a, vec_b) < 0.70`), `SaviTest W >= 20.0` each,
//          and `canary_max_reg_pct <= 3.0` (`0` canary regression!)
//   Bar 3: `verify_claims` determinism (`fp_contract_off == true`, non-empty `core_blake3`, `0` wall-ms in CAS key).
struct PerfLessonEvidence {
    predicate_ok:       bool     = false,
    savi_wealth_a:      f64      = 0.0,
    savi_wealth_b:      f64      = 0.0,
    canary_max_reg_pct: f64      = 100.0,
    fp_contract_off:    bool     = false,
    has_wall_ms_in_key: bool     = true,
    has_core_blake3:    bool     = false,
    vec_a:              f32[256] = [0.0; 256],
    vec_b:              f32[256] = [0.0; 256],
}

pure fn perf_lesson_predicate_is_structural(pred: const u8[:]) -> bool {
    if pred.len == 0 || pred.len > 512 { return false; }
    if find_bytes(pred, ".goose") >= 0 || find_bytes(pred, "src/") >= 0 ||
       find_bytes(pred, "tools/") >= 0 || find_bytes(pred, "packages/") >= 0 ||
       find_bytes(pred, "stdlib/") >= 0 || find_bytes(pred, "test/") >= 0 ||
       find_bytes(pred, "bench/") >= 0 || find_bytes(pred, "\\") >= 0 {
        return false;
    }
    return true;
}

pure fn vec256_norm_sq_finite_pos(v: const f32[256]&) -> bool {
    var s: f64 = 0.0;
    for i in 0..256 {
        let x: f64 = v[i];
        if !is_finite(x) { return false; }
        s += x * x;
    }
    return is_finite(s) && s > 1.0e-12;
}

fn mem_promote_perf_lesson(st: MemStore&, tenant_id: u32, predicate: const u8[:],
                           rule_payload: const u8[:], ev: const PerfLessonEvidence&,
                           ast_hash: u64, now_ms: u64) -> u32, bool {
    let bar1 = ev.predicate_ok && perf_lesson_predicate_is_structural(predicate);
    let vecs_ok = vec256_norm_sq_finite_pos(ev.vec_a) && vec256_norm_sq_finite_pos(ev.vec_b);
    let sim_ab = if vecs_ok { code_features::cosine_sim256(ev.vec_a, ev.vec_b) } else { 1.0 };
    let fin_ok = is_finite(sim_ab) && is_finite(ev.savi_wealth_a) &&
                 is_finite(ev.savi_wealth_b) && is_finite(ev.canary_max_reg_pct);
    let bar2 = vecs_ok && fin_ok && sim_ab < 0.70 && ev.savi_wealth_a >= 20.0 &&
               ev.savi_wealth_b >= 20.0 && ev.canary_max_reg_pct >= 0.0 && ev.canary_max_reg_pct <= 3.0;
    let bar3 = ev.fp_contract_off && !ev.has_wall_ms_in_key && ev.has_core_blake3;
    if !bar1 || !bar2 || !bar3 {
        st.rejected_trust += 1;
        return 0, false;
    }
    var title: u8[>..] = [];
    format(title, "perf_lesson1:", predicate);
    let nid, ok = mem_put_node(st, tenant_id, TrustTier.VerifierProved,
                               MEM_FLAG_PERF_LESSON | MEM_FLAG_ESSENTIAL,
                               title[..], rule_payload, rule_payload,
                               ast_hash, 0, now_ms, false);
    if ok { blake3::hash_into(rule_payload, st.provs[nid].receipt_hash); }
    return nid, ok;
}

// `CP-202` Law 4: Falsified Optimization Tombstones (`perf_lesson1:-:<tag>` under `MEM_FLAG_PERF_LESSON`)
// Persists silicon-falsified techniques so `tune.goose`, `sympathy.goose`, & `gmem wake` never repeat them!
const DEFAULT_PERF_TOMBSTONES: (const u8[:])[6] = [
    "zen2:pext",
    "amd:jcc_align",
    "any:swar_format",
    "any:dram_materialized_fastlanes",
    "any:lockstep_branchy_amac",
    "any:block_savi_ar1",
];

fn mem_record_perf_tombstone(st: MemStore&, tenant_id: u32, tag: const u8[:], reason: const u8[:],
                             now_ms: u64) -> u32, bool {
    if tag.len == 0 || tag.len > 128 { return 0, false; }
    var title: u8[>..] = [];
    format(title, "perf_lesson1:-:", tag);
    var h: u8[32] = [0; 32];
    blake3::hash_into(title[..], h);
    let ast_h = binary::u64le(h[..], 0);
    return mem_put_node(st, tenant_id, TrustTier.VerifierProved,
                        MEM_FLAG_PERF_LESSON | MEM_FLAG_ESSENTIAL,
                        title[..], reason, reason, ast_h, 0, now_ms, false);
}

fn mem_is_perf_tombstoned(st: const MemStore&, tenant_id: u32, tag: const u8[:]) -> bool {
    if tag.len == 0 { return false; }
    for dt in DEFAULT_PERF_TOMBSTONES {
        if dt == tag { return true; }
    }
    var want: u8[>..] = [];
    format(want, "perf_lesson1:-:", tag);
    var h: u8[32] = [0; 32];
    blake3::hash_into(want[..], h);
    let want_h = binary::u64le(h[..], 0);
    for i in 0..st.spans.len {
        let sp = st.spans[i];
        if st.chunk_live[i] == 0 || st.chunk_tenants[i] != tenant_id { continue; }
        if (sp.flags & MEM_FLAG_PERF_LESSON) == 0 || sp.trust < 3 { continue; }
        if st.provs[i].ast_hash != want_h { continue; }
        let o0 = st.l0_offs[i] as i64;
        let ln = st.l0_lens[i] as i64;
        if o0 >= 0 && ln == want.len && o0 + ln <= st.l0_text.len && st.l0_text[o0..(o0 + ln)] == want[..] {
            return true;
        }
    }
    return false;
}

// ---- Isolated Per-Agent Mutable Scratchpad (`kv_open_mem` + TTL + `AtomicSnap` rollback) ----
root struct MemScratchpad {
    agent_id:    u64 = 0,
    tenant_id:   u32 = 0,
    // Parallel key metadata for TTL eviction & atomic snapshot rollback (paired with caller-owned `GforkKV`!)
    keys_text:   u8[>..],
    keys_offs:   i32[>..],
    keys_lens:   i32[>..],
    vals_text:   u8[>..],
    vals_offs:   i32[>..],
    vals_lens:   i32[>..],
    expires_ms:  u64[>..],
    tiers:       u8[>..],
    alive:       u8[>..],
    // Single-level `AtomicSnap` rollback checkpoint (preserves pre-snapshot `alive` flags & buffer lengths!)
    snap_len:       i64 = -1,
    snap_ktext_len: i64 = 0,
    snap_vtext_len: i64 = 0,
    snap_alive:     u8[>..],
}

fn scratch_init(sc: MemScratchpad&, kv: gfork_kv::GforkKV&, agent_id: u64, tenant_id: u32) {
    sc.agent_id = agent_id;
    sc.tenant_id = tenant_id;
    gfork_kv::kv_open_mem(kv, false, 64);
    sc.keys_text.clear(); sc.keys_offs.clear(); sc.keys_lens.clear();
    sc.vals_text.clear(); sc.vals_offs.clear(); sc.vals_lens.clear();
    sc.expires_ms.clear(); sc.tiers.clear(); sc.alive.clear();
    sc.snap_len = -1;
    sc.snap_ktext_len = 0;
    sc.snap_vtext_len = 0;
    sc.snap_alive.clear();
}

fn scratch_put(sc: MemScratchpad&, kv: gfork_kv::GforkKV&, key: const u8[:], val: const u8[:],
               tier: TrustTier, now_ms: u64, ttl_ms: u64 = 300000) -> bool {
    var clean: u8[>..] = [];
    let _ = mem_scrub_text(val, clean);
    let _, ok = gfork_kv::kv_put_mem(kv, key, clean[..]);
    if !ok { return false; }
    // Supersede any prior entry for `key`
    for i in 0..sc.keys_offs.len {
        if sc.alive[i] != 0 && sc.keys_lens[i] == key.len &&
           sc.keys_text[sc.keys_offs[i]..sc.keys_offs[i] + sc.keys_lens[i]] == key {
            sc.alive[i] = 0;
        }
    }
    sc.keys_offs.push(sc.keys_text.len as! i32);
    sc.keys_lens.push(key.len as! i32);
    sc.keys_text.append(key);
    sc.vals_offs.push(sc.vals_text.len as! i32);
    sc.vals_lens.push(clean.len as! i32);
    sc.vals_text.append(clean[..]);
    let u64_max: u64 = 18446744073709551615;
    let exp_ms: u64 = if ttl_ms > u64_max - now_ms { u64_max } else { now_ms + ttl_ms };
    sc.expires_ms.push(exp_ms);
    sc.tiers.push(trust_rank(tier) as! u8);
    sc.alive.push(1);
    return true;
}

fn scratch_get(sc: const MemScratchpad&, key: const u8[:], now_ms: u64, out: u8[>..]&) -> bool {
    out.clear();
    var i = sc.keys_offs.len - 1;
    while i >= 0 {
        if sc.alive[i] != 0 && sc.keys_lens[i] == key.len &&
           sc.keys_text[sc.keys_offs[i]..sc.keys_offs[i] + sc.keys_lens[i]] == key {
            if now_ms > sc.expires_ms[i] { return false; }
            out.append(sc.vals_text[sc.vals_offs[i]..sc.vals_offs[i] + sc.vals_lens[i]]);
            return true;
        }
        i -= 1;
    }
    return false;
}

fn scratch_begin_snap(sc: MemScratchpad&) {
    sc.snap_len = sc.keys_offs.len;
    sc.snap_ktext_len = sc.keys_text.len;
    sc.snap_vtext_len = sc.vals_text.len;
    sc.snap_alive.clear();
    sc.snap_alive.append(sc.alive[..]);
}

fn scratch_rollback_snap(sc: MemScratchpad&, kv: gfork_kv::GforkKV&) -> bool {
    if sc.snap_len < 0 || sc.snap_len > sc.keys_offs.len || sc.snap_alive.len != sc.snap_len { return false; }
    for i in sc.snap_len..sc.keys_offs.len {
        let k = sc.keys_text[sc.keys_offs[i]..sc.keys_offs[i] + sc.keys_lens[i]];
        let _, _ = gfork_kv::kv_del_mem(kv, k);
        sc.alive[i] = 0;
    }
    sc.keys_offs.resize(sc.snap_len, 0);
    sc.keys_lens.resize(sc.snap_len, 0);
    sc.vals_offs.resize(sc.snap_len, 0);
    sc.vals_lens.resize(sc.snap_len, 0);
    sc.expires_ms.resize(sc.snap_len, 0);
    sc.tiers.resize(sc.snap_len, 0);
    sc.alive.resize(sc.snap_len, 0);
    sc.keys_text.resize(sc.snap_ktext_len, 0);
    sc.vals_text.resize(sc.snap_vtext_len, 0);
    // Restore exact pre-snapshot liveness (so overwritten pre-snapshot keys are recovered 100%!).
    for i in 0..sc.snap_len {
        sc.alive[i] = sc.snap_alive[i];
        if sc.alive[i] != 0 {
            let k = sc.keys_text[sc.keys_offs[i]..sc.keys_offs[i] + sc.keys_lens[i]];
            let v = sc.vals_text[sc.vals_offs[i]..sc.vals_offs[i] + sc.vals_lens[i]];
            let _, _ = gfork_kv::kv_put_mem(kv, k, v);
        }
    }
    sc.snap_len = -1;
    sc.snap_alive.clear();
    return true;
}

// Verifier-gated promotion from isolated scratchpad into immutable `MemStore`.
// Blocks `UntrustedTool` from promoting to `Essential` unless promoted via `mem_promote_with_cap` or receipt!
fn scratch_promote(sc: MemScratchpad&, st: MemStore&, key: const u8[:],
                   essential: bool, ast_hash: u64, now_ms: u64) -> u32, bool {
    var i = sc.keys_offs.len - 1;
    while i >= 0 {
        if sc.alive[i] != 0 && sc.keys_lens[i] == key.len &&
           sc.keys_text[sc.keys_offs[i]..sc.keys_offs[i] + sc.keys_lens[i]] == key {
            if now_ms > sc.expires_ms[i] { return 0, false; }
            let tier = trust_from_u8(sc.tiers[i]);
            let val = sc.vals_text[sc.vals_offs[i]..sc.vals_offs[i] + sc.vals_lens[i]];
            let fl: u8 = if essential { MEM_FLAG_ESSENTIAL } else { 0 };
            return mem_put_node(st, sc.tenant_id, tier, fl, key, val, val, ast_hash, 0, now_ms, false);
        }
        i -= 1;
    }
    return 0, false;
}

// ---- `<100 us` Fast Lexical Recall & `<1 ms` Zero-LLM `nap(mode="fast")` Compaction ----
// `<100 us` SIMD lexical recall over pre-lowercased L0/L1 slabs of active non-stale tenant-authorized nodes.
// `min_trust = TrustTier.SessionDraft` in `wake` mode blocks `UntrustedTool` poisoning 100%!
fn mem_lexical_recall(st: const MemStore&, caller_tenant: u32, query: const u8[:],
                      min_trust: TrustTier, top_k: i64, out: MemRecallHit[>..]&,
                      min_coverage: f64 = 0.5) -> i64 {
    out.clear();
    if query.len == 0 || top_k <= 0 { return 0; }
    let min_t = trust_rank(min_trust);
    // Lowercase query once and split into up to 8 whitespace-delimited tokens.
    var qlc: u8[>..] = [];
    for b in query { qlc.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }
    var tok_s: i64[8] = [0; 8];
    var tok_e: i64[8] = [0; 8];
    var n_tok: i64 = 0;
    var p: i64 = 0;
    while p < qlc.len && n_tok < 8 {
        while p < qlc.len && (qlc[p] == ' ' || qlc[p] == '\t') { p += 1; }
        let st_p = p;
        while p < qlc.len && qlc[p] != ' ' && qlc[p] != '\t' { p += 1; }
        if p > st_p {
            tok_s[n_tok] = st_p;
            tok_e[n_tok] = p;
            n_tok += 1;
        }
    }
    if n_tok == 0 { return 0; }

    let cov = if !(min_coverage == min_coverage) { 0.5 } else { clamp(min_coverage, 0.0, 1.0) };
    let min_hits = n_tok * cov;
    for i in 0..st.spans.len {
        if st.chunk_live[i] == 0 || st.chunk_tenants[i] != caller_tenant { continue; }
        let sp = st.spans[i];
        if (sp.flags & MEM_FLAG_STALE_AST) != 0 || sp.valid_to_lsn != 0 { continue; }
        if sp.trust < min_t { continue; }
        let o0 = st.l0_offs[i];
        let l0 = st.l0_lc[o0..o0 + st.l0_lens[i]];
        let o1 = st.l1_offs[i];
        let l1 = st.l1_lc[o1..o1 + st.l1_lens[i]];
        var sc: f64 = 0.0;
        var matched: i64 = 0;
        for tk in 0..n_tok {
            let tok = qlc[tok_s[tk]..tok_e[tk]];
            let in0 = find_bytes(l0, tok) >= 0;
            let in1 = find_bytes(l1, tok) >= 0;
            if in0 || in1 {
                matched += 1;
                if in0 { sc += 3.0; }
                if in1 { sc += 1.5; }
            }
        }
        // Coverage-ratio abstention (`53C-AGENT-GUARD-HYGIENE`): reject weak coincidental single-token matches!
        if matched > 0 && matched >= min_hits {
            // Monotonic trust & salience boost (VerifierProved > UserAuthored > SessionDraft)
            sc *= 1.0 + sp.trust * 0.25 + st.salience[i] * 0.3;
            out.push(MemRecallHit { node_id: sp.node_id, score: sc, trust: sp.trust, tok_est: sp.tok_est });
        }
    }
    if out.len > 1 {
        sort(out[..]) { a, b => a.score > b.score };
    }
    if out.len > top_k { out.resize(top_k, MemRecallHit {}); }
    return out.len;
}

// `<1 ms` zero-LLM `nap(mode="fast")` compaction:
// Pins `keep_head` + `keep_tail` + `Essential`/`VerifierProved` nodes, prunes stale/near-duplicate
// low-salience drafts via `Sketch256`, and trains `FsstTable`. Returns number of pruned nodes.
fn mem_nap_fast(st: MemStore&, keep_head: i64 = 2, keep_tail: i64 = 2) -> i64 {
    let n = st.spans.len;
    if n == 0 { return 0; }
    let kh = max(0, keep_head);
    let kt = max(0, keep_tail);
    var pruned: i64 = 0;
    var dedup = SketchDedup { max_dist: 20, .. };
    for i in 0..n {
        if st.chunk_live[i] == 0 { continue; }
        let sp = st.spans[i];
        let is_stale = (sp.flags & MEM_FLAG_STALE_AST) != 0 || sp.valid_to_lsn != 0;
        let is_pinned = sp.trust >= 1 &&
                        (i < kh || i >= n - kt ||
                         (sp.flags & (MEM_FLAG_ESSENTIAL | MEM_FLAG_PINNED)) != 0 ||
                         sp.trust >= 3);
        if is_stale {
            if !is_pinned {
                st.chunk_live[i] = 0;
                pruned += 1;
            }
            continue;
        }
        let novel, _ni, _hd = sketch_dedup_admit(dedup, st.sketches[i]);
        if is_pinned {
            st.spans[i].flags |= MEM_FLAG_PINNED;
            continue;
        }
        if !novel && sp.trust <= 1 {
            st.chunk_live[i] = 0;
            pruned += 1;
        }
    }
    let _ = mem_train_fsst(st);
    return pruned;
}

// ---- Stage 50A-2 (`CP-192a` E5): DBSP Incremental Reactive Claim Ledger (`DT_CLAIM`) ----
// O(delta) claim ratchet anchored to `ast_hash` with BLAKE3 digest for `.note.gfork.cert`.
struct ClaimRecord {
    fn_hash:        u64 = 0,
    abort_mask:     i64 = 0,
    kept_check_cnt: i64 = 0,
    would_hold:     i64 = 0,
    distinct_mask:  i64 = 0,
    simd_lowered:   i64 = 0,
}

root struct ClaimLedger {
    ast_hash:       u64              = 0,
    records:        ClaimRecord[>..] = [],
    tot_kept:       i64              = 0,
    tot_would_hold: i64              = 0,
    tot_simd:       i64              = 0,
    regressions:    i64              = 0,
}

pure inline fn claim_ledger_fnv1a64(s: const u8[:]) -> u64 { return fnv1a_64(s); }

fn claim_ledger_apply_delta(lg: ClaimLedger&, fn_name: const u8[:], abort_mask: i64,
                            kept_check_cnt: i64, would_hold: i64, distinct_mask: i64,
                            simd_lowered: i64) -> bool {
    let fh = claim_ledger_fnv1a64(fn_name);
    for i in 0..lg.records.len {
        if lg.records[i].fn_hash == fh {
            let prev = lg.records[i];
            let regressed = (kept_check_cnt > prev.kept_check_cnt)
                         || (prev.would_hold > 0 && would_hold == 0)
                         || ((prev.abort_mask & 256) == 0 && (abort_mask & 256) != 0);
            lg.tot_kept += (kept_check_cnt - prev.kept_check_cnt);
            lg.tot_would_hold += (would_hold - prev.would_hold);
            lg.tot_simd += (simd_lowered - prev.simd_lowered);
            lg.records[i] = ClaimRecord {
                fn_hash: fh, abort_mask: abort_mask, kept_check_cnt: kept_check_cnt,
                would_hold: would_hold, distinct_mask: distinct_mask, simd_lowered: simd_lowered,
            };
            if regressed { lg.regressions += 1; return false; }
            return true;
        }
    }
    lg.records.push(ClaimRecord {
        fn_hash: fh, abort_mask: abort_mask, kept_check_cnt: kept_check_cnt,
        would_hold: would_hold, distinct_mask: distinct_mask, simd_lowered: simd_lowered,
    });
    lg.tot_kept += kept_check_cnt;
    lg.tot_would_hold += would_hold;
    lg.tot_simd += simd_lowered;
    return true;
}

fn claim_ledger_digest_b3(lg: const ClaimLedger&, out_hex: u8[>..]&) {
    var buf: u8[>..] = [];
    format(buf, "gfork.claim_ledger.v1:", lg.ast_hash, ":", lg.records.len, "\n");
    for r in lg.records {
        format(buf, r.fn_hash, "|", r.abort_mask, "|", r.kept_check_cnt, "|",
               r.would_hold, "|", r.distinct_mask, "|", r.simd_lowered, "\n");
    }
    let dig = blake3::hash(buf[..]);
    out_hex.clear();
    binary::append_hex(out_hex, dig[..]);
}
