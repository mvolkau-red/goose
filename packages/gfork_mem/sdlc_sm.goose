// Stage 53A Wave 5 (`CP-210b`): Verified `#sm::machine SdlcTicket` with `sealed MergeCert` + `linear MergeToken`!
// Enforces 4 hard mechanical merge invariants (0 LLM/prose trust):
//   1. `verifier_id != impl_id` (independent verification; self-verify impossible)
//   2. `spec_blake3_lo != 0 && spec_blake3_lo == verify_blake3_lo` (zero spec drift between contract & verify)
//   3. `mutants_survived == 0` (Layer-1/TLA+ mutant gate)
//   4. `unwired_islands == 0` (0 dead/test-only production islands)
// Verified by exhaustive BFS (`sdlc_sm_verify_bfs`) and adversarial multi-seed VOPR (`sdlc_sm_vopr_check`).
namespace gfork_mem;

import gfork_sm;

enum SdlcPhase {
    Proposed,
    Contracted,
    Claimed,
    ImplSubmitted,
    Verified,
    Merged,
    Rejected,
}

// Unforgeable merge certificate (`sealed` + type-level `invariant` enforced on construction!).
sealed struct MergeCert
    invariant self.ticket_id != 0 && self.impl_id != 0 && self.verifier_id != 0 &&
              self.verifier_id != self.impl_id && self.spec_blake3_lo != 0 &&
              self.spec_blake3_lo == self.verify_blake3_lo &&
              self.mutants_survived == 0 && self.unwired_islands == 0
{
    ticket_id:        u64 = 1,
    impl_id:          u64 = 1,
    verifier_id:      u64 = 2,
    spec_blake3_lo:   u64 = 1,
    verify_blake3_lo: u64 = 1,
    mutants_survived: i64 = 0,
    unwired_islands:  i64 = 0,
}

// Single-use linear authority token consumed exactly once on `Verified -> Merged` (`sealed` so external code cannot forge!).
sealed struct MergeToken
    invariant self.ticket_id != 0 && self.spec_blake3_lo != 0
{
    ticket_id:      u64 = 1,
    spec_blake3_lo: u64 = 1,
}

trusted fn drop_unused_merge_token(tok: linear MergeToken) -> u64 {
    return tok.ticket_id;
}

trusted fn unpack_merge_token(tok: linear MergeToken) -> u64, u64 {
    return tok.ticket_id, tok.spec_blake3_lo;
}

#sm::machine
sealed struct SdlcTicket
    invariant self.id != 0 && self.merge_count >= 0 && self.merge_count <= 1
{
    #pk id:           u64       = 1,
    phase:            SdlcPhase = SdlcPhase.Proposed,
    impl_id:          u64       = 0,
    verifier_id:      u64       = 0,
    spec_blake3_lo:   u64       = 0,
    verify_blake3_lo: u64       = 0,
    mutants_survived: i64       = -1,
    unwired_islands:  i64       = -1,
    merge_count:      i64       = 0,
}

fn sdlc_sm_new(id: u64) -> SdlcTicket {
    assert(id != 0);
    return SdlcTicket { id: id, .. };
}

pure fn sdlc_ticket_inv(t: const SdlcTicket&) -> bool {
    if t.merge_count < 0 || t.merge_count > 1 { return false; }
    if t.phase == SdlcPhase.Merged {
        return t.merge_count == 1 && t.impl_id != 0 && t.verifier_id != 0 &&
               t.verifier_id != t.impl_id && t.spec_blake3_lo != 0 &&
               t.spec_blake3_lo == t.verify_blake3_lo &&
               t.mutants_survived == 0 && t.unwired_islands == 0;
    }
    if t.phase == SdlcPhase.Verified {
        return t.impl_id != 0 && t.verifier_id != 0 && t.verifier_id != t.impl_id &&
               t.spec_blake3_lo != 0 && t.spec_blake3_lo == t.verify_blake3_lo &&
               t.mutants_survived == 0 && t.unwired_islands == 0;
    }
    return t.merge_count == 0;
}

pure fn sdlc_sm_can_merge(t: const SdlcTicket&) -> bool {
    return t.phase == SdlcPhase.Verified && t.merge_count == 0 && t.id != 0 &&
           t.impl_id != 0 && t.verifier_id != 0 && t.verifier_id != t.impl_id &&
           t.spec_blake3_lo != 0 && t.spec_blake3_lo == t.verify_blake3_lo &&
           t.mutants_survived == 0 && t.unwired_islands == 0;
}

fn sdlc_sm_contract(t: SdlcTicket&, spec_blake3_lo: u64) -> bool {
    if t.phase != SdlcPhase.Proposed || spec_blake3_lo == 0 { return false; }
    t.spec_blake3_lo = spec_blake3_lo;
    t.phase = SdlcPhase.Contracted;
    return true;
}

fn sdlc_sm_claim(t: SdlcTicket&, impl_id: u64) -> bool {
    if (t.phase != SdlcPhase.Contracted && t.phase != SdlcPhase.Rejected) || impl_id == 0 { return false; }
    t.impl_id = impl_id;
    t.verifier_id = 0;
    t.verify_blake3_lo = 0;
    t.mutants_survived = -1;
    t.unwired_islands = -1;
    t.phase = SdlcPhase.Claimed;
    return true;
}

fn sdlc_sm_submit(t: SdlcTicket&, impl_id: u64) -> bool {
    if t.phase != SdlcPhase.Claimed || impl_id == 0 || impl_id != t.impl_id { return false; }
    t.phase = SdlcPhase.ImplSubmitted;
    return true;
}

fn sdlc_sm_verify_pass(t: SdlcTicket&, verifier_id: u64, verify_blake3_lo: u64,
                       mutants_survived: i64, unwired_islands: i64) -> bool {
    if t.phase != SdlcPhase.ImplSubmitted { return false; }
    if verifier_id == 0 || verifier_id == t.impl_id { return false; }
    if verify_blake3_lo == 0 || verify_blake3_lo != t.spec_blake3_lo { return false; }
    if mutants_survived != 0 || unwired_islands != 0 { return false; }
    t.verifier_id = verifier_id;
    t.verify_blake3_lo = verify_blake3_lo;
    t.mutants_survived = 0;
    t.unwired_islands = 0;
    t.phase = SdlcPhase.Verified;
    return true;
}

fn sdlc_sm_verify_reject(t: SdlcTicket&, verifier_id: u64) -> bool {
    if t.phase != SdlcPhase.ImplSubmitted || verifier_id == 0 || verifier_id == t.impl_id { return false; }
    t.verifier_id = verifier_id;
    t.phase = SdlcPhase.Rejected;
    return true;
}

// Issues a verified `sealed MergeCert` + single-use `linear MergeToken` strictly from `SdlcPhase.Verified`!
// Fail-closed: NEVER constructs a dummy `MergeCert` on error (caller checks `sdlc_sm_can_merge(t)` first).
trusted fn sdlc_sm_issue_merge_cert(t: const SdlcTicket&) -> MergeCert, linear MergeToken {
    assert(sdlc_sm_can_merge(t));
    let cert = MergeCert {
        ticket_id: t.id, impl_id: t.impl_id, verifier_id: t.verifier_id,
        spec_blake3_lo: t.spec_blake3_lo, verify_blake3_lo: t.verify_blake3_lo,
        mutants_survived: 0, unwired_islands: 0,
    };
    let tok = MergeToken { ticket_id: t.id, spec_blake3_lo: t.spec_blake3_lo };
    return cert, tok;
}

// Consumes `linear MergeToken` + verifies matching `sealed MergeCert` to transition `Verified -> Merged`!
fn sdlc_sm_merge(t: SdlcTicket&, cert: const MergeCert&, tok: linear MergeToken) -> bool {
    let tid, sbh = unpack_merge_token(tok);
    if !sdlc_sm_can_merge(t) { return false; }
    if tid != t.id || sbh != t.spec_blake3_lo { return false; }
    if cert.ticket_id != t.id || cert.spec_blake3_lo != t.spec_blake3_lo ||
       cert.verify_blake3_lo != t.verify_blake3_lo || cert.impl_id != t.impl_id ||
       cert.verifier_id != t.verifier_id || cert.verifier_id == cert.impl_id ||
       cert.mutants_survived != 0 || cert.unwired_islands != 0 {
        return false;
    }
    t.phase = SdlcPhase.Merged;
    t.merge_count = 1;
    return true;
}

// Exhaustive BFS over the finite abstract state space (verifies `sdlc_ticket_inv` on 100% reachable states
// + reachability of `Merged` + rejection of all 4 Anti-Goodhart bypass attacks!).
fn sdlc_sm_verify_bfs() -> i64, bool {
    var visited: SdlcTicket[>..] = [];
    var q: SdlcTicket[>..] = [];
    let init = sdlc_sm_new(1);
    visited.push(init);
    q.push(init);
    var reached_merged = false;
    var reached_rejected = false;
    var head: i64 = 0;

    // Verified foreign ticket (`id=99`) used to test cross-ticket `MergeCert`/`MergeToken` rejection!
    var foreign = sdlc_sm_new(99);
    assert(sdlc_sm_contract(foreign, 0xAA) && sdlc_sm_claim(foreign, 1) &&
           sdlc_sm_submit(foreign, 1) && sdlc_sm_verify_pass(foreign, 2, 0xAA, 0, 0));

    while head < q.len {
        let cur = q[head];
        head += 1;
        if !sdlc_ticket_inv(cur) { return visited.len, false; }
        if cur.phase == SdlcPhase.Merged { reached_merged = true; }
        if cur.phase == SdlcPhase.Rejected { reached_rejected = true; }

        // Enumerate all transitions (including adversarial actors 1 & 2, spec hashes 0xA & 0xB, mutants 0/1, islands 0/1):
        for act_k in 0..8 {
            var nxt = cur;
            var changed = false;
            if act_k == 0 { changed = sdlc_sm_contract(nxt, 0xAA); }
            else if act_k == 1 { changed = sdlc_sm_claim(nxt, 1); }
            else if act_k == 2 { changed = sdlc_sm_submit(nxt, 1); }
            else if act_k == 3 { changed = sdlc_sm_verify_pass(nxt, 2, 0xAA, 0, 0); }
            else if act_k == 4 { changed = sdlc_sm_verify_reject(nxt, 2); }
            else if act_k == 5 {
                if sdlc_sm_can_merge(nxt) {
                    let cert, tok = sdlc_sm_issue_merge_cert(nxt);
                    changed = sdlc_sm_merge(nxt, cert, tok);
                }
            } else if act_k == 6 {
                // Adversarial: self-verify / spec-drift / mutant-survivor / unwired-island MUST NEVER succeed!
                if sdlc_sm_verify_pass(nxt, 1, 0xAA, 0, 0) { return visited.len, false; }
                if sdlc_sm_verify_pass(nxt, 2, 0xBB, 0, 0) { return visited.len, false; }
                if sdlc_sm_verify_pass(nxt, 2, 0xAA, 1, 0) { return visited.len, false; }
                if sdlc_sm_verify_pass(nxt, 2, 0xAA, 0, 1) { return visited.len, false; }
            } else {
                // Adversarial: double-merge / wrong-ticket `MergeCert`+`MergeToken` MUST NEVER succeed!
                let fcert, ftok = sdlc_sm_issue_merge_cert(foreign);
                if sdlc_sm_merge(nxt, fcert, ftok) { return visited.len, false; }
            }
            if !changed { continue; }
            if !sdlc_ticket_inv(nxt) { return visited.len, false; }
            var dup = false;
            for v in visited {
                if v.phase == nxt.phase && v.impl_id == nxt.impl_id && v.verifier_id == nxt.verifier_id &&
                   v.spec_blake3_lo == nxt.spec_blake3_lo && v.verify_blake3_lo == nxt.verify_blake3_lo &&
                   v.mutants_survived == nxt.mutants_survived && v.unwired_islands == nxt.unwired_islands &&
                   v.merge_count == nxt.merge_count {
                    dup = true; break;
                }
            }
            if !dup && visited.len < 256 {
                visited.push(nxt);
                q.push(nxt);
            }
        }
    }
    return visited.len, reached_merged && reached_rejected;
}

// Multi-seed adversarial VOPR fuzzing of `SdlcTicket` (`n_seeds` x 32 random steps -> 0 invariant violations!).
fn sdlc_sm_vopr_check(n_seeds: i64 = 200) -> i64, bool {
    var merges_ok: i64 = 0;
    var foreign = sdlc_sm_new(999999);
    assert(sdlc_sm_contract(foreign, 0x100) && sdlc_sm_claim(foreign, 1) &&
           sdlc_sm_submit(foreign, 1) && sdlc_sm_verify_pass(foreign, 2, 0x100, 0, 0));
    for s in 0..n_seeds {
        var rng: u64 = ((s as! u64) + 1) * 0x9E3779B97F4A7C15;
        var t = sdlc_sm_new((s as! u64) + 1);
        for _ in 0..32 {
            rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
            let op = (rng * 0x2545F4914F6CDD1D) & 7;
            let actor = 1 + ((rng >> 8) & 1);
            let spec_h = 0x100 + ((rng >> 10) & 1);
            let muts: i64 = ((rng >> 12) & 1) as! i64;
            let isls: i64 = ((rng >> 13) & 1) as! i64;
            if op == 0 { let _ = sdlc_sm_contract(t, spec_h); }
            else if op == 1 { let _ = sdlc_sm_claim(t, actor); }
            else if op == 2 { let _ = sdlc_sm_submit(t, actor); }
            else if op == 3 { let _ = sdlc_sm_verify_pass(t, actor, spec_h, muts, isls); }
            else if op == 4 { let _ = sdlc_sm_verify_reject(t, actor); }
            else if op == 5 {
                if sdlc_sm_can_merge(t) {
                    let cert, tok = sdlc_sm_issue_merge_cert(t);
                    if sdlc_sm_merge(t, cert, tok) { merges_ok += 1; }
                }
            } else {
                let fcert, ftok = sdlc_sm_issue_merge_cert(foreign);
                if sdlc_sm_merge(t, fcert, ftok) { return merges_ok, false; }
            }
            if !sdlc_ticket_inv(t) { return merges_ok, false; }
        }
    }
    return merges_ok, true;
}
