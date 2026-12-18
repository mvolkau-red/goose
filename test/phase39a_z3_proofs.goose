// Phase 39 Stage 39A Universal Z3 `QF_BV` Proof Target (`test/phase39a_z3_proofs.goose`):
// Verified via `goose check --contracts=prove --verdict=claims test/phase39a_z3_proofs.goose`
// with symbolic zero-slack boundary inputs (proves 10/10 contracts with 0 kept, 0 vacuous).
import gfork_ledger;

fn main() {
    let x = clock_ns() as! u64;
    let d: u64 = x & 65535;
    let c: u64 = (x >> 16) & 65535;
    let slack: u64 = (x >> 32) & 65535;
    let amt: u64 = (x >> 48) & 65535;
    let pend: u64 = amt + slack;
    let s: u64 = d + c + slack;
    let _ = gfork_ledger::z3_prove_posted_delta_conservation(s, s, d, c, amt);
    let _ = gfork_ledger::z3_prove_pending_delta_conservation(s, s, d, c, amt);
    let _ = gfork_ledger::z3_prove_post_pending_conservation(d, c, pend, pend, pend, amt);
    let _ = gfork_ledger::z3_prove_debits_cap_sound(d, pend, d + pend + slack, pend, amt);
    let _ = gfork_ledger::z3_prove_credits_cap_sound(c, pend, c + pend + slack, pend, amt);
}
