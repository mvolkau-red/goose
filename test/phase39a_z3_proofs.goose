// Phase 39 Stage 39A / Track 39B-F* Universal Z3 `QF_BV` Proof Target (`test/phase39a_z3_proofs.goose`):
// Verified via `goose check --contracts=prove --verdict=claims --z3-stats test/phase39a_z3_proofs.goose`
// over real `U128` + `U256` types (proves 10/10 contracts with 0 kept, 0 vacuous, 0 u64 proxies).
import gfork_ledger;

#cold fn check_caps(x: u64) {
    let d = U128 { lo: x, hi: (x >> 16) & 65535 };
    let amt = U128 { lo: x ^ 0x12345678, hi: (x >> 32) & 65535 };
    let slack = U128 { lo: x ^ 0x9ABCDEF0, hi: (x >> 40) & 65535 };
    let pend = u128_add(amt, slack);
    let cap = u128_add(u128_add(d, pend), slack);
    let _ = gfork_ledger::z3_prove_debits_cap_sound(d, pend, cap, pend, amt);
    let _ = gfork_ledger::z3_prove_credits_cap_sound(d, pend, cap, pend, amt);
}

fn main() {
    let x = clock_ns() as! u64;
    let d_lo = x;
    let d_hi = (x >> 16) & 65535;
    let c_lo = x ^ 0x5A5A5A5A;
    let c_hi = (x >> 24) & 65535;
    let amt_lo = x ^ 0x12345678;
    let amt_hi = (x >> 32) & 65535;
    let slack_lo = x ^ 0x9ABCDEF0;
    let slack_hi = (x >> 40) & 65535;
    let d = U128 { lo: d_lo, hi: d_hi };
    let c = U128 { lo: c_lo, hi: c_hi };
    let amt = U128 { lo: amt_lo, hi: amt_hi };
    let slack = U128 { lo: slack_lo, hi: slack_hi };
    let pend = u128_add(amt, slack);
    let s = gfork_ledger::U256 { l0: d_lo, l1: d_hi, l2: c_lo, l3: c_hi };
    let _ = gfork_ledger::z3_prove_posted_delta_conservation(s, s, d, c, amt);
    let _ = gfork_ledger::z3_prove_pending_delta_conservation(s, s, d, c, amt);
    let _ = gfork_ledger::z3_prove_post_pending_conservation(d, c, pend, pend, pend, amt);
    check_caps(x);
}
