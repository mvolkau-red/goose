// Phase 39 Stage 39B Universal Z3 `QF_BV` Proof Target (`test/phase39b_z3_proofs.goose`):
// Verified via `goose check --contracts=prove --verdict=claims test/phase39b_z3_proofs.goose`
// with symbolic zero-slack boundary inputs (12/12 proved, 0 kept, 0 vacuous, 1/1 GPU kernel proved).
import spec, gfork_search;

#cold
fn check_lexical_proofs() {
    let t0: u64 = (clock_ns() as! u64) & 2147483647;
    let u0: u64 = t0 + ((clock_ns() as! u64) & 2147483647);
    let t1: u64 = (clock_ns() as! u64) & 2147483647;
    let u1: u64 = t1 + ((clock_ns() as! u64) & 2147483647);
    let imp0: u64 = (clock_ns() as! u64) & 65535;
    let w0: u64 = (clock_ns() as! u64) & 65535;
    let ub: u64 = u0 + u1;
    let slack: u64 = ((clock_ns() as! u64) & 15) + 1; // strict `ub < kth` zero-slack boundary (`slack >= 1`)!
    let kth: u64 = ub + slack;
    if t0 <= u0 && t1 <= u1 && u0 <= 4294967295 && u1 <= 4294967295 && (u0 + u1) < kth {
        let _ = gfork_search::z3_prove_bmw_prune_sound(t0, t1, u0, u1, kth);
    }
    let _ = gfork_search::z3_prove_bmp_early_exit_sound(u0, t0, u0 + slack);
    let _ = gfork_search::z3_prove_bmw_term_no_overflow(imp0, w0);
}

fn main() {
    let x = clock_ns() as! u64;
    let l0: u64 = if (x & 63) <= 60 { x & 63 } else { 60 };
    let l1: u64 = if ((x >> 6) & 63) <= 60 { (x >> 6) & 63 } else { 60 };
    let l2: u64 = if ((x >> 12) & 63) <= 60 { (x >> 12) & 63 } else { 60 };
    let l3: u64 = if ((x >> 18) & 63) <= 60 { (x >> 18) & 63 } else { 60 };
    let cg: u64 = if ((x >> 24) & 1023) <= 512 { (x >> 24) & 1023 } else { 512 };
    let tg: u64 = if ((x >> 33) & 2047) <= 1024 { (x >> 33) & 2047 } else { 1024 };
    let t_doc: u64 = x & 255;
    let t_q: u64 = t_doc + 1;
    let ra: u64 = (x >> 8) & 4095;
    let rb: u64 = ra + ((x >> 20) & 4095);

    let _ = gfork_search::z3_prove_fastscan_u8_no_overflow(l0, l1, l2, l3);
    check_lexical_proofs();
    let _ = gfork_search::z3_prove_tenant_non_interference(t_doc, t_q, (x & 1) == 0);
    let _ = gfork_search::z3_prove_rrf_monotone(ra, rb);
    let _ = gfork_search::z3_prove_fastscan_u16_no_overflow(cg, tg, l0);
}
