// Stage 39C Z3 Formal Proof Suite (`test/phase39c_z3_proofs.goose`):
// Verifies Layer-1 hard symbolic invariants of `packages/gfork_opt/` with symbolic inputs:
//   - `@law::idempotent` & `@law::roundtrip` on `bitrev32` (Owen scrambling involution)
//   - `@z3::opaque` `chol_idx` zero-OOB indexing & `CholeskyMeta` modular struct invariants
//   - `linear ActuationToken` exact-once consumption & `Dual64` exact 24-byte layout
import std, time, law, gfork_opt;
#import law;

#assert sizeof<gfork_opt::Dual64> == 24, "Dual64 must stay 24 bytes";

@law::idempotent
pure fn bitrev32_twice_law(x: u32) -> u32 { return gfork_opt::bitrev32_twice(x); }

@law::roundtrip("gfork_opt::bitrev32")
pure fn bitrev32_rt_law(x: u32) -> u32 { return gfork_opt::bitrev32(x); }

#insert #run law::emit_proofs();

@z3::opaque
pure fn z3_prove_chol_panel_bounds(n: i64, stride: i64, j: i64, r: i64, c: i64) -> i64
    requires n >= 1 && n <= 64 && stride >= n && stride <= 64
    requires j >= 0 && j < n && r >= j && r < n && c >= 0 && c <= r
    ensures result >= 0 && result < stride * stride
{
    return gfork_opt::chol_idx(stride, r, c);
}

#cold pure fn z3_prove_sobol_poly_deg_bounds(d: i64) -> i64
    requires d >= -1000 && d <= 1000
    ensures result >= 1 && result <= 9
{
    return gfork_opt::sobol_poly_deg(d);
}

#cold pure fn z3_prove_cholesky_meta_bounds(n: i64, stride: i64) -> bool
    requires n >= -4 && n <= 4100 && stride >= -4 && stride <= 4100
    ensures result
{
    let ok = gfork_opt::cholesky_meta_valid(n, stride);
    if !ok { return n < 0 || stride < n || stride > 4096; }
    return n >= 0 && stride >= n && stride <= 4096;
}

#cold pure fn z3_prove_safety_inv_step(st: gfork_opt::OptSafetyState, act: u8) -> bool
    requires gfork_opt::opt_safety_inv(st)
    ensures result
{
    if act == 0 && st.phase == gfork_opt::CTRL_STABLE && st.dwell_rem > 0 {
        var nxt = st;
        nxt.dwell_rem -= 1;
        return gfork_opt::opt_safety_inv(nxt);
    }
    if act == 1 && st.phase == gfork_opt::CTRL_STABLE && st.dwell_rem == 0 && st.flips < gfork_opt::CTRL_MAX_FLIPS {
        var nxt = st;
        nxt.phase = gfork_opt::CTRL_CANARY;
        nxt.cfg_id = if st.safe_id == 0 { 1 } else { 0 };
        nxt.flips += 1;
        nxt.breached = 0;
        return gfork_opt::opt_safety_inv(nxt);
    }
    if act == 2 && st.phase == gfork_opt::CTRL_CANARY && st.breached == 0 {
        var nxt = st;
        nxt.phase = gfork_opt::CTRL_STABLE;
        nxt.safe_id = st.cfg_id;
        nxt.dwell_rem = gfork_opt::CTRL_DWELL;
        return gfork_opt::opt_safety_inv(nxt);
    }
    if act == 3 && st.phase == gfork_opt::CTRL_CANARY && st.breached == 0 {
        var nxt = st;
        nxt.phase = gfork_opt::CTRL_ROLLBACK;
        nxt.breached = 1;
        return gfork_opt::opt_safety_inv(nxt);
    }
    if act == 4 && st.phase == gfork_opt::CTRL_ROLLBACK {
        var nxt = st;
        nxt.phase = gfork_opt::CTRL_STABLE;
        nxt.cfg_id = st.safe_id;
        nxt.dwell_rem = gfork_opt::CTRL_DWELL;
        nxt.breached = 0;
        return gfork_opt::opt_safety_inv(nxt);
    }
    if act == 5 && st.phase == gfork_opt::CTRL_STABLE && st.dwell_rem == 0 && st.flips > 0 {
        var nxt = st;
        nxt.flips = 0;
        return gfork_opt::opt_safety_inv(nxt);
    }
    return gfork_opt::opt_safety_inv(st);
}

#cold pure fn z3_prove_bitrev32_exact(x: u32) -> bool
    ensures result
{
    let r = gfork_opt::bitrev32(x);
    return (r & 1) == (x >> 31)
        && ((r >> 31) & 1) == (x & 1)
        && ((r >> 16) & 1) == ((x >> 15) & 1)
        && gfork_opt::bitrev32(0x12345678) == 0x1E6A2C48;
}

#cold fn z3_prove_linear_actuation(epoch: u64) -> u64
    requires epoch < 1000000
    ensures result == epoch
{
    let tok = gfork_opt::issue_actuation_token(epoch);
    return gfork_opt::consume_actuation_token(tok);
}

fn main() {
    let t = clock_ns() as! u64;
    let n = ((t & 31) as i64) + 1;
    let q = (((t >> 5) & 7) as i64) + 1;
    let cap = n + q + (((t >> 8) & 15) as i64);
    let _ = z3_prove_chol_panel_bounds(n, cap, 0, n - 1, 0);
    let _ = z3_prove_sobol_poly_deg_bounds(((t & 511) as i64) - 256);
    let _ = z3_prove_cholesky_meta_bounds(((t & 63) as i64) - 2, cap);
    let _, _ = gfork_opt::cholesky_meta_new(n, cap, false);
    let st = gfork_opt::OptSafetyState {
        phase:     (t & 1) as! u8,
        dwell_rem: ((t >> 1) & 1) as! u8,
        flips:     ((t >> 2) & 3) as! u8,
        cfg_id:    0,
        safe_id:   0,
        breached:  0,
    };
    let _ = z3_prove_safety_inv_step(st, ((t >> 4) & 3) as! u8);
    let _ = z3_prove_bitrev32_exact(t as! u32);
    let _ = z3_prove_linear_actuation(t & 1023);
    let _ = law_z3_0_bitrev32_twice_law(t as! u32);
    let _ = law_z3_1_bitrev32_rt_law(t as! u32);
}
