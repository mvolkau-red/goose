// Stage 44C Flagship 1: Verified Neuro-Symbolic `#sm::machine` (`examples/verified_claim_sm.goose`)
// Pure zero-trap, zero-trusted state machine combining:
//   - Zero-annotation Futamura Tier-0 `FraudTrm_infer(x)` (`gfork_ml::bake`, 0 Alloc / 0 Blocking / Z3 `checkfree`)
//   - Tier-2 `ClaimFx.EscalateTier2` algebraic effect (`!holds_note<ClaimFx, "secret"|"pii">`) + `OnTier2 { d: Decision<bool> }`
//   - Non-tautological Z3-proved `decide_kernel` + `bounded_payout_cents` -> unconditional `sealed struct VerifiedClaim`
//   - `#if !BUILD_RELEASE` `FlowHarness` `claim_step_adapter` + TLA+ skeleton (`0 B` in `--release`!)
//   - Ed25519 `tools/evidence_bundle --emit examples/verified_claim_sm.goose --model-mmr <root> --require-pass`!
import std, app, comptime;
import gfork_ml from "../packages/gfork_ml";
import gfork_sm from "../packages/gfork_sm";

#import_file "fraud_trm.gfm" as FRAUD_GFM;
#insert #run emit(gfork_ml::bake(FRAUD_GFM, "FraudTrm")[..]);
#insert #run app::wire([sm::p("../packages/gfork_sm")], "run", "fused");

struct Decision<T> {
    value:      T,
    confidence: f64  = 0.0,
    abstained:  bool = false,
}

enum ClaimPhase {
    Submitted,
    PendingTier2,
    Approved,
    Rejected,
    EscalatedManual,
}

enum ClaimFx {
    None,
    EscalateTier2,
    EmitPayout,
    EmitRejection,
}

#assert !holds_note<ClaimFx, "secret"> && !holds_note<ClaimFx, "pii">;

enum ClaimCmd {
    ScoreTier0 { risk0: i64, risk1: i64, amount_k: i64, history: i64 },
    OnTier2 { d: Decision<bool> },
    ManualOverride { approve: bool },
    Reset,
}

struct ClaimOut {
    next_phase:   ClaimPhase = ClaimPhase.Submitted,
    next_code:    i64        = 0,
    amount_k:     i64        = 0,
    payout_cents: i64        = 0,
    tier0_flag:   bool       = false,
    escalated:    bool       = false,
    fx:           ClaimFx    = ClaimFx.None,
    accepted:     bool       = false,
}

#sm::machine
struct ClaimMachine {
    #pk id:       i64        = 1,
    phase:        ClaimPhase = ClaimPhase.Submitted,
    phase_code:   i64        = 0,
    amount_k:     i64        = 0,
    payout_cents: i64        = 0,
    tier0_flag:   bool       = false,
    escalated:    bool       = false,
}

// Z3-proved domain safety invariant (`--verdict=full` proves `decide_kernel` preserves all 3 laws statically!):
//   1. Approved claims (`phase_code == 2`) always carry a bounded positive payout (`0 < payout_cents <= 1_000_000`).
//   2. Rejected claims (`phase_code == 3`) never pay out (`payout_cents == 0`).
//   3. High-risk Tier-0 flagged claims NEVER auto-approve without Tier-2 / manual escalation!
sealed struct VerifiedClaim
    invariant (self.phase_code != 2 || (self.payout_cents > 0 && self.payout_cents <= 1000000))
           && (self.phase_code != 3 || self.payout_cents == 0)
           && !(self.tier0_flag && self.phase_code == 2 && !self.escalated)
{
    phase_code:   i64  = 0,
    payout_cents: i64  = 0,
    tier0_flag:   bool = false,
    escalated:    bool = false,
}

pure fn code_to_phase(c: i64) -> ClaimPhase {
    if c == 0 { return ClaimPhase.Submitted; }
    if c == 1 { return ClaimPhase.PendingTier2; }
    if c == 2 { return ClaimPhase.Approved; }
    if c == 3 { return ClaimPhase.Rejected; }
    return ClaimPhase.EscalatedManual;
}

pure fn claim_invariant_ok(s: const ClaimMachine&) -> bool {
    let pc = s.phase_code;
    return (pc != 2 || (s.payout_cents > 0 && s.payout_cents <= 1000000))
        && (pc != 3 || s.payout_cents == 0)
        && !(s.tier0_flag && pc == 2 && !s.escalated);
}

pure fn clamp_unit(v: i64) -> f64 {
    let x = v / 100.0;
    if x < -1.0 { return -1.0; }
    if x > 1.0 { return 1.0; }
    return x;
}

pure fn bounded_payout_cents(amt_k: i64) -> i64
    requires amt_k > 0 && amt_k <= 10000
    ensures result >= 100 && result <= 1000000
{
    return amt_k * 100;
}

// Pure BV64/Bool transition kernel — Z3 statically proves ALL 3 safety laws across EVERY branch
// AND constructs `VerifiedClaim` unconditionally with ZERO guard tautology!
struct KernelOut {
    vc:       VerifiedClaim = VerifiedClaim {},
    amount_k: i64           = 0,
    fx_code:  i64           = 0,
    accepted: bool          = false,
}

pure fn decide_kernel(cur: VerifiedClaim, cur_amt: i64,
                      cmd_tag: i64, r_amt: i64, tier0_risky: bool,
                      t2_abstained: bool, t2_fraud: bool, ov_approve: bool) -> KernelOut {
    let noop = KernelOut { vc: cur, amount_k: cur_amt, fx_code: 0, accepted: false };
    if cmd_tag == 0 {
        if cur.phase_code != 0 || r_amt <= 0 || r_amt > 10000 { return noop; }
        if tier0_risky {
            let vc = VerifiedClaim { phase_code: 1, payout_cents: 0, tier0_flag: true, escalated: true };
            return KernelOut { vc: vc, amount_k: r_amt, fx_code: 1, accepted: true };
        }
        let pay = bounded_payout_cents(r_amt);
        let vc = VerifiedClaim { phase_code: 2, payout_cents: pay, tier0_flag: false, escalated: false };
        return KernelOut { vc: vc, amount_k: r_amt, fx_code: 2, accepted: true };
    }
    if cmd_tag == 1 {
        if cur.phase_code != 1 { return noop; }
        if t2_abstained {
            let vc = VerifiedClaim { phase_code: 4, payout_cents: 0, tier0_flag: cur.tier0_flag, escalated: true };
            return KernelOut { vc: vc, amount_k: cur_amt, fx_code: 0, accepted: true };
        }
        if t2_fraud {
            let vc = VerifiedClaim { phase_code: 3, payout_cents: 0, tier0_flag: true, escalated: true };
            return KernelOut { vc: vc, amount_k: cur_amt, fx_code: 3, accepted: true };
        }
        if cur_amt <= 0 || cur_amt > 10000 { return noop; }
        let pay = bounded_payout_cents(cur_amt);
        let vc = VerifiedClaim { phase_code: 2, payout_cents: pay, tier0_flag: cur.tier0_flag, escalated: true };
        return KernelOut { vc: vc, amount_k: cur_amt, fx_code: 2, accepted: true };
    }
    if cmd_tag == 2 {
        if cur.phase_code != 1 && cur.phase_code != 4 { return noop; }
        if ov_approve {
            if cur_amt <= 0 || cur_amt > 10000 { return noop; }
            let pay = bounded_payout_cents(cur_amt);
            let vc = VerifiedClaim { phase_code: 2, payout_cents: pay, tier0_flag: cur.tier0_flag, escalated: true };
            return KernelOut { vc: vc, amount_k: cur_amt, fx_code: 2, accepted: true };
        }
        let vc = VerifiedClaim { phase_code: 3, payout_cents: 0, tier0_flag: cur.tier0_flag, escalated: true };
        return KernelOut { vc: vc, amount_k: cur_amt, fx_code: 3, accepted: true };
    }
    let vc = VerifiedClaim { phase_code: 0, payout_cents: 0, tier0_flag: false, escalated: false };
    return KernelOut { vc: vc, amount_k: 0, fx_code: 0, accepted: true };
}

pure fn code_to_fx(c: i64) -> ClaimFx {
    if c == 1 { return ClaimFx.EscalateTier2; }
    if c == 2 { return ClaimFx.EmitPayout; }
    if c == 3 { return ClaimFx.EmitRejection; }
    return ClaimFx.None;
}

// Stage-2 Axiom A3 pure decider: runs baked `FraudTrm_infer` inline (0 Alloc, 0 Blocking, 0 traps)
// and delegates every transition to Z3-verified `decide_kernel`!
pure fn decide(s: const ClaimMachine&, cmd: ClaimCmd) -> ClaimOut {
    let cur_code = s.phase_code;
    let cur_pay = s.payout_cents;
    let cur_flag = s.tier0_flag;
    let cur_esc = s.escalated;
    if !((cur_code != 2 || (cur_pay > 0 && cur_pay <= 1000000))
         && (cur_code != 3 || cur_pay == 0)
         && !(cur_flag && cur_code == 2 && !cur_esc)) {
        return ClaimOut { next_phase: s.phase, next_code: cur_code, amount_k: s.amount_k, payout_cents: cur_pay, tier0_flag: cur_flag, escalated: cur_esc, .. };
    }
    let cur_vc = VerifiedClaim { phase_code: cur_code, payout_cents: cur_pay, tier0_flag: cur_flag, escalated: cur_esc };
    var ko = KernelOut {};
    match cmd {
        .ScoreTier0 r => {
            let x: f64[4] = [clamp_unit(r.risk0), clamp_unit(r.risk1), clamp_unit(r.amount_k), clamp_unit(r.history)];
            let score = FraudTrm_infer(x);
            let risky = !((score - score) == 0.0) || score >= -0.5;
            ko = decide_kernel(cur_vc, s.amount_k, 0, r.amount_k, risky, false, false, false);
        },
        .OnTier2 t => {
            ko = decide_kernel(cur_vc, s.amount_k, 1, 0, false, t.d.abstained, t.d.value, false);
        },
        .ManualOverride m => {
            ko = decide_kernel(cur_vc, s.amount_k, 2, 0, false, false, false, m.approve);
        },
        .Reset => {
            ko = decide_kernel(cur_vc, s.amount_k, 3, 0, false, false, false, false);
        },
    }
    return ClaimOut {
        next_phase: code_to_phase(ko.vc.phase_code),
        next_code: ko.vc.phase_code,
        amount_k: ko.amount_k,
        payout_cents: ko.vc.payout_cents,
        tier0_flag: ko.vc.tier0_flag,
        escalated: ko.vc.escalated,
        fx: code_to_fx(ko.fx_code),
        accepted: ko.accepted,
    };
}

pure fn evolve(s: ClaimMachine, out: ClaimOut) -> ClaimMachine {
    if !out.accepted { return s; }
    return ClaimMachine {
        id: s.id,
        phase: out.next_phase,
        phase_code: out.next_code,
        amount_k: out.amount_k,
        payout_cents: out.payout_cents,
        tier0_flag: out.tier0_flag,
        escalated: out.escalated,
    };
}

#if !BUILD_RELEASE {
    pure fn claim_step_adapter(s: const ClaimMachine&, ci: i64, accept: bool) -> sm::HarnessStep<ClaimMachine> {
        if ci < 0 {
            let ok = claim_invariant_ok(s);
            return sm::HarnessStep<ClaimMachine> { next: s, status: if ok { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION } };
        }
        let cmd: ClaimCmd = match ci {
            0 => ClaimCmd.ScoreTier0 { risk0: -80, risk1: -70, amount_k: 50, history: 90 },
            1 => ClaimCmd.ScoreTier0 { risk0: 90, risk1: 80, amount_k: 70, history: -60 },
            2 => ClaimCmd.OnTier2 { d: Decision<bool> { value: false, confidence: 0.92, abstained: !accept } },
            3 => ClaimCmd.OnTier2 { d: Decision<bool> { value: true, confidence: 0.95, abstained: !accept } },
            4 => ClaimCmd.ManualOverride { approve: accept },
            _ => ClaimCmd.Reset,
        };
        let out = decide(s, cmd);
        if !out.accepted { return sm::HarnessStep<ClaimMachine> { next: s, status: sm::HARNESS_NOOP }; }
        let nxt = evolve(s, out);
        if !claim_invariant_ok(nxt) {
            return sm::HarnessStep<ClaimMachine> { next: nxt, status: sm::HARNESS_VIOLATION };
        }
        return sm::HarnessStep<ClaimMachine> { next: nxt, status: sm::HARNESS_OK };
    }
}

fn main() {
    let init = ClaimMachine {};
    // 1. Benign Tier-0 -> Approved (5000 cents)
    let out_ok = decide(init, ClaimCmd.ScoreTier0 { risk0: -80, risk1: -70, amount_k: 50, history: 90 });
    let s_ok = evolve(init, out_ok);
    // 2. Boundary rejections: amount_k <= 0 and > 10000 MUST be rejected (`!accepted`)
    let out_z = decide(init, ClaimCmd.ScoreTier0 { risk0: -80, risk1: -70, amount_k: 0, history: 90 });
    let out_big = decide(init, ClaimCmd.ScoreTier0 { risk0: -80, risk1: -70, amount_k: 10001, history: 90 });
    // 3. High-risk Tier-0 -> PendingTier2 + EscalateTier2
    let out_hi = decide(init, ClaimCmd.ScoreTier0 { risk0: 90, risk1: 80, amount_k: 70, history: -60 });
    let s_p2 = evolve(init, out_hi);
    // 4. OnTier2 abstained -> EscalatedManual -> ManualOverride(approve=true/false)
    let out_ab = decide(s_p2, ClaimCmd.OnTier2 { d: Decision<bool> { value: false, abstained: true, .. } });
    let s_man = evolve(s_p2, out_ab);
    let out_m_ok = decide(s_man, ClaimCmd.ManualOverride { approve: true });
    let s_m_ok = evolve(s_man, out_m_ok);
    let out_m_rej = decide(s_man, ClaimCmd.ManualOverride { approve: false });
    // 5. OnTier2 fraud confirmed -> Rejected (0 cents) & cleared -> Approved (7000 cents)
    let out_t2_fr = decide(s_p2, ClaimCmd.OnTier2 { d: Decision<bool> { value: true, confidence: 0.95, abstained: false } });
    let out_t2_cl = decide(s_p2, ClaimCmd.OnTier2 { d: Decision<bool> { value: false, confidence: 0.95, abstained: false } });
    // 6. Wrong-phase noops & Reset
    let out_bad_t2 = decide(init, ClaimCmd.OnTier2 { d: Decision<bool> { value: false, abstained: false, .. } });
    let out_bad_ov = decide(init, ClaimCmd.ManualOverride { approve: true });
    let out_rst = decide(s_m_ok, ClaimCmd.Reset);
    let s_rst = evolve(s_m_ok, out_rst);

    var all_ok = out_ok.accepted && s_ok.phase == ClaimPhase.Approved && s_ok.payout_cents == 5000
                 && !out_z.accepted && !out_big.accepted
                 && out_hi.accepted && out_hi.fx == ClaimFx.EscalateTier2
                 && out_ab.accepted && s_man.phase == ClaimPhase.EscalatedManual && s_man.payout_cents == 0
                 && out_m_ok.accepted && s_m_ok.phase == ClaimPhase.Approved && s_m_ok.payout_cents == 7000
                 && out_m_rej.accepted && out_m_rej.next_phase == ClaimPhase.Rejected && out_m_rej.payout_cents == 0
                 && out_t2_fr.accepted && out_t2_fr.next_phase == ClaimPhase.Rejected && out_t2_fr.payout_cents == 0
                 && out_t2_cl.accepted && out_t2_cl.next_phase == ClaimPhase.Approved && out_t2_cl.payout_cents == 7000
                 && !out_bad_t2.accepted && !out_bad_ov.accepted
                 && out_rst.accepted && s_rst.phase == ClaimPhase.Submitted && s_rst.payout_cents == 0
                 && ClaimMachine_HAS_NEURO_DECISION && ClaimMachine_NEURO_CMD_MASK == 2;

    #if !BUILD_RELEASE {
        let tla_src = ClaimMachine_tla_skeleton_src();
        if tla_src.len <= 64 { all_ok = false; }
    }

    if !all_ok {
        print("VERIFIED_CLAIM_SM: FAIL");
        return;
    }
    print("VERIFIED_CLAIM_SM: PASS model_blake3=", FraudTrm_CARD.blake3_hex, " release=", BUILD_RELEASE);
}
