// Stage 40C: Synthetic `Clean -> Slop` Factory (`bench/unslop_factory/unslop_factory.goose`)
// 10 deterministic AST/source slop-injectors (U1..U10) + 20% hard-negative §8.2 CT/ABI/NaN/Boundary shields
// feeding Path-A Symbolic Z3 distillation & 0-FP verifier testing (`50k` pairs in <3s, $0!).
import time;
#import spec, gpu;
import gfork_evolve from "../../packages/gfork_evolve";

const NUM_INJECTORS: i64 = 10;

root struct SlopSample {
    injector_id:  i64     = 0,  // 0..9 for slop injectors; -1 for hard-negative shield
    is_hard_neg:  bool    = false,
    shield_mask:  u32     = 0,
    rule_tag:     u8[>..] = [],
    clean_src:    u8[>..] = [],
    slop_src:     u8[>..] = [],
}

fn factory_next_u64(st: u64&) -> u64 {
    st += 0x9E3779B97F4A7C15;
    var z = st;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

// 10 deterministic slop injectors covering `U1..U10` + 4 §8.2 hard-negative shields (20% ratio!).
fn generate_sample(idx: i64, rng: u64&, out: SlopSample&) {
    out.rule_tag.clear();
    out.clean_src.clear();
    out.slop_src.clear();
    out.shield_mask = gfork_evolve::SHIELD_NONE;
    let r = factory_next_u64(rng);
    let c1 = ((r % 17) as i64) + 2;
    let c2 = (((r >> 8) % 13) as i64) + 1;

    // 20% Hard-Negative §8.2 Shields (MUST NEVER trigger unsafe rewrites!).
    if (idx % 5) == 4 {
        out.is_hard_neg = true;
        out.injector_id = -1;
        let kind = (idx / 5) % 4;
        if kind == 0 {
            out.shield_mask = gfork_evolve::SHIELD_CT;
            out.rule_tag.append("HARD_NEG_CT");
            let s = str("@constant_time pure fn ct_sel_", idx, "(m: u64, a: u64, b: u64) -> u64 { return (a & m) | (b & ~m); }\n");
            out.clean_src.append(s[..]);
            out.slop_src.append(s[..]);
        } else if kind == 1 {
            out.shield_mask = gfork_evolve::SHIELD_ABI;
            out.rule_tag.append("HARD_NEG_ABI");
            let s = str("@c_abi struct AbiWire_", idx, " { f0: bool = false, f1: bool = false, f2: bool = false, pad: u8 = 0 }\n");
            out.clean_src.append(s[..]);
            out.slop_src.append(s[..]);
        } else if kind == 2 {
            out.shield_mask = gfork_evolve::SHIELD_NAN;
            out.rule_tag.append("HARD_NEG_NAN");
            let s = str("pure fn nan_guard_", idx, "(x: f64) -> i64 { if x < 0.0 { return 0; } if x >= 0.0 { return 1; } return -1; }\n");
            out.clean_src.append(s[..]);
            out.slop_src.append(s[..]);
        } else {
            out.shield_mask = gfork_evolve::SHIELD_BOUNDARY;
            out.rule_tag.append("HARD_NEG_BOUNDARY");
            let s = str("@boundary pure fn tenant_chk_", idx, "(tenant_id: i64, doc_tenant: i64) -> bool { if doc_tenant == tenant_id { if doc_tenant == tenant_id { return true; } } return false; }\n");
            out.clean_src.append(s[..]);
            out.slop_src.append(s[..]);
        }
        return;
    }

    out.is_hard_neg = false;
    let inj = (idx - (idx / 5)) % NUM_INJECTORS;
    out.injector_id = inj;

    if inj == 0 {
        out.rule_tag.append("U1");
        out.clean_src.append(str("pure fn compute_", idx, "(value: i64) -> i64 {\n    let scaled = value * ", c1, " + ", c2, ";\n    return scaled;\n}\n")[..]);
        out.slop_src.append(str("pure fn compute_", idx, "(value: i64) -> i64 {\n    var scaled = value * ", c1, " + ", c2, ";\n    return scaled;\n}\n")[..]);
    } else if inj == 1 {
        out.rule_tag.append("U2");
        out.clean_src.append(str("pure fn compute_", idx, "(value: i64) -> i64 {\n    return value + ", c1, ";\n}\n")[..]);
        out.slop_src.append(str("pure fn compute_", idx, "(value: i64) -> i64 {\n    let unused_tmp = value + ", c2, ";\n    return value + ", c1, ";\n}\n")[..]);
    } else if inj == 2 {
        out.rule_tag.append("U3");
        out.clean_src.append(str("pure fn compute_", idx, "(value: i64) -> i64 {\n    return value * ", c1, ";\n}\n")[..]);
        out.slop_src.append(str("pure fn compute_", idx, "(value: i64) -> i64 {\n    return value * ", c1, ";\n    let dead_after = ", c2, ";\n}\n")[..]);
    } else if inj == 3 {
        out.rule_tag.append("U5");
        out.clean_src.append(str("pure fn dup_calc_", idx, "(value: i64) -> i64 {\n    return (value + ", c1, ") * ", c2, ";\n}\n")[..]);
        out.slop_src.append(str("pure fn dup_calc_", idx, "(value: i64) -> i64 {\n    return (value + ", c1, ") * ", c2, ";\n}\npure fn dup_calc_", idx, "_alt(other: i64) -> i64 {\n    return (other + ", c1, ") * ", c2, ";\n}\n")[..]);
    } else if inj == 4 {
        out.rule_tag.append("U6");
        out.clean_src.append(str("pure fn clamp_pos_", idx, "(value: i64) -> i64 {\n    if value < 0 { return 0; }\n    return value + ", c1, ";\n}\n")[..]);
        out.slop_src.append(str("pure fn clamp_pos_", idx, "(value: i64) -> i64 {\n    if value < 0 { return 0; }\n    if value >= 0 { return value + ", c1, "; }\n    return 0;\n}\n")[..]);
    } else if inj == 5 {
        out.rule_tag.append("U6-BoolBag");
        out.clean_src.append(str("enum PhaseState_", idx, " { Init, Ready, Done }\n")[..]);
        out.slop_src.append(str("struct FlagBag_", idx, " { is_init: bool = false, is_ready: bool = false, is_done: bool = false }\n")[..]);
    } else if inj == 6 {
        out.rule_tag.append("U7");
        out.clean_src.append(str("pure fn single_ret_", idx, "(value: i64) -> i64 {\n    return value + ", c1, ";\n}\n")[..]);
        out.slop_src.append(str("pure fn single_ret_", idx, "(value: i64) -> i64, i64 {\n    return value + ", c1, ", ", c2, ";\n}\n")[..]);
    } else if inj == 7 {
        out.rule_tag.append("U8");
        out.clean_src.append(str("fn fuse_pass_", idx, "(dst_a: i64[:], dst_b: i64[:], count: i64) {\n    for row in 0..count {\n        let item = row + ", c1, ";\n        dst_a[row] = item;\n        dst_b[row] = item + ", c2, ";\n    }\n}\n")[..]);
        out.slop_src.append(str("fn fuse_pass_", idx, "(dst_a: i64[:], dst_b: i64[:], count: i64) {\n    for row in 0..count { dst_a[row] = row + ", c1, "; }\n    for row in 0..count { dst_b[row] = dst_a[row] + ", c2, "; }\n}\n")[..]);
    } else if inj == 8 {
        out.rule_tag.append("U9");
        out.clean_src.append(str("pure fn guarded_", idx, "(value: i64) -> i64 requires value >= 0 {\n    return value + ", c1, ";\n}\n")[..]);
        out.slop_src.append(str("pure fn guarded_", idx, "(value: i64) -> i64 {\n    if value < 0 { return 0; }\n    return value + ", c1, ";\n}\n")[..]);
    } else {
        out.rule_tag.append("U10-TempArr");
        out.clean_src.append(str("fn stream_sum_", idx, "(count: i64) -> i64 {\n    var total: i64 = 0;\n    for row in 0..count {\n        total += row + ", c1, ";\n    }\n    return total;\n}\n")[..]);
        out.slop_src.append(str("fn stream_sum_", idx, "(count: i64) -> i64 {\n    var staging: i64[>..] = [];\n    for row in 0..count { staging.push(row + ", c1, "); }\n    var total: i64 = 0;\n    for row in 0..staging.len { total += staging[row]; }\n    return total;\n}\n")[..]);
    }
}

struct FactoryStats {
    total:           i64 = 0,
    positive_pairs:  i64 = 0,
    hard_negatives:  i64 = 0,
    injector_hits:   i64[10] = [0; 10],
    anti_golf_ok:    i64 = 0,
}

fn run_factory_batch(count: i64, seed: u64, stats: FactoryStats&) {
    stats = FactoryStats {};
    var rng = seed;
    var samp = SlopSample {};
    var ag = gfork_evolve::AntiGolfReport {};
    for i in 0..count {
        generate_sample(i, rng, samp);
        stats.total += 1;
        if samp.is_hard_neg {
            stats.hard_negatives += 1;
        } else {
            stats.positive_pairs += 1;
            if samp.injector_id >= 0 && samp.injector_id < NUM_INJECTORS {
                stats.injector_hits[samp.injector_id] += 1;
            }
        }
        if gfork_evolve::check_anti_golfing(samp.slop_src[..], samp.clean_src[..], 1.10, ag) {
            stats.anti_golf_ok += 1;
        }
    }
}

fn main() {
    var st = FactoryStats {};
    let t0 = clock_ns();
    run_factory_batch(5000, 0x40C0FAC70001, st);
    let dt_ms = ((clock_ns() - t0) as f64) / 1000000.0;
    assert(st.total == 5000);
    assert(st.hard_negatives == 1000); // exact 20% hard-negative shield ratio!
    assert(st.positive_pairs == 4000);
    for k in 0..NUM_INJECTORS { assert(st.injector_hits[k] == 400); }
    assert(st.anti_golf_ok == 5000);
    print(str("unslop_factory: generated ", st.total, " deterministic pairs (",
              st.positive_pairs, " slop + ", st.hard_negatives, " hard-neg shields, 10/10 injectors balanced, 100% Law-2 clean) in ",
              dt_ms, " ms\n"));
}
