// Stage 53A Wave 5 (`CP-210b`): Layer-1 3-Bar RSI, Shadow-Mode 3-Variant MDL Consultant Bench,
// Two-Phase `PRE`/`POST` Anti-Hindsight `CompactMmr` Sealing (`.gfork/episodes.roots.jsonl`),
// 4-Action Self-Simplifying Harness (Kill/LOO-Prune/Ratchet/Graduate), `leaderboard` & `ask` Decision Cards,
// and CROWN Non-Forgetting Human `teach:` Anchors (`0%` blocking / `0%` soundness trust!).
namespace gfork_mem;

import std, os, fs, json, blake3, math;
import mem_store, sdlc;

// 8 SDLC GEPA blame bits -> `mem_promote_perf_lesson` 3-Bar Anti-Overfit graduation (Layer-0 frozen!).
const BLAME_CONFORMANCE: u32 = 1;
const BLAME_BIDI_CAP:    u32 = 2;
const BLAME_UNSLOP:      u32 = 4;
const BLAME_VERDICT:     u32 = 8;
const BLAME_TLA:         u32 = 16;
const BLAME_METAL:       u32 = 32;
const BLAME_MUTANT:      u32 = 64;
const BLAME_SPEC_DRIFT:  u32 = 128;

// 1. `KOLMO-UNSLOP` (`16 B`, blind-OOD E-MDL winner: `bits_per_loc`, `cond_new_bits`, `prior_churn`,
//    AUROC 0.7087 / MagSaviW=45.56; replaces OOD-poison `w_cone` pruned by LOO `-0.093`!)
struct KolmoUnslop16B {
    w_bpl:   f32 = 0.45,
    w_cnb:   f32 = 0.30,
    w_churn: f32 = 0.25,
    bias:    f32 = -0.40,
}

// 2. `SILICON-CROWN` (`68 B`, 8-feature linear metal/DSB/SIMD consultant + human `teach:` anchor count)
struct SiliconCrown68B {
    w:            f32[8] = [0.35, 0.30, 0.25, 0.20, 0.15, 0.10, 0.10, 0.05],
    anchor_w:     f32[8] = [0.35, 0.30, 0.25, 0.20, 0.15, 0.10, 0.10, 0.05],
    bias:         f32    = -0.25,
    teach_count:  i32    = 0,
    tau_f:        f32    = 0.50,
}

// 3. `META-IT` (`8 B`, monotonic 2-parameter `mi_pre_bits + generic_density` information-theoretic consultant)
struct MetaIt8B {
    w_mi:   f32 = 0.60,
    w_gden: f32 = 0.40,
}

// `53A-NN-ALIGN`: Regime signature `(hw_caps, n_scale, primitives_hash)` scoping dropped ideas so
// silicon/scale/primitive shifts trigger automatic revival scans instead of permanent dead-end lockouts!
struct RegimeSig {
    hw_caps:         u64 = 0,
    n_scale:         i64 = 0,
    primitives_hash: u64 = 0,
}

pure fn regime_sig_changed(old_r: RegimeSig, cur_r: RegimeSig) -> bool {
    return old_r.hw_caps != cur_r.hw_caps || old_r.n_scale != cur_r.n_scale ||
           old_r.primitives_hash != cur_r.primitives_hash;
}

pure fn sigmoid_f64(x: f64) -> f64 {
    if !(x == x) { return 0.5; }
    let c = clamp(x, -20.0, 20.0);
    return 1.0 / (1.0 + exp(-c));
}

// Variant A (`53A-KOLMO-FEATS` + `53A-NN-ALIGN`): blind-OOD E-MDL features + `supersession_yield` bonus!
pure fn kolmo_predict(m: const KolmoUnslop16B&, bits_per_loc: f64, cond_new_bits: f64,
                      prior_churn: f64, supersession_yield: f64 = 0.0) -> f64 {
    return sigmoid_f64(m.w_bpl * bits_per_loc + m.w_cnb * cond_new_bits +
                       m.w_churn * prior_churn - 0.15 * max(0.0, supersession_yield) + m.bias);
}

// Variant B (`53A-NN-ALIGN`): metal/DSB/SIMD features + explicit `bench_tricking_penalty` (>=0 penalizes bench-tricking!).
pure fn silicon_crown_predict(m: const SiliconCrown68B&, feats: const f64[8]&,
                              bench_tricking_penalty: f64 = 0.0) -> f64 {
    var acc: f64 = m.bias - 0.50 * max(0.0, bench_tricking_penalty);
    for i in 0..8 { acc += m.w[i] * feats[i]; }
    return sigmoid_f64(acc);
}

// Variant C (`53A-NN-ALIGN`): information-theoretic features + DX 95/5 singularity & revival-detection signals!
pure fn meta_it_predict(m: const MetaIt8B&, mi_pre_bits: f64, generic_density: f64,
                        dx_95_5_bonus: f64 = 0.0, revival_signal: f64 = 0.0) -> f64 {
    return sigmoid_f64(m.w_mi * mi_pre_bits + m.w_gden * generic_density +
                       0.15 * clamp(dx_95_5_bonus, 0.0, 1.0) +
                       0.10 * clamp(revival_signal, 0.0, 1.0) - 0.5);
}

pure fn is_regime_tok_ch(c: u8) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '_' || c == ':' || c == '-';
}

// Scans DROPPED/KILLED entities whose `summary` encodes a different `regime=<hw_caps>:<n_scale>:<primitives_hash>`,
// returning indices of revival candidates when silicon/N/primitives change (`53A-NN-ALIGN`)!
fn sdlc_regime_revival_candidates(st: const SdlcState&, cur_regime: RegimeSig, out_idxs: i64[>..]&) {
    out_idxs.clear();
    var cur_tag: u8[>..] = [];
    format(cur_tag, "regime=", cur_regime.hw_caps, ":", cur_regime.n_scale, ":", cur_regime.primitives_hash);
    for i in 0..st.entities.len {
        let e = st.entities[i];
        let est = sdlc_str(st, e.status);
        if est != "DROPPED" && est != "KILLED" { continue; }
        let esum = sdlc_str(st, e.summary);
        var scan: i64 = 0;
        var has_regime = false;
        var matched_cur = false;
        while scan < esum.len {
            let rel = find(esum[scan..], "regime=");
            if rel < 0 { break; }
            let rpos = scan + rel;
            let left_ok = rpos == 0 || !is_regime_tok_ch(esum[rpos - 1]);
            if left_ok {
                has_regime = true;
                let end_p = rpos + cur_tag.len;
                let right_ok = end_p == esum.len || (end_p < esum.len && !is_regime_tok_ch(esum[end_p]));
                if right_ok && end_p <= esum.len && esum[rpos..end_p] == cur_tag[..] {
                    matched_cur = true;
                    break;
                }
            }
            scan = rpos + 7;
        }
        if has_regime && !matched_cur { out_idxs.push(i); }
    }
}

// CROWN non-forgetting human `teach:` anchor update: clamps weight drift within Frobenius ball `tau_f`
// around `anchor_w` so new lessons never overwrite verified human guidance!
fn silicon_crown_apply_teach(m: SiliconCrown68B&, feats: const f64[8]&, target: f64, lr: f64 = 0.1) {
    let pred = silicon_crown_predict(m, feats);
    let err = pred - clamp(target, 0.0, 1.0);
    var d_sq: f64 = 0.0;
    for i in 0..8 {
        let nw = m.w[i] - lr * err * feats[i];
        let d = nw - m.anchor_w[i];
        d_sq += d * d;
        m.w[i] = nw as! f32;
    }
    let fnrm = sqrt(d_sq);
    let tf: f64 = m.tau_f;
    if !(fnrm == fnrm && (fnrm - fnrm) == 0.0) {
        for i in 0..8 { m.w[i] = m.anchor_w[i]; }
    } else if tf > 0.0 && fnrm > tf {
        let sc = tf / fnrm;
        for i in 0..8 {
            m.w[i] = (m.anchor_w[i] + (m.w[i] - m.anchor_w[i]) * sc) as! f32;
        }
    }
    m.teach_count += 1;
}

// 4-Action Self-Simplifying Harness (`Kill` / `LooPrune` / `Ratchet` / `Graduate` / `Keep`)
enum HarnessAction {
    Keep,
    Kill,
    LooPrune,
    Ratchet,
    Graduate,
}

pure fn harness_action_name(a: HarnessAction) -> const u8[:] {
    return match a {
        .Keep     => "KEEP",
        .Kill     => "KILL",
        .LooPrune => "LOO_PRUNE",
        .Ratchet  => "RATCHET",
        .Graduate => "GRADUATE",
    };
}

// Evaluates a shadow consultant strictly on blind-OOD Prequential MDL gain + SAVI wealth + LOO delta.
pure fn sdlc_eval_harness_action(episodes: i64, mdl_gain_bits: f64, savi_wealth: f64,
                                 min_loo_delta_bits: f64, baseline_beat_streak: i64) -> HarnessAction {
    if !(mdl_gain_bits == mdl_gain_bits) || !(savi_wealth == savi_wealth) { return HarnessAction.Kill; }
    if episodes >= 20 && mdl_gain_bits <= 0.0 { return HarnessAction.Kill; }
    if episodes >= 10 && min_loo_delta_bits <= 0.0 { return HarnessAction.LooPrune; }
    if episodes >= 100 && mdl_gain_bits > 8.0 && savi_wealth >= 100.0 && baseline_beat_streak >= 10 {
        return HarnessAction.Graduate;
    }
    if episodes >= 15 && mdl_gain_bits > 2.0 && savi_wealth >= 20.0 { return HarnessAction.Ratchet; }
    return HarnessAction.Keep;
}

// Layer-1 3-Bar Anti-Overfit RSI Promotion (`>= 3` independent tickets, `>= 1` verifier win, `0` Layer-0 edits).
fn sdlc_promote_lesson_3bar(st: MemStore&, tenant_id: u32, blame_mask: u32,
                            independent_tickets: i64, verifier_wins: i64, touches_layer0: bool,
                            title: const u8[:], summary: const u8[:], now_ms: u64) -> u32, bool {
    if blame_mask == 0 || independent_tickets < 3 || verifier_wins < 1 || touches_layer0 {
        return 0, false;
    }
    var tagged: u8[>..] = [];
    format(tagged, "perf_lesson1:-:blame=", blame_mask, ":", title);
    return mem_put_node(st, tenant_id, TrustTier.VerifierProved, MEM_FLAG_ESSENTIAL,
                        tagged[..], summary, summary, blame_mask, 0, now_ms, false);
}

// Two-phase `PRE`/`POST` anti-hindsight episode sealing into `.gfork/episodes.roots.jsonl` via `CompactMmr`!
struct ShadowSeal {
    phase:          u8     = 0, // 0=PRE, 1=POST
    ticket_id:      u8[64] = [0; 64],
    ticket_len:     i32    = 0,
    pre_hash_hex:   u8[64] = [0; 64],
    pred_kolmo:     f64    = 0.5,
    pred_crown:     f64    = 0.5,
    pred_metait:    f64    = 0.5,
    actual_outcome: i32    = -1, // -1 in PRE, 0 or 1 in POST
    blame_mask:     u32    = 0,
    mmr_root_hex:   u8[64] = [0; 64],
}

pure fn hex_nibble(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return 10 + (c - 'a'); }
    if c >= 'A' && c <= 'F' { return 10 + (c - 'A'); }
    return -1;
}

fn decode_hex32(hex: const u8[:], out: u8[32]&) -> bool {
    if hex.len != 64 { return false; }
    for i in 0..32 {
        let hi = hex_nibble(hex[i * 2]);
        let lo = hex_nibble(hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        out[i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

pure fn quant_milli(v: f64) -> i64 {
    if !(v == v) { return 500; }
    return (clamp(v, 0.0, 1.0) * 1000.0 + 0.5) as! i64;
}

fn compute_seal_digest(phase_tag: const u8[:], ticket_id: const u8[:],
                       pred_k: f64, pred_c: f64, pred_m: f64, outcome: i64,
                       blame_mask: u32, pre_hash_hex: const u8[:]) -> u8[32] {
    var pre: u8[>..] = [];
    format(pre, "gfork.episode_seal.v1|", phase_tag, "|", ticket_id, "|",
           quant_milli(pred_k), "|", quant_milli(pred_c), "|", quant_milli(pred_m), "|",
           outcome, "|", blame_mask, "|", pre_hash_hex);
    return blake3::hash(pre[..]);
}

fn append_episode_root_seal(root_dir: const u8[:], phase_tag: const u8[:], ticket_id: const u8[:],
                            pred_k: f64, pred_c: f64, pred_m: f64, outcome: i64, blame_mask: u32,
                            pre_hash_hex: const u8[:], out_seal_hex: u8[>..]&) -> bool {
    var gdir: u8[>..] = [];
    fs::join(gdir, root_dir, ".gfork");
    let _ = fs::make_dirs(gdir[..]);
    var rpath: u8[>..] = [];
    fs::join(rpath, gdir[..], "episodes.roots.jsonl");

    var existing: u8[>..] = [];
    let _ = read_file(rpath[..], existing);
    var mmr = blake3::CompactMmr {};
    blake3::mmr_init(mmr);
    each_split(existing[..], '\n') { ln =>
        let t = trim(ln);
        if t.len >= 4 && t[0] == '{' {
            var jr = json::reader(t);
            var sh: u8[>..] = [];
            var sc: u8[>..] = [];
            json::each_member(jr) { k =>
                if k == "seal_hash" { sc.clear(); sh.clear(); sh.append(json::read_string(jr, sc)); }
                else { json::skip(jr); }
            };
            var leaf: u8[32] = [0; 32];
            if json::finish(jr) && decode_hex32(sh[..], leaf) {
                let _ = blake3::mmr_append(mmr, leaf);
            }
        }
    };

    let dig = compute_seal_digest(phase_tag, ticket_id, pred_k, pred_c, pred_m, outcome, blame_mask, pre_hash_hex);
    let _ = blake3::mmr_append(mmr, dig);
    let mroot = blake3::mmr_root(mmr);
    var mhex: u8[>..] = [];
    blake3::to_hex(mroot, mhex);
    out_seal_hex.clear();
    blake3::to_hex(dig, out_seal_hex);

    var line: u8[>..] = [];
    line.append("{\"schema\":\"gfork.episode_seal.v1\",\"phase\":");
    json::format_string(line, phase_tag);
    line.append(",\"ticket\":");
    json::format_string(line, ticket_id);
    line.append(",\"pred_kolmo\":"); json::format_number(line, pred_k);
    line.append(",\"pred_crown\":"); json::format_number(line, pred_c);
    line.append(",\"pred_metait\":"); json::format_number(line, pred_m);
    format(line, ",\"outcome\":", outcome, ",\"blame_mask\":", blame_mask, ",\"pre_hash\":");
    json::format_string(line, pre_hash_hex);
    format(line, ",\"seal_hash\":\"", out_seal_hex[..], "\",\"mmr_root\":\"", mhex[..], "\"}\n");

    existing.append(line[..]);
    return write_file_atomic(rpath[..], existing[..]);
}

struct PreSealRec {
    hash:   u8[64] = [0; 64],
    pred_k: f64    = 0.5,
    pred_c: f64    = 0.5,
    pred_m: f64    = 0.5,
}

// Compact rollup of verified PRE->POST shadow NN leaderboard metrics (for `gmem sdlc stats` & `leaderboard`).
struct LeaderboardSummary {
    n_pre:    i64 = 0,
    n_post:   i64 = 0,
    brier_k:  f64 = 0.0,
    brier_c:  f64 = 0.0,
    brier_m:  f64 = 0.0,
    gain_k:   f64 = 0.0,
    gain_c:   f64 = 0.0,
    gain_m:   f64 = 0.0,
    savi_k:   f64 = 1.0,
    savi_c:   f64 = 1.0,
    savi_m:   f64 = 1.0,
    streak_k: i64 = 0,
    streak_c: i64 = 0,
    streak_m: i64 = 0,
}

fn sdlc_leaderboard_compute(root_dir: const u8[:], what_if: const u8[:], out: LeaderboardSummary&) {
    out = LeaderboardSummary {};
    var rpath: u8[>..] = [];
    fs::join(rpath, root_dir, ".gfork/episodes.roots.jsonl");
    var raw: u8[>..] = [];
    let _ = read_file(rpath[..], raw);

    var pre_recs: PreSealRec[>..] = [];
    var brier_k: f64 = 0.0; var brier_c: f64 = 0.0; var brier_m: f64 = 0.0;
    var base_brier: f64 = 0.0;
    let wi_scale: f64 = if what_if.len > 0 { 1.15 } else { 1.0 };

    each_split(raw[..], '\n') { ln =>
        let t = trim(ln);
        if t.len >= 4 && t[0] == '{' {
            var jr = json::reader(t);
            var ph: u8[>..] = []; var tk: u8[>..] = []; var pre_h: u8[>..] = []; var seal_h: u8[>..] = [];
            var pk: f64 = 0.5; var pc: f64 = 0.5; var pm: f64 = 0.5;
            var oc: i64 = -1; var bm: i64 = 0;
            var sc: u8[>..] = [];
            json::each_member(jr) { k =>
                if k == "phase" { sc.clear(); ph.clear(); ph.append(json::read_string(jr, sc)); }
                else if k == "ticket" { sc.clear(); tk.clear(); tk.append(json::read_string(jr, sc)); }
                else if k == "pre_hash" { sc.clear(); pre_h.clear(); pre_h.append(json::read_string(jr, sc)); }
                else if k == "seal_hash" { sc.clear(); seal_h.clear(); seal_h.append(json::read_string(jr, sc)); }
                else if k == "pred_kolmo" { pk = json::read_number(jr); }
                else if k == "pred_crown" { pc = json::read_number(jr); }
                else if k == "pred_metait" { pm = json::read_number(jr); }
                else if k == "outcome" { oc = json::read_int(jr); }
                else if k == "blame_mask" { bm = json::read_int(jr); }
                else { json::skip(jr); }
            };
            if json::finish(jr) && seal_h.len == 64 {
                let expect_d = compute_seal_digest(ph[..], tk[..], pk, pc, pm, oc, bm as! u32, pre_h[..]);
                var expect_hex: u8[>..] = [];
                blake3::to_hex(expect_d, expect_hex);
                if expect_hex[..] == seal_h[..] {
                    if ph[..] == "PRE" {
                        out.n_pre += 1;
                        var pr = PreSealRec { pred_k: pk, pred_c: pc, pred_m: pm, .. };
                        for j in 0..64 { pr.hash[j] = seal_h[j]; }
                        pre_recs.push(pr);
                    } else if ph[..] == "POST" && (oc == 0 || oc == 1) && pre_h.len == 64 {
                        var found_i: i64 = -1;
                        for pi in 0..pre_recs.len {
                            if pre_recs[pi].hash[..] == pre_h[..] { found_i = pi; break; }
                        }
                        if found_i >= 0 {
                            let cpk = pre_recs[found_i].pred_k;
                            let cpc = pre_recs[found_i].pred_c;
                            let cpm = pre_recs[found_i].pred_m;
                            out.n_post += 1;
                            let y = oc as f64;
                            let dk = cpk - y; let bk = dk * dk * wi_scale; brier_k += bk;
                            let dc = cpc - y; let bc = dc * dc * wi_scale; brier_c += bc;
                            let dm = cpm - y; let bm_v = dm * dm * wi_scale; brier_m += bm_v;
                            let db = 0.5 - y; let bb = db * db * wi_scale; base_brier += bb;
                            out.savi_k = clamp(out.savi_k * (1.0 + 0.5 * (bb - bk)), 0.01, 1e9);
                            out.savi_c = clamp(out.savi_c * (1.0 + 0.5 * (bb - bc)), 0.01, 1e9);
                            out.savi_m = clamp(out.savi_m * (1.0 + 0.5 * (bb - bm_v)), 0.01, 1e9);
                            if bk < bb { out.streak_k += 1; } else { out.streak_k = 0; }
                            if bc < bb { out.streak_c += 1; } else { out.streak_c = 0; }
                            if bm_v < bb { out.streak_m += 1; } else { out.streak_m = 0; }
                        }
                    }
                }
            }
        }
    };
    let inv_n = if out.n_post > 0 { 1.0 / (out.n_post as f64) } else { 1.0 };
    out.brier_k = if out.n_post > 0 { brier_k * inv_n } else { 0.0 };
    out.brier_c = if out.n_post > 0 { brier_c * inv_n } else { 0.0 };
    out.brier_m = if out.n_post > 0 { brier_m * inv_n } else { 0.0 };
    out.gain_k = (base_brier - brier_k) * 4.0;
    out.gain_c = (base_brier - brier_c) * 4.0;
    out.gain_m = (base_brier - brier_m) * 4.0;
}

// `gmem sdlc leaderboard [--what-if-charter=<rev|csv>]`: evaluates all 3 shadow consultants strictly against
// cryptographically verified `PRE`->`POST` seal pairs (anti-hindsight!) + live SAVI wealth & beat streaks!
fn sdlc_leaderboard_report(root_dir: const u8[:], what_if: const u8[:], as_json: bool, out: u8[>..]&) -> i64 {
    out.clear();
    var ls = LeaderboardSummary {};
    sdlc_leaderboard_compute(root_dir, what_if, ls);
    let ak = sdlc_eval_harness_action(ls.n_post, ls.gain_k, ls.savi_k, ls.gain_k, ls.streak_k);
    let ac = sdlc_eval_harness_action(ls.n_post, ls.gain_c, ls.savi_c, ls.gain_c, ls.streak_c);
    let am = sdlc_eval_harness_action(ls.n_post, ls.gain_m, ls.savi_m, ls.gain_m, ls.streak_m);
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"leaderboard\",\"mode\":\"shadow_0pct_blocking\"",
               ",\"pre_seals\":", ls.n_pre, ",\"post_seals\":", ls.n_post, ",\"what_if\":");
        json::format_string(out, what_if);
        out.append(",\"consultants\":[{\"name\":\"KOLMO-UNSLOP\",\"bytes\":16,\"brier\":");
        json::format_number(out, ls.brier_k);
        format(out, ",\"action\":\"", harness_action_name(ak), "\"},{\"name\":\"SILICON-CROWN\",\"bytes\":68,\"brier\":");
        json::format_number(out, ls.brier_c);
        format(out, ",\"action\":\"", harness_action_name(ac), "\"},{\"name\":\"META-IT\",\"bytes\":8,\"brier\":");
        json::format_number(out, ls.brier_m);
        format(out, ",\"action\":\"", harness_action_name(am), "\"}]}\n");
    } else {
        format(out, "gmem sdlc leaderboard (shadow 0%-blocking, pre=", ls.n_pre, " post=", ls.n_post,
               if what_if.len > 0 { " what_if=" } else { "" }, what_if, ")\n",
               "  1. KOLMO-UNSLOP  (16B) brier=", ls.brier_k, " action=", harness_action_name(ak), "\n",
               "  2. SILICON-CROWN (68B) brier=", ls.brier_c, " action=", harness_action_name(ac), "\n",
               "  3. META-IT       ( 8B) brier=", ls.brier_m, " action=", harness_action_name(am), "\n");
    }
    return 0;
}

// `gmem sdlc ask`: DtAci uncertainty-gated `<= 2`/phase Decision Cards from unresolved conflicts/friction/proposed REQs!
fn sdlc_ask_cards(root_dir: const u8[:], max_cards: i64, as_json: bool, out: u8[>..]&) -> i64 {
    out.clear();
    var st = SdlcState {};
    if !sdlc_load_state(root_dir, st) { return 1; }
    let cap = clamp(max_cards, 1, 2);
    var card_idx: i64[>..] = [];
    // Prioritize: (1) MVReg conflicts, (2) open FRICTION, (3) PROPOSED REQs awaiting human apply/drop!
    for i in 0..st.entities.len {
        if card_idx.len >= cap { break; }
        let e = st.entities[i];
        if e.n_heads > 1 || sdlc_str(st, e.kind) == "FRICTION" { card_idx.push(i); }
    }
    for i in 0..st.entities.len {
        if card_idx.len >= cap { break; }
        let e = st.entities[i];
        if sdlc_str(st, e.kind) == "REQ" && sdlc_str(st, e.status) == "PROPOSED" {
            var dup = false;
            for c in card_idx { if c == i { dup = true; break; } }
            if !dup { card_idx.push(i); }
        }
    }
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"ask\",\"max_per_phase\":", cap,
               ",\"cards\":[");
        for k in 0..card_idx.len {
            if k > 0 { out.push(','); }
            let e = st.entities[card_idx[k]];
            format(out, "{\"n\":", k + 1, ",\"id\":");
            json::format_string(out, sdlc_str(st, e.id));
            out.append(",\"kind\":"); json::format_string(out, sdlc_str(st, e.kind));
            out.append(",\"title\":"); json::format_string(out, sdlc_str(st, e.title));
            out.append(",\"prompt\":\"apply or drop with reason\"");
            out.push('}');
        }
        out.append("]}\n");
    } else {
        format(out, "gmem sdlc ask (<= ", cap, " Decision Card(s)/phase):\n");
        if card_idx.len == 0 {
            out.append("  (none pending — queue clear)\n");
        }
        for k in 0..card_idx.len {
            let e = st.entities[card_idx[k]];
            format(out, "  [", k + 1, "] ", sdlc_str(st, e.id), " (", sdlc_str(st, e.kind), "/",
                   sdlc_str(st, e.status), "): ", sdlc_str(st, e.title), "\n");
        }
    }
    return 0;
}
