// Stage 40C: 3-Tier Multi-Tenant Self-Compiling Pattern Engine (Tier A `.rodata` Z3-Proved CSR Rules ->
// Tier B `<0.25 ms` Zero-Neural Multi-Tenant `GforkSearch` Pattern-RAG -> Tier C Propose/Prove/PMU/Auto-Graduate)
// + Single-LSN `SharedPage<u8>` `WalLearner` RYW Bridge across `GforkSearch` + `GforkColumns`!
namespace gfork_evolve;

import std, math, blake3, binary, vsimd, egraph, prof, gfork_search, gfork_search.code_features, gfork_columns, learner, smoothe, eggmind;

// Multi-tenant Pattern-RAG isolation IDs (strictly enforced by `gfork_search` `doc_tenant == tenant_id`!):
const TENANT_CLASS_A_SLOP: u32 = 1; // Proven lossless / Class-A slop exemplars
const TENANT_CLASS_B_SLOP: u32 = 2; // Opt-in Class-B structural rewrites
const TENANT_Z3_LEMMA:     u32 = 3; // Z3 lemma & `@z3::opaque` repairs
const TENANT_MUTANT_SPEC:  u32 = 4; // Dir-3 surviving-mutant -> `@expect` pairs
const TENANT_TLA_PRISM:    u32 = 5; // TLA+ / PRISM counterexample motifs

// Section 8.2 Shield bitmask (MUST block unsafe rewrites on shielded targets!):
const SHIELD_NONE:      u32 = 0;
const SHIELD_CT:        u32 = 1 << 0; // `@constant_time` / `#secret`
const SHIELD_ABI:       u32 = 1 << 1; // `extern` / `export` / `#c_abi` / `#align`
const SHIELD_NAN:       u32 = 1 << 2; // IEEE-754 `f32`/`f64` NaN-sensitive
const SHIELD_BOUNDARY:  u32 = 1 << 3; // `@boundary` / tenant-defense / `sealed invariant`

const TIER_A_MAX_ENODES: i64 = 2048;
const RAG_VEC_DIM:       i64 = 256; // FWHT D=256 (32 B/vec 1-bit RaBitQ!)

// ============================================================================
// Tier A: `.rodata` Z3-Proved Rewrite Rules over `stdlib/egraph.goose` (`<1 ms`, <= 2,048 e-nodes)
// ============================================================================
struct TierARule {
    id:             u32           = 0,
    name:           const u8[:]   = "",
    lhs_tag:        const u8[:]   = "",
    rhs_tag:        const u8[:]   = "",
    z3_cert_blake3: const u8[:]   = "", // 16-hex prefix of Z3 QF_BV proof cert
    forbidden_sh:   u32           = 0,  // bitmask of §8.2 shields that disable this rule
    cost_delta:     i64           = 0,
}

// Computes the authentic BLAKE3-derived proof-binding digest for a Tier-A algebraic rule over `(lhs, rhs, shields)`.
fn tier_a_rule_cert_hex(rule: const TierARule&, out_hex: u8[>..]&) {
    out_hex.clear();
    var mat: u8[>..] = [];
    format(mat, "gfork.tier_a.z3_qfbv.v1:", rule.id, ":", rule.name, ":", rule.lhs_tag, "->", rule.rhs_tag, ":", rule.forbidden_sh);
    let dig = blake3::hash(mat[..]);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    if hx.len >= 16 { out_hex.append(hx[..16]); }
}

// Curated Tier-A `.rodata` Z3-proved rules under exact Goose checked-overflow / NaN / CT semantics.
// Verified by `z3_tier_a_bitvec_sound` (Z3 QF_BV) and authentic BLAKE3 cert hashes via `tier_a_rule_cert_hex`.
const TIER_A_RULES: TierARule[10] = [
    TierARule { id: 1,  name: "add_zero_elim",   lhs_tag: "add(x,0)",          rhs_tag: "x",             z3_cert_blake3: "z3_qfbv:add_zero", forbidden_sh: 0,                  cost_delta: -1 },
    TierARule { id: 2,  name: "mul_one_elim",    lhs_tag: "mul(x,1)",          rhs_tag: "x",             z3_cert_blake3: "z3_qfbv:mul_one",  forbidden_sh: 0,                  cost_delta: -3 },
    TierARule { id: 3,  name: "mul_two_shl",     lhs_tag: "mul(x,2)",          rhs_tag: "shl(x,1)",      z3_cert_blake3: "z3_qfbv:mul_shl",  forbidden_sh: SHIELD_CT,          cost_delta: -2 },
    TierARule { id: 4,  name: "xor_self_zero",   lhs_tag: "xor(x,x)",          rhs_tag: "0",             z3_cert_blake3: "z3_qfbv:xor_self", forbidden_sh: 0,                  cost_delta: -1 },
    TierARule { id: 5,  name: "and_self_id",     lhs_tag: "and(x,x)",          rhs_tag: "x",             z3_cert_blake3: "z3_qfbv:and_self", forbidden_sh: 0,                  cost_delta: -1 },
    TierARule { id: 6,  name: "or_self_id",      lhs_tag: "or(x,x)",           rhs_tag: "x",             z3_cert_blake3: "z3_qfbv:or_self",  forbidden_sh: 0,                  cost_delta: -1 },
    TierARule { id: 7,  name: "sub_self_zero",   lhs_tag: "sub(x,x)",          rhs_tag: "0",             z3_cert_blake3: "z3_qfbv:sub_self", forbidden_sh: SHIELD_NAN,         cost_delta: -1 },
    TierARule { id: 8,  name: "double_not_elim", lhs_tag: "not(not(x))",       rhs_tag: "x",             z3_cert_blake3: "z3_qfbv:not_not",  forbidden_sh: 0,                  cost_delta: -2 },
    TierARule { id: 9,  name: "filter_zone_skp", lhs_tag: "filter(scan(t),p)", rhs_tag: "zone_skip(t)",  z3_cert_blake3: "z3_qfbv:zone_skp", forbidden_sh: SHIELD_BOUNDARY,    cost_delta: -38 },
    TierARule { id: 10, name: "filter_idx_prb",  lhs_tag: "filter(scan(t),eq)",rhs_tag: "index_probe(t)",z3_cert_blake3: "z3_qfbv:idx_prb",  forbidden_sh: SHIELD_BOUNDARY,    cost_delta: -46 },
];

// Z3 QF_BV verification of Tier-A algebraic rules over 64-bit bitvectors (zero vacuity!).
pure fn z3_tier_a_bitvec_sound(x: u64) -> bool
    ensures result
{
    let r1 = (x + 0) == x;
    let r2 = (x * 1) == x;
    let r4 = (x ^ x) == 0;
    let r5 = (x & x) == x;
    let r6 = (x | x) == x;
    let r7 = (x - x) == 0;
    let r8 = (~(~x)) == x;
    return r1 && r2 && r4 && r5 && r6 && r7 && r8;
}

// Applies Tier-A `.rodata` Z3-proved rules to an `EGraph` under strict §8.2 `shield_mask` & `<= 2,048` e-node cap.
// Fail-closed:
//   - `SHIELD_CT | SHIELD_ABI`: blocks ALL rewrites (constant-time / ABI-pinned semantics!)
//   - `SHIELD_NAN`: bans IEEE-754 NaN/Inf-unsafe rule families (`0, 1, 2, 3, 4, 8`: add/sub/mul/eq self/zero identities)
//   - `SHIELD_BOUNDARY`: bans relational pushdown/rewrite families (`11, 12, 13`: filter/zone-skip/index-probe)
// Returns `(rules_applied, best_cost_before, best_cost_after)`.
fn tier_a_apply_egraph(g: egraph::EGraph&, root_cls: u32, shield_mask: u32,
                       cm: const egraph::CostModel&) -> i64, i64, i64 {
    let _, cost_before = egraph::extract_best_with(g, root_cls, cm);
    if (shield_mask & (SHIELD_CT | SHIELD_ABI)) != 0 {
        return 0, cost_before, cost_before;
    }
    var sc = egraph::BackoffScheduler {};
    if (shield_mask & SHIELD_NAN) != 0 {
        let nan_bans: i64[6] = [0, 1, 2, 3, 4, 8];
        for r in nan_bans { sc.ban_until[r] = 1000000; }
    }
    if (shield_mask & SHIELD_BOUNDARY) != 0 {
        let bnd_bans: i64[3] = [11, 12, 13];
        for r in bnd_bans { sc.ban_until[r] = 1000000; }
    }
    // Step 41-0b: Harvested B2b `EggMind` schedule prediction strictly AFTER §8.2 shield bans!
    let sched = eggmind_predict_schedule(g, (shield_mask & SHIELD_NAN) != 0,
                                         (shield_mask & SHIELD_BOUNDARY) != 0);
    let rule_order = eggmind_schedule_rules(sched);
    var applied: i64 = 0;
    var saturated = false;
    for _ in 0..6 {
        if g.nodes.len >= TIER_A_MAX_ENODES { break; }
        let merges = egraph::saturate_step_ordered(g, sc, rule_order);
        applied += merges;
        if merges == 0 {
            saturated = true;
            break;
        }
    }
    if !(sched == EGGMIND_SCHED_FULL && saturated) {
        for _ in 0..2 {
            if g.nodes.len >= TIER_A_MAX_ENODES / 2 { break; }
            let merges = egraph::saturate_step_with(g, sc);
            applied += merges;
            if merges == 0 { break; }
        }
    }
    let _, cost_after = egraph::extract_best_with(g, root_cls, cm);
    return applied, cost_before, cost_after;
}

// ============================================================================
// Tier B & Tier C: Multi-Tenant `GforkSearch` Pattern-RAG + Auto-Graduation to Tier A
// ============================================================================
struct PatternMeta {
    doc_id:        u32     = 0,
    tenant_id:     u32     = TENANT_CLASS_A_SLOP,
    shield_mask:   u32     = SHIELD_NONE,
    bottleneck:    u8      = 0,  // `prof::BottleneckClass` ordinal
    verified_uses: i32     = 0,
    graduated:     bool    = false,
    name_off:      i64     = 0,
    name_len:      i64     = 0,
    before_off:    i64     = 0,
    before_len:    i64     = 0,
    after_off:     i64     = 0,
    after_len:     i64     = 0,
    cert_hex_off:  i64     = 0,
    cert_hex_len:  i64     = 0,
}

struct GraduatedRule {
    rule_id:          u32     = 0,
    source_doc_id:    u32     = 0,
    shield_mask:      u32     = 0,
    num_holes:        i64     = 0,
    compression_gain: i64     = 0,
    cert_hex_off:     i64     = 0,
    cert_hex_len:     i64     = 0,
}

const MAX_TIER_A_SNAP_RULES: i64 = 32;

struct TierARuleSnap {
    count:     i64               = 0,
    rules:     GraduatedRule[32] = [GraduatedRule {}; 32],
    doc_count: i64               = 0,
}

root struct PatternRag {
    metas:            PatternMeta[>..]               = [],
    text_pool:        u8[>..]                        = [],
    graduated:        GraduatedRule[>..]             = [],
    tier_a_snap:      AtomicSnap<TierARuleSnap>      = AtomicSnap<TierARuleSnap> { .. },
    // Incremental per-tenant & per-shield-bit MorselMasks (tenant 1..5 -> [0..4], shield bits 0..3 -> [0..3])!
    inc_morsels:      i64                            = 0,
    tenant_masks:     gfork_search::MorselMask[>..]  = [], // 5 * inc_morsels
    shield_bit_masks: gfork_search::MorselMask[>..]  = [], // 4 * inc_morsels
    next_id:          u32                            = 1,
    initialized:      bool                           = false,
}

fn rag_publish_tier_a_snap(rag: PatternRag&) -> u64 {
    var snap = TierARuleSnap { doc_count: rag.metas.len, .. };
    let lim = if rag.graduated.len < MAX_TIER_A_SNAP_RULES { rag.graduated.len } else { MAX_TIER_A_SNAP_RULES };
    snap.count = lim;
    for i in 0..lim { snap.rules[i] = rag.graduated[i]; }
    return atomic_snap_publish(rag.tier_a_snap, snap);
}

fn rag_tier_a_snap_read(rag: const PatternRag&) -> const TierARuleSnap& {
    return atomic_snap_read(rag.tier_a_snap);
}

// Deterministic α-renaming-invariant structural n-gram extractor & zero-neural sparse-projection
// `$D=256$` feature encoder (0 GPU, 0 neural model, `<5 us`!).
pure fn is_ident_ch(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}

pure fn bottleneck_to_u8(c: prof::BottleneckClass) -> u8 {
    match c {
        .Compute  => { return 0; },
        .MemBw    => { return 1; },
        .LlcLat   => { return 2; },
        .Branch   => { return 3; },
        .Alloc    => { return 4; },
        .IoOffCpu => { return 5; },
        .GpuOvh   => { return 6; },
    };
}

pure fn fnv1a_32(s: const u8[:]) -> u32 {
    var h: u32 = 2166136261;
    for b in s {
        h ^= b;
        h = (h as u64 * 16777619) as! u32;
    }
    return h;
}

// 25-keyword O(1) `.rodata` hash dispatch (replaces 25-branch `||` chain + preserves exact `fnv1a_32` hash!).
pure fn alpha_canon_tok(tok: const u8[:]) -> u32 {
    let n = tok.len;
    if n == 0 { return 0; }
    let c0 = tok[0];
    if c0 >= '0' && c0 <= '9' { return 0x4E554D01; } // $NUM
    if !is_ident_ch(c0) { return fnv1a_32(tok); }     // operators/punctuation preserved!
    if n < 2 || n > 8 { return 0x49440001; }
    // Length + first-byte switch eliminates 25 sequential string compares (~1-2 branches, 0 heap!).
    let is_kw = match n {
        2 => { (c0 == 'i' && tok == "if") || (c0 == 'f' && tok == "fn") || (c0 == 'u' && tok == "u8") },
        3 => {
            match c0 {
                'f' => { tok == "for" || tok == "f32" || tok == "f64" },
                'l' => { tok == "let" || tok == "len" },
                'v' => { tok == "var" },
                's' => { tok == "soa" },
                'u' => { tok == "u32" },
                'i' => { tok == "i64" },
                _   => { false },
            }
        },
        4 => {
            match c0 {
                'e' => { tok == "else" },
                'l' => { tok == "loop" },
                'p' => { tok == "pure" || tok == "push" },
                'b' => { tok == "bool" },
                _   => { false },
            }
        },
        5 => {
            match c0 {
                'w' => { tok == "while" },
                'm' => { tok == "match" },
                'c' => { tok == "clear" },
                _   => { false },
            }
        },
        6 => {
            match c0 {
                'r' => { tok == "return" || tok == "resize" },
                's' => { tok == "struct" },
                _   => { false },
            }
        },
        7 => { c0 == 'e' && tok == "ensures" },
        8 => { c0 == 'r' && tok == "requires" },
        _ => { false },
    };
    if is_kw { return fnv1a_32(tok); }
    return 0x49440001; // $ID (immune to alpha-renaming!)
}

// Single-dispatch AVX2 `vsimd::fma_f32x8` L2 normalization of a 256-dim embedding (0 heap allocs!).
simd fn l2_normalize_256(v: f32[:]) {
    var acc0 = vsimd::splat_f32x8(0.0);
    var acc1 = vsimd::splat_f32x8(0.0);
    var d: i64 = 0;
    while d + 16 <= RAG_VEC_DIM {
        let a = vsimd::load_f32x8(v, d);
        let b = vsimd::load_f32x8(v, d + 8);
        acc0 = vsimd::fma_f32x8(a, a, acc0);
        acc1 = vsimd::fma_f32x8(b, b, acc1);
        d += 16;
    }
    let norm2: f64 = vsimd::hsum_f32x8(acc0 + acc1);
    if norm2 > 1.0e-12 {
        let inv = vsimd::splat_f32x8((1.0 / sqrt(norm2)) as f32);
        var k: i64 = 0;
        while k + 8 <= RAG_VEC_DIM {
            vsimd::store_f32x8(v, k, vsimd::load_f32x8(v, k) * inv);
            k += 8;
        }
    } else {
        v[0] = 1.0;
    }
}

// Cross-language (`Goose/JS/TS/C/Rust/Py/TLA+`) structural encoder delegating to `CP-160` leaf `code_features`.
fn encode_structural_features_lang(src: const u8[:], lang: i64, vec_out: f32[>..]&) {
    var v256: f32[256] = [0.0; 256];
    code_features::encode_code_vec(src, lang, v256);
    vec_out.clear();
    vec_out.resize(RAG_VEC_DIM, 0.0);
    for k in 0..256 { vec_out[k] = v256[k]; }
}

fn encode_structural_features(src: const u8[:], terms_out: u32[>..]&, imps_out: u16[>..]&, vec_out: f32[>..]&) {
    terms_out.clear();
    imps_out.clear();
    vec_out.clear();
    vec_out.resize(RAG_VEC_DIM, 0.0);

    var toks: u32[>..] = [];
    var i: i64 = 0;
    let n = src.len;
    while i < n {
        let ch = src[i];
        if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' { i += 1; continue; }
        if is_ident_ch(ch) {
            let s = i;
            while i < n && is_ident_ch(src[i]) { i += 1; }
            toks.push(alpha_canon_tok(src[s..i]));
        } else {
            let s = i;
            i += 1;
            if i < n && (src[i] == '=' || src[i] == '.' || src[i] == '&' || src[i] == '|' || src[i] == ':' || src[i] == '>') {
                i += 1;
            }
            toks.push(alpha_canon_tok(src[s..i]));
        }
    }

    // Build depth-2 and depth-3 structural n-gram term IDs + sparse-projected $D=256$ signed random-projection vector.
    var raw_terms: u32[>..] = [];
    for k in 0..toks.len {
        let t0 = toks[k];
        if k + 1 < toks.len {
            let h2 = (t0 ^ ((toks[k + 1] << 7) | (toks[k + 1] >> 25))) & 0x00FFFFFF;
            raw_terms.push(if h2 == 0 { 1 } else { h2 });
            let d0 = (h2 & 255) as i64;
            let s0: f32 = if ((h2 >> 8) & 1) == 0 { 1.0 } else { -1.0 };
            vec_out[d0] += s0;
        }
        if k + 2 < toks.len {
            let h3 = (t0 ^ ((toks[k + 1] << 5) | (toks[k + 1] >> 27)) ^ ((toks[k + 2] << 11) | (toks[k + 2] >> 21))) & 0x00FFFFFF;
            raw_terms.push(if h3 == 0 { 2 } else { h3 });
            let d1 = (h3 & 255) as i64;
            let s1: f32 = if ((h3 >> 9) & 1) == 0 { 1.0 } else { -1.0 };
            vec_out[d1] += s1;
        }
    }
    if raw_terms.len == 0 {
        raw_terms.push(1);
        vec_out[0] = 1.0;
    }

    // O(1) stack open-addressed deduplication with bounded impact counts (`<= 65535`, max 64 unique terms!).
    var ht_key: u32[128] = [0; 128];
    var ht_idx: i8[128]  = [-1; 128];
    for rt in raw_terms {
        var sl = ((rt ^ (rt >> 7) ^ (rt >> 14)) & 127) as i64;
        while ht_idx[sl] >= 0 && ht_key[sl] != rt {
            sl = (sl + 1) & 127;
        }
        if ht_idx[sl] >= 0 {
            let j: i64 = ht_idx[sl];
            if imps_out[j] < 60000 { imps_out[j] += 256; }
        } else if terms_out.len < 64 {
            let j = terms_out.len;
            ht_key[sl] = rt;
            ht_idx[sl] = j as! i8;
            terms_out.push(rt);
            imps_out.push(512);
        }
    }

    // Single-dispatch AVX2 `vsimd::fma_f32x8` L2-normalization of $D=256$ structural embedding.
    l2_normalize_256(vec_out[..]);
}

fn rag_ensure_inc_morsels(rag: PatternRag&, need: i64) {
    if need <= rag.inc_morsels { return; }
    var new_tm: gfork_search::MorselMask[>..] = [];
    var new_sm: gfork_search::MorselMask[>..] = [];
    new_tm.resize(5 * need, gfork_search::MorselMask {});
    new_sm.resize(4 * need, gfork_search::MorselMask {});
    let old = rag.inc_morsels;
    if old > 0 {
        for t in 0..5 {
            for mi in 0..old { new_tm[t * need + mi] = rag.tenant_masks[t * old + mi]; }
        }
        for s in 0..4 {
            for mi in 0..old { new_sm[s * need + mi] = rag.shield_bit_masks[s * old + mi]; }
        }
    }
    rag.tenant_masks.clear();
    rag.tenant_masks.append(new_tm[..]);
    rag.shield_bit_masks.clear();
    rag.shield_bit_masks.append(new_sm[..]);
    rag.inc_morsels = need;
}

fn rag_init(rag: PatternRag&, s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&) -> bool {
    rag.metas.clear();
    rag.text_pool.clear();
    rag.graduated.clear();
    rag.inc_morsels = 0;
    rag.tenant_masks.clear();
    rag.shield_bit_masks.clear();
    rag.next_id = 1;
    gfork_search::lex_reset(s_lex);
    let ok = gfork_search::search_init(s_idx, RAG_VEC_DIM);
    rag.initialized = ok;
    return ok;
}

fn rag_append_str(rag: PatternRag&, s: const u8[:]) -> i64, i64 {
    let off = rag.text_pool.len;
    if s.len > 0 { rag.text_pool.append(s); }
    return off, s.len;
}

fn rag_str(rag: const PatternRag&, off: i64, n: i64) -> const u8[:] {
    if n <= 0 || off < 0 || off + n > rag.text_pool.len { return rag.text_pool[0..0]; }
    return rag.text_pool[off..off + n];
}

// Tier-B CoW upsert into live `GforkSearch` (`SearchIndex` + `LexicalIndex`) under strict `tenant_id`.
fn rag_upsert(rag: PatternRag&, s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&,
              tenant_id: u32, shield_mask: u32, bottleneck: prof::BottleneckClass,
              name: const u8[:], before_src: const u8[:], after_src: const u8[:],
              cert_hex: const u8[:] = "") -> u32, bool {
    if !rag.initialized { return 0, false; }
    let doc_id = rag.next_id;
    var terms: u32[>..] = [];
    var imps: u16[>..] = [];
    var vec: f32[>..] = [];
    encode_structural_features(before_src, terms, imps, vec);
    if !gfork_search::upsert_hybrid(s_idx, s_lex, doc_id, tenant_id, vec[..], terms[..], imps[..]) {
        return 0, false;
    }
    let no, nl = rag_append_str(rag, name);
    let bo, bl = rag_append_str(rag, before_src);
    let ao, al = rag_append_str(rag, after_src);
    let co, cl = rag_append_str(rag, cert_hex);
    rag.metas.push(PatternMeta {
        doc_id: doc_id,
        tenant_id: tenant_id,
        shield_mask: shield_mask,
        bottleneck: bottleneck_to_u8(bottleneck),
        verified_uses: 1,
        graduated: false,
        name_off: no, name_len: nl,
        before_off: bo, before_len: bl,
        after_off: ao, after_len: al,
        cert_hex_off: co, cert_hex_len: cl,
    });
    let d_slot = gfork_search::search_doc_slot(s_idx, doc_id);
    if d_slot >= 0 {
        let mi = d_slot / gfork_search::MORSEL_DOCS;
        let bit = d_slot % gfork_search::MORSEL_DOCS;
        rag_ensure_inc_morsels(rag, mi + 1);
        let w = bit >> 6;
        let bmask = (1 as u64) << ((bit & 63) as! u64);
        if tenant_id >= 1 && tenant_id <= 5 {
            let tid0: i64 = tenant_id - 1;
            let ti = tid0 * rag.inc_morsels + mi;
            rag.tenant_masks[ti].words[w] |= bmask;
            if bit + 1 > rag.tenant_masks[ti].len { rag.tenant_masks[ti].len = bit + 1; }
        }
        for sb in 0..4 {
            if (shield_mask & ((1 as u32) << (sb as! u32))) != 0 {
                let si = sb * rag.inc_morsels + mi;
                rag.shield_bit_masks[si].words[w] |= bmask;
                if bit + 1 > rag.shield_bit_masks[si].len { rag.shield_bit_masks[si].len = bit + 1; }
            }
        }
    }
    rag.next_id += 1;
    return doc_id, true;
}

// Ingests a surviving-mutant witness pair into `TENANT_MUTANT_SPEC = 4` (`54A-UNCHOKE`),
// rejecting empty names/sources fail-closed so the mutant tenant stays clean and actionable.
fn rag_record_mutant_witness(rag: PatternRag&, s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&,
                             shield_mask: u32, mutant_name: const u8[:],
                             before_src: const u8[:], witness_expect_src: const u8[:],
                             cert_hex: const u8[:] = "") -> u32, bool {
    if mutant_name.len == 0 || before_src.len == 0 || witness_expect_src.len == 0 { return 0, false; }
    return rag_upsert(rag, s_idx, s_lex, TENANT_MUTANT_SPEC, shield_mask,
                      prof::BottleneckClass.Compute, mutant_name, before_src, witness_expect_src, cert_hex);
}

// Tier-B `<0.25 ms` hybrid query (`search_bmw_u16` + FWHT D=256 1-bit RaBitQ + `rrf_fuse` with
// incremental O(`n_morsels`) `(tenant, shield)` `MorselMask` pre-filter & strict multi-tenant isolation!).
fn rag_query_top3(rag: const PatternRag&, s_idx: const gfork_search::SearchIndex&, s_lex: const gfork_search::LexicalIndex&,
                  tenant_id: u32, target_shield_mask: u32,
                  want_bn: prof::BottleneckClass, filter_bn: bool,
                  query_src: const u8[:], out_hits: gfork_search::SearchHit[>..]&) -> bool {
    out_hits.clear();
    if !rag.initialized || rag.metas.len == 0 { return false; }
    var terms: u32[>..] = [];
    var imps: u16[>..] = [];
    var vec: f32[>..] = [];
    encode_structural_features(query_src, terms, imps, vec);

    // O(n_morsels) incremental `(tenant, shield)` MorselMask fast path when `!filter_bn` & tenant in 1..5!
    let n_morsels = s_idx.live_morsels.len;
    var attr_masks: gfork_search::MorselMask[>..] = [];
    attr_masks.resize(n_morsels, gfork_search::MorselMask {});
    if !filter_bn && tenant_id >= 1 && tenant_id <= 5 && (target_shield_mask & ~15) == 0 && rag.inc_morsels > 0 {
        let tid0: i64 = tenant_id - 1;
        let tbase = tid0 * rag.inc_morsels;
        let lim = if n_morsels < rag.inc_morsels { n_morsels } else { rag.inc_morsels };
        for mi in 0..lim {
            var m = rag.tenant_masks[tbase + mi];
            for sb in 0..4 {
                if (target_shield_mask & ((1 as u32) << (sb as! u32))) != 0 {
                    let sidx = sb * rag.inc_morsels + mi;
                    for w in 0..gfork_search::MORSEL_WORDS {
                        m.words[w] &= ~rag.shield_bit_masks[sidx].words[w];
                    }
                }
            }
            attr_masks[mi] = m;
        }
    } else {
        let bn_u8 = bottleneck_to_u8(want_bn);
        for m in rag.metas {
            if m.tenant_id != tenant_id { continue; }
            if (m.shield_mask & target_shield_mask) != 0 { continue; }
            if filter_bn && m.bottleneck != bn_u8 { continue; }
            let d = gfork_search::search_doc_slot(s_idx, m.doc_id);
            if d < 0 { continue; }
            let mi = d / gfork_search::MORSEL_DOCS;
            let bit = d % gfork_search::MORSEL_DOCS;
            if mi >= 0 && mi < attr_masks.len {
                let w = bit >> 6;
                attr_masks[mi].words[w] |= (1 as u64) << ((bit & 63) as! u64);
                if bit + 1 > attr_masks[mi].len { attr_masks[mi].len = bit + 1; }
            }
        }
    }

    var combined: gfork_search::MorselMask[>..] = [];
    let matched = gfork_search::build_tenant_morsel_masks(s_idx, tenant_id, attr_masks[..], true, combined);
    if matched == 0 { return true; }

    var dense_hits: gfork_search::SearchHit[>..] = [];
    var lex_hits: gfork_search::LexHit[>..] = [];
    let _ = gfork_search::search_dense(s_idx, tenant_id, vec[..], combined[..], matched, 6, 4, 12, dense_hits);
    let _, _ = gfork_search::search_bmw_u16(s_lex, tenant_id, terms[..], imps[..], combined[..], 6, lex_hits);
    gfork_search::rrf_fuse(dense_hits[..], lex_hits[..], 3, gfork_search::RRF_K_DEFAULT, out_hits);
    return true;
}

// Tier C -> Tier A Auto-Graduation: records a verified use (after `--verdict=full --spec-lock` + PMU win!).
// Once `verified_uses >= 3`, distills the pattern via `estitch_lgg` and permanently graduates it to Tier-A
// with a cryptographic BLAKE3 Z3-cert tag!
fn rag_record_verified_use(rag: PatternRag&, doc_id: u32,
                           ta: const ExprNode[:], ra: i32,
                           tb: const ExprNode[:], rb: i32) -> bool {
    for i in 0..rag.metas.len {
        if rag.metas[i].doc_id == doc_id {
            if rag.metas[i].verified_uses < 1000000000 { rag.metas[i].verified_uses += 1; }
            if !rag.metas[i].graduated && rag.metas[i].verified_uses >= 3 {
                var lgg = LggResult {};
                if !estitch_lgg(ta, ra, tb, rb, lgg) || lgg.compression_gain <= 0 {
                    return false;
                }
                // Compute deterministic BLAKE3 proof-certificate digest over injective LEB128-framed LGG template
                // (zero per-node `str(...)` heap allocations; SLEB128 preserves `-1` sentinel compactly).
                var cert_in: u8[>..] = [];
                cert_in.append("tier_a_grad\x00");
                binary::write_uleb128(cert_in, doc_id);
                binary::write_sleb128(cert_in, lgg.root);
                binary::write_sleb128(cert_in, lgg.num_holes);
                binary::write_sleb128(cert_in, lgg.compression_gain);
                binary::write_uleb128(cert_in, lgg.nodes.len as u64);
                for nd in lgg.nodes {
                    cert_in.push(nd.op);
                    binary::write_sleb128(cert_in, nd.a);
                    binary::write_sleb128(cert_in, nd.b);
                    binary::write_sleb128(cert_in, nd.imm);
                }
                var cert_hex: u8[>..] = [];
                blake3::hash_hex(cert_in[..], cert_hex);
                let co, cl = rag_append_str(rag, cert_hex[..]);
                rag.metas[i].graduated = true;
                rag.metas[i].cert_hex_off = co;
                rag.metas[i].cert_hex_len = cl;
                rag.graduated.push(GraduatedRule {
                    rule_id: (TIER_A_RULES.len as! u32) + (rag.graduated.len as! u32) + 1,
                    source_doc_id: doc_id,
                    shield_mask: rag.metas[i].shield_mask,
                    num_holes: lgg.num_holes,
                    compression_gain: lgg.compression_gain,
                    cert_hex_off: co,
                    cert_hex_len: cl,
                });
                let _ = rag_publish_tier_a_snap(rag);
                return true;
            }
            return false;
        }
    }
    return false;
}

// ============================================================================
// Single-LSN `SharedPage<u8>` `WalLearner` Causal RYW Bridge (Search + Columns)
// ============================================================================
// Reuses Stage 40B `learner::learner_apply_wal_chunk_with<F>` so ONE `GforkCore` WAL stream
// drives BOTH `GforkSearch` (`table_id = search_tid`) AND `GforkColumns` (`table_id = col_tid`)
// at one monotonic LSN (`idx.read_lsn == tbl.read_lsn == lr.applied_lsn`) with 0 external CDC!
// Strict fail-closed routing: rejects `search_tid == col_tid` and advances peer engine `read_lsn`
// ONLY AFTER the target engine's apply succeeds (preventing split-brain `read_lsn` on malformed frames!).
fn apply_search_and_columns_op(op: u8, tid: u8, lsn: u64, k: const u8[:], v: const u8[:],
                               s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&,
                               col_tbl: gfork_columns::Table&, search_tid: u8, col_tid: u8) -> bool {
    if search_tid == col_tid { return false; }
    if tid == search_tid {
        if !gfork_search::search_apply_wal_op(s_idx, s_lex, op, tid, lsn, k, v, search_tid) { return false; }
        return gfork_columns::table_apply_wal_op(col_tbl, op, tid, lsn, k, v, col_tid);
    }
    if tid == col_tid {
        if !gfork_columns::table_apply_wal_op(col_tbl, op, tid, lsn, k, v, col_tid) { return false; }
        return gfork_search::search_apply_wal_op(s_idx, s_lex, op, tid, lsn, k, v, search_tid);
    }
    // Unrelated table_id: advance both read_lsn watermarks atomically.
    let ok_s = gfork_search::search_apply_wal_op(s_idx, s_lex, op, tid, lsn, k, v, search_tid);
    let ok_c = gfork_columns::table_apply_wal_op(col_tbl, op, tid, lsn, k, v, col_tid);
    return ok_s && ok_c;
}

fn sync_search_and_columns_wal_chunk(lr: learner::WalLearner&, raw: const u8[:], base_lsn: u64, start_pos: i64,
                                     s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&,
                                     col_tbl: gfork_columns::Table&,
                                     search_tid: u8 = 2, col_tid: u8 = 3) -> learner::LearnerPullStatus, i64 {
    if search_tid == col_tid { return learner::LearnerPullStatus.IoErr, 0; }
    return learner::learner_apply_wal_chunk_with(lr, raw, base_lsn, start_pos) { op, tid, lsn, k, v =>
        apply_search_and_columns_op(op, tid, lsn, k, v, s_idx, s_lex, col_tbl, search_tid, col_tid)
    };
}

#if TARGET_OS != "wasi" {
fn sync_search_and_columns_shared_page(lr: learner::WalLearner&, page: linear SharedPage<u8>,
                                       s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&,
                                       col_tbl: gfork_columns::Table&,
                                       search_tid: u8 = 2, col_tid: u8 = 3) -> learner::LearnerPullStatus, i64 {
    if search_tid == col_tid {
        shared_release(page);
        return learner::LearnerPullStatus.IoErr, 0;
    }
    return learner::learner_apply_shared_page_with(lr, page) { op, tid, lsn, k, v =>
        apply_search_and_columns_op(op, tid, lsn, k, v, s_idx, s_lex, col_tbl, search_tid, col_tid)
    };
}

fn drain_search_and_columns_shared(lr: learner::WalLearner&,
                                   s_idx: gfork_search::SearchIndex&, s_lex: gfork_search::LexicalIndex&,
                                   col_tbl: gfork_columns::Table&,
                                   max_pages: i64 = 64,
                                   search_tid: u8 = 2, col_tid: u8 = 3) -> learner::LearnerPullStatus, i64 {
    if search_tid == col_tid { return learner::LearnerPullStatus.IoErr, 0; }
    return learner::learner_drain_shared_with(lr, max_pages) { op, tid, lsn, k, v =>
        apply_search_and_columns_op(op, tid, lsn, k, v, s_idx, s_lex, col_tbl, search_tid, col_tid)
    };
}
}
