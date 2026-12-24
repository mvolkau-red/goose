// Stage 40C: 3-Tier Multi-Tenant Slop Corpus Builder (`tools/slop_corpus.goose`)
// Populates Tier-B `GforkSearch` multi-tenant Pattern-RAG (`tenants 1..5`) with curated
// Gfork `/ponytails` & Z3/TLA+ exemplars, and prints Tier-A `.rodata` + Tier-B lookup latency.
import std, os, time, prof;
#import spec, gpu;
import gfork_evolve from "../packages/gfork_evolve";
import gfork_search;

// Seeds all 5 tenants (`TENANT_CLASS_A_SLOP`..`TENANT_TLA_PRISM`) with canonical Gfork verified exemplars.
fn populate_default_corpus(rag: gfork_evolve::PatternRag&, s_idx: gfork_search::SearchIndex&,
                           s_lex: gfork_search::LexicalIndex&) -> i64 {
    if !gfork_evolve::rag_init(rag, s_idx, s_lex) { return 0; }
    var n: i64 = 0;

    // Tenant 1: Class-A Slop (proven lossless cleanups & dead/redundant code)
    let _, ok1 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.Compute,
        "u1_var_to_let",
        "var acc: i64 = x + 1; return acc * 2;",
        "let acc: i64 = x + 1; return acc * 2;",
        "b3_u1_0001");
    if ok1 { n += 1; }

    let _, ok2 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.Alloc,
        "u10_deforest_temp_arr",
        "var tmp: i64[>..] = []; for i in 0..n { tmp.push(i * 2); } var s: i64 = 0; for i in 0..tmp.len { s += tmp[i]; }",
        "var s: i64 = 0; for i in 0..n { s += i * 2; }",
        "b3_u10_0002");
    if ok2 { n += 1; }

    let _, ok3 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.MemBw,
        "u8_fuse_pointwise_loops",
        "for i in 0..n { a[i] = i * 2; } for i in 0..n { b[i] = a[i] + 1; }",
        "for i in 0..n { let v = i * 2; a[i] = v; b[i] = v + 1; }",
        "b3_u8_0003");
    if ok3 { n += 1; }

    // Tenant 2: Opt-in Class-B Structural Rewrites (register/cache-sensitive)
    let _, ok4 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_B_SLOP, gfork_evolve::SHIELD_CT, prof::BottleneckClass.LlcLat,
        "u10_project_chunk_meta",
        "let cm = tbl.chunks[idx]; return cm.off + cm.len;",
        "let off = tbl.chunks[idx].off; let len = tbl.chunks[idx].len; return off + len;",
        "b3_u10_0004");
    if ok4 { n += 1; }

    let _, ok5 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_B_SLOP, gfork_evolve::SHIELD_BOUNDARY, prof::BottleneckClass.Branch,
        "u9_lift_dominated_requires",
        "fn helper(x: i64) -> i64 { if x < 0 { return 0; } return x + 1; }",
        "fn helper(x: i64) -> i64 requires x >= 0 { return x + 1; }",
        "b3_u9_0005");
    if ok5 { n += 1; }

    // Tenant 3: Z3 Lemma & `@z3::opaque` Repairs
    let _, ok6 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_Z3_LEMMA, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.Compute,
        "z3_nonlinear_bounds_lemma",
        "let p = a * b; assert(p >= 0);",
        "requires a >= 0 && b >= 0 && a <= 1000000 && b <= 1000000; let p = a * b;",
        "b3_z3_0006");
    if ok6 { n += 1; }

    // Tenant 4: Dir-3 Surviving-Mutant -> `@expect` Spec-Gap Witnesses
    let _, ok7 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_MUTANT_SPEC, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.Branch,
        "dir3_boundary_witness",
        "pure fn thresh(x: i64) -> i64 { if x > 10 { return 1; } return 0; }",
        "@expect(thresh(10) == 0 && thresh(11) == 1) pure fn thresh(x: i64) -> i64 { if x > 10 { return 1; } return 0; }",
        "b3_d3_0007");
    if ok7 { n += 1; }

    // Tenant 5: TLA+ / PRISM Counterexample Motifs
    let _, ok8 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_TLA_PRISM, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.IoOffCpu,
        "tla_monotonic_lsn_fence",
        "if lsn != cur_lsn { apply(op); }",
        "if lsn > cur_lsn { apply(op); cur_lsn = lsn; }",
        "b3_tla_0008");
    if ok8 { n += 1; }

    return n;
}

fn main() {
    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    let n = populate_default_corpus(rag, s_idx, s_lex);
    var hits: gfork_search::SearchHit[>..] = [];
    let t0 = clock_ns();
    let ok = gfork_evolve::rag_query_top3(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE,
        prof::BottleneckClass.Alloc, false,
        "var buf: i64[>..] = []; for k in 0..m { buf.push(k * 2); } var tot: i64 = 0; for k in 0..buf.len { tot += buf[k]; }",
        hits);
    let dt_us = ((clock_ns() - t0) as f64) / 1000.0;
    assert(ok && hits.len > 0);
    print(str("slop_corpus: populated ", n, " multi-tenant exemplars (Tier-A=",
              gfork_evolve::TIER_A_RULES.len, "), query hits=", hits.len,
              " top_doc=", hits[0].doc_id, " (", dt_us, " us)\n"));
}
