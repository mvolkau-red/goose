// Stage 44A: Offline Z3 CEGIS & Houdini Lemma-Synthesis Helper (`packages/gfork_evolve/z3_cegis.goose`).
// Consumes Step 42-0/43-0/44-0 structured compiler JSON (`failures[]`, `--tla-prove --format=json`, `--z3-stats`)
// + `TENANT_Z3_LEMMA = 3` Pattern-RAG retrieval, filtered strictly by monotonic Houdini greatest-fixpoint
// (`0%` soundness trust; NEVER stateful inside `goose check` CAS!).
namespace gfork_evolve;

import std, os, proc, json, prof, gfork_search, pattern_rag;

// Flat POD structs (`0` nested root-owner overhead!) for vector storage.
struct Z3Failure {
    file:         u8[128] = [0; 128],
    file_len:     i64     = 0,
    line:         i64     = 0,
    col:          i64     = 0,
    fn_qname:     u8[96]  = [0; 96],
    fn_len:       i64     = 0,
    kind:         u8[32]  = [0; 32],
    kind_len:     i64     = 0,
    clause:       u8[128] = [0; 128],
    clause_len:   i64     = 0,
    reason_code:  u8[48]  = [0; 48],
    reason_len:   i64     = 0,
    repair_hint:  u8[128] = [0; 128],
    hint_len:     i64     = 0,
}

struct Z3StatRow {
    fn_name:       u8[96] = [0; 96],
    fn_len:        i64    = 0,
    queries:       i64    = 0,
    max_rlimit:    i64    = 0,
    rlimit_cap:    i64    = 0,
    pct:           i64    = 0,
    total_rlimit:  i64    = 0,
    headroom_warn: bool   = false,
}

root struct TlaProveDiag {
    verdict_pass:    bool      = false,
    proved:          i64       = 0,
    total:           i64       = 0,
    unsafe:          i64       = 0,
    unknown:         i64       = 0,
    init_unsat_core: i64[>..]  = [],
    cti_count:       i64       = 0,
    cti_buf:         u8[>..]   = [],
    taut_count:      i64       = 0,
}

struct LemmaCand {
    name:          u8[64]  = [0; 64],
    name_len:      i64     = 0,
    text:          u8[192] = [0; 192],
    text_len:      i64     = 0,
    source_doc_id: u32     = 0,
    kept:          bool    = true,
}

fn cegis_copy_fixed(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len < dst.len { src.len } else { dst.len };
    for i in 0..n { dst[i] = src[i]; }
    return n;
}

pure fn cegis_failure_fn(f: const Z3Failure&) -> const u8[:] { return f.fn_qname[0..f.fn_len]; }
pure fn cegis_failure_hint(f: const Z3Failure&) -> const u8[:] { return f.repair_hint[0..f.hint_len]; }
pure fn cegis_stat_fn(s: const Z3StatRow&) -> const u8[:] { return s.fn_name[0..s.fn_len]; }
pure fn cegis_cand_text(c: const LemmaCand&) -> const u8[:] { return c.text[0..c.text_len]; }

fn cegis_make_cand(name: const u8[:], text: const u8[:], doc_id: u32 = 0) -> LemmaCand {
    var c = LemmaCand { source_doc_id: doc_id, kept: true };
    c.name_len = cegis_copy_fixed(c.name[..], name);
    c.text_len = cegis_copy_fixed(c.text[..], text);
    return c;
}

// Parses `failures[]` from `goose check --verdict=full --format=json` (`src/z3prove.h:8001-8018`).
fn parse_z3_failures_json(raw: const u8[:], out: Z3Failure[>..]&) -> i64 {
    out.clear();
    let p_obj = find_byte(raw, '{');
    if p_obj < 0 { return 0; }
    var r = json::reader(raw[p_obj..]);
    var scratch: u8[>..] = [];
    json::each_member_decoded(r) { key =>
        if key == "failures" {
            json::each_element(r) {
                var f = Z3Failure {};
                json::each_member_decoded(r) { fk =>
                    if fk == "file" {
                        scratch.clear();
                        f.file_len = cegis_copy_fixed(f.file[..], json::read_string(r, scratch));
                    } else if fk == "line" { f.line = json::read_int(r); }
                    else if fk == "col" { f.col = json::read_int(r); }
                    else if fk == "fn" {
                        scratch.clear();
                        f.fn_len = cegis_copy_fixed(f.fn_qname[..], json::read_string(r, scratch));
                    } else if fk == "kind" {
                        scratch.clear();
                        f.kind_len = cegis_copy_fixed(f.kind[..], json::read_string(r, scratch));
                    } else if fk == "clause" {
                        scratch.clear();
                        f.clause_len = cegis_copy_fixed(f.clause[..], json::read_string(r, scratch));
                    } else if fk == "reason_code" {
                        scratch.clear();
                        f.reason_len = cegis_copy_fixed(f.reason_code[..], json::read_string(r, scratch));
                    } else if fk == "repair_hint" {
                        scratch.clear();
                        f.hint_len = cegis_copy_fixed(f.repair_hint[..], json::read_string(r, scratch));
                    } else { json::skip(r); }
                };
                out.push(f);
            };
        } else { json::skip(r); }
    };
    if !json::finish(r) {
        out.clear();
        return 0;
    }
    return out.len;
}

// Parses `goose --tla-prove <file.smt2> --format=json` (`src/tu_z3.cpp:803-835`).
fn parse_tla_prove_json(raw: const u8[:], out: TlaProveDiag&) -> bool {
    out.verdict_pass = false;
    out.proved = 0; out.total = 0; out.unsafe = 0; out.unknown = 0;
    out.init_unsat_core.clear();
    out.cti_count = 0; out.cti_buf.clear(); out.taut_count = 0;
    let p_obj = find_byte(raw, '{');
    if p_obj < 0 { return false; }
    var r = json::reader(raw[p_obj..]);
    var scratch: u8[>..] = [];
    var seen_v = false;
    json::each_member_decoded(r) { key =>
        if key == "verdict" {
            scratch.clear();
            let v = json::read_string(r, scratch);
            out.verdict_pass = v == "PASS";
            seen_v = true;
        } else if key == "proved" { out.proved = json::read_int(r); }
        else if key == "total" { out.total = json::read_int(r); }
        else if key == "unsafe" { out.unsafe = json::read_int(r); }
        else if key == "unknown" { out.unknown = json::read_int(r); }
        else if key == "init_unsat_core" {
            json::each_element(r) { out.init_unsat_core.push(json::read_int(r)); };
        } else if key == "tautologies" {
            json::each_element(r) {
                scratch.clear();
                let _ = json::read_string(r, scratch);
                out.taut_count += 1;
            };
        } else if key == "items" {
            json::each_element(r) {
                var is_cti = false;
                var msg: u8[>..] = [];
                json::each_member_decoded(r) { ik =>
                    if ik == "rule" {
                        scratch.clear();
                        if json::read_string(r, scratch) == "tla/prove/cti" { is_cti = true; }
                    } else if ik == "message" {
                        scratch.clear();
                        msg.clear();
                        msg.append(json::read_string(r, scratch));
                    } else { json::skip(r); }
                };
                if is_cti && msg.len > 0 {
                    if out.cti_buf.len > 0 { out.cti_buf.push('\n'); }
                    out.cti_buf.append(msg[..]);
                    out.cti_count += 1;
                }
            };
        } else { json::skip(r); }
    };
    return seen_v && json::finish(r);
}

pure fn cegis_parse_i64_prefix(s: const u8[:]) -> i64 {
    var v: i64 = 0;
    var i: i64 = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        let d: i64 = s[i] - '0';
        if v > (9223372036854775807 - d) / 10 { return 9223372036854775807; }
        v = v * 10 + d;
        i += 1;
    }
    return v;
}

// Parses `z3-stats: <fn> queries=<d> max_rlimit=<u64>/<u32> (<u32>%) total_rlimit=<u64> [HEADROOM>70%]`.
fn parse_z3_stats_text(raw: const u8[:], out: Z3StatRow[>..]&) -> i64 {
    out.clear();
    var p: i64 = 0;
    while p < raw.len {
        let nl = find_byte(raw[p..], '\n');
        let e = if nl >= 0 { p + nl } else { raw.len };
        let line = trim(raw[p..e]);
        p = if nl >= 0 { e + 1 } else { raw.len };
        if !starts_with(line, "z3-stats: ") { continue; }
        let rest = trim(line[10..]);
        let sp = find_byte(rest, ' ');
        if sp <= 0 { continue; }
        var row = Z3StatRow {};
        row.fn_len = cegis_copy_fixed(row.fn_name[..], rest[..sp]);
        let qpos = find_bytes(rest, "queries=");
        if qpos >= 0 { row.queries = cegis_parse_i64_prefix(rest[qpos + 8..]); }
        let mpos = find_bytes(rest, "max_rlimit=");
        if mpos >= 0 {
            let ms = rest[mpos + 11..];
            row.max_rlimit = cegis_parse_i64_prefix(ms);
            let sl = find_byte(ms, '/');
            if sl >= 0 { row.rlimit_cap = cegis_parse_i64_prefix(ms[sl + 1..]); }
        }
        let ppos = find_byte(rest, '(');
        if ppos >= 0 { row.pct = cegis_parse_i64_prefix(rest[ppos + 1..]); }
        let tpos = find_bytes(rest, "total_rlimit=");
        if tpos >= 0 { row.total_rlimit = cegis_parse_i64_prefix(rest[tpos + 13..]); }
        row.headroom_warn = find_bytes(rest, "HEADROOM>70%") >= 0;
        out.push(row);
    }
    return out.len;
}

// Retrieves candidate Z3 lemmas strictly from `TENANT_Z3_LEMMA = 3` in `PatternRag` (0 cross-tenant leak!).
fn cegis_retrieve_lemmas(rag: const PatternRag&, s_idx: const gfork_search::SearchIndex&,
                         s_lex: const gfork_search::LexicalIndex&,
                         target_shield: u32, query_ctx: const u8[:],
                         out_cands: LemmaCand[>..]&) -> i64 {
    var hits: gfork_search::SearchHit[>..] = [];
    let ok = rag_query_top3(rag, s_idx, s_lex, TENANT_Z3_LEMMA, target_shield,
                            prof::BottleneckClass.Compute, false, query_ctx, hits);
    if !ok { return 0; }
    var added: i64 = 0;
    for h in hits {
        for m in rag.metas {
            if m.doc_id == h.doc_id && m.tenant_id == TENANT_Z3_LEMMA {
                let txt = rag_str(rag, m.after_off, m.after_len);
                if txt.len > 0 {
                    out_cands.push(cegis_make_cand(rag_str(rag, m.name_off, m.name_len), txt, m.doc_id));
                    added += 1;
                }
                break;
            }
        }
    }
    return added;
}

// Monotonic Houdini greatest-fixpoint filter: repeatedly invokes `RefuteFn(cands, refuted_out)` and drops
// every refuted candidate until either ALL remaining candidates hold simultaneously (fixpoint -> `0%` soundness
// trust!) or the candidate set empties. Returns `(surviving_count, rounds)`.
fn cegis_houdini_filter<RefuteFn: fn(const LemmaCand[:], bool[:]) -> bool>(
    cands: LemmaCand[>..]&, max_rounds: i64 = 16,
) -> i64, i64 {
    let n = cands.len;
    if n == 0 { return 0, 0; }
    var refuted: bool[>..] = [];
    refuted.resize(n, false);
    var rounds: i64 = 0;
    var proved = false;
    while rounds < max_rounds {
        rounds += 1;
        for i in 0..n { refuted[i] = false; }
        let all_proved = RefuteFn(cands[..], refuted[..]);
        var dropped: i64 = 0;
        for i in 0..n {
            if cands[i].kept && refuted[i] {
                cands[i].kept = false;
                dropped += 1;
            }
        }
        if all_proved && dropped == 0 { proved = true; break; }
        if dropped == 0 { break; }
    }
    if !proved {
        for i in 0..n { cands[i].kept = false; }
        return 0, rounds;
    }
    var kept_cnt: i64 = 0;
    for c in cands { if c.kept { kept_cnt += 1; } }
    return kept_cnt, rounds;
}
