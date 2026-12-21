// Phase 35 / Stage 35B Track 2: Loop-Free `#query`, Relational `egraph` Planner,
// Static `(table_mask, field_mask, key_bloom_64)` Read-Sets & Auto-Reactive `db.subscribe`
// (`stdlib/gfork_query.goose`).
//
//   - Enforces Acadia/Stardust-style LOOP-FREE & RECURSION-FREE `#query` functions at `#check #run`
//     via 3-color DFS over `decl_body_nodes()` (`BODY_LOOP` covering `while`/`for`/`loop`,
//     `BODY_CALL` catching unspecialized & indirect calls) + `decl_call_edges()` + `DECL_RECURSIVE`:
//     rejects direct loops, transitive loops, indirect calls, self-recursion, AND mutual recursion!
//   - Reuses `stdlib/egraph.goose` relational ops (`OP_SCAN`, `OP_FILTER`, `OP_INDEX_PROBE`,
//     `OP_ZONE_SKIP`, `OP_JOIN`, `OP_AGG`) + `CostModel` (`extract_best_with`) at compile time.
//   - Statically derives exact `(table_mask, field_mask, key_bloom_64, shared_view_safe)` read-sets
//     (0% runtime read-set tracking!) and auto-generates `<Q>_subscribe`, `<Q>_poll`, `<Q>_as_of`.
namespace gfork_query;

import std, comptime, app, egraph, sim, gfork_core, vsimd;

// ============================================================================
// 1. Static Read-Set Descriptor & Auto-Reactive `QuerySub` Runtime
// ============================================================================

struct QueryReadSet {
    table_mask:       u64  = 0,
    field_mask:       u64  = 0,
    key_bloom_64:     u64  = 0,
    key_filter:       u64  = 0,
    primary_tid:      u8   = 0,
    shared_view_safe: bool = false,
    plan_op:          u8   = egraph::OP_SCAN,
    plan_cost:        i64  = 0,
}

enum PollStatus {
    NoChange,
    Dirty,
    NeedResync,
}

struct QuerySub {
    read_set: QueryReadSet        = QueryReadSet {},
    sub:      gfork_core::SubRing = gfork_core::sub_new(64),
    last_lsn: u64                 = 0,
}

// Deterministic 64-bit name/key hash -> 1-bit mask in 0..63 (used both at comptime and runtime).
pure fn name_bit_hash(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        h ^= b;
        h *= 1099511628211;
    }
    return (1 as u64) << (h & 63);
}

// Creates a reactive subscription pre-wired with the `#query`'s compile-time read-set (0% runtime tracking!).
// For multi-table read-sets (`popcount(table_mask) > 1`), `key_filter` stays `0` so writes to
// secondary joined tables are never suppressed by primary-table key hashing.
fn subscribe(rs: QueryReadSet, cap: i64 = 64, key_hint: const u8[:] = "") -> QuerySub {
    let single_tbl = popcount(rs.table_mask) == 1;
    let kf: u64 = if !single_tbl {
        0
    } else if key_hint.len > 0 {
        gfork_core::key_hash64(rs.primary_tid, key_hint)
    } else {
        rs.key_filter
    };
    return QuerySub {
        read_set: rs,
        sub:      gfork_core::sub_new(cap, rs.table_mask, kf),
        last_lsn: 0,
    };
}

// Polls `core` WAL notices against the statically derived `(table_mask, key_filter)` via `watch_from`.
// Advances `qsub.last_lsn` to `core.bounds.tail` on non-`NeedResync` polls so unrelated-table writes
// never trigger spurious `NeedResync` after WAL rotation.
fn poll(core: const gfork_core::GforkCore&, qsub: QuerySub&, out_lsn: u64&) -> PollStatus {
    var notices: gfork_core::CommitNotice[>..] = [];
    let st = gfork_core::watch_from(core, qsub.sub, qsub.last_lsn, 0, notices);
    if st == gfork_core::WatchStatus.NeedResync {
        out_lsn = qsub.last_lsn;
        return PollStatus.NeedResync;
    }
    var max_lsn = qsub.last_lsn;
    for n in notices {
        if n.lsn > max_lsn { max_lsn = n.lsn; }
    }
    if core.bounds.tail > max_lsn { max_lsn = core.bounds.tail; }
    qsub.last_lsn = max_lsn;
    out_lsn = max_lsn;
    return if notices.len > 0 { PollStatus.Dirty } else { PollStatus.NoChange };
}

fn resync(qsub: QuerySub&, synced_lsn: u64) {
    gfork_core::sub_reset_after_resync(qsub.sub, synced_lsn);
    qsub.last_lsn = synced_lsn;
}

// Unpinned temporal query helper sharing the same `snap_as_of(lsn)` engine (0 MVCC pin tax).
fn as_of<D>(core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
            lsn: u64, out: gfork_core::TempSnap&) -> bool {
    return gfork_core::snap_as_of(core, dev, s, lsn, out);
}

// Declarative loop-free Eve/Datalog-style relational join operator over pre-indexed columns:
// callers inside loop-free `#query` fns invoke this bounded O(L + R) separate-chaining hash join
// rather than writing nested loops!
struct JoinPair {
    left_row:  i64 = 0,
    right_row: i64 = 0,
}

const MAX_JOIN_BUILD_ROWS: i64 = 268435456; // 1 << 28

fn rel_equi_join_i64(left_keys: const i64[:], left_alive: const u8[:],
                     right_keys: const i64[:], right_alive: const u8[:],
                     out_pairs: JoinPair[>..]&) -> i64 {
    out_pairs.clear();
    let nl = if left_keys.len < left_alive.len { left_keys.len } else { left_alive.len };
    let nr = if right_keys.len < right_alive.len { right_keys.len } else { right_alive.len };
    if nl == 0 || nr == 0 { return 0; }
    assert(nr <= MAX_JOIN_BUILD_ROWS);
    // Separate-chaining hash index over `right_keys` (power-of-two capacity, O(L + R) expected).
    var cap: i64 = 16;
    while cap < nr * 2 { cap <<= 1; }
    let mask = cap - 1;
    var heads: i64[>..] = [];
    var nexts: i64[>..] = [];
    heads.resize(cap, -1);
    nexts.resize(nr, -1);
    for r in 0..nr {
        if right_alive[r] == 0 { continue; }
        let h = (((right_keys[r] as! u64) * 11400714819323198485) >> 32) as i64;
        let b = h & mask;
        nexts[r] = heads[b];
        heads[b] = r;
    }
    for l in 0..nl {
        if left_alive[l] == 0 { continue; }
        let lk = left_keys[l];
        let h = (((lk as! u64) * 11400714819323198485) >> 32) as i64;
        var cur = heads[h & mask];
        while cur >= 0 {
            if right_keys[cur] == lk {
                out_pairs.push(JoinPair { left_row: l, right_row: cur });
            }
            cur = nexts[cur];
        }
    }
    return out_pairs.len;
}

// ============================================================================
// 2. Compile-Time Relational `egraph` Query Planner (Reuses `stdlib/egraph.goose`!)
// ============================================================================

fn plan_query_egraph(n_tables: i64, has_key_eq: bool, has_policy_pred: bool,
                     has_range_pred: bool, use_gpu_model: bool = false,
                     rule_order: const u8[:] = [], proj_field_mask: u64 = 0) -> u8, i64 {
    var eg = egraph::EGraph {};
    let nt = if n_tables < 1 { 1 } else if n_tables > 8 { 8 } else { n_tables };
    var rel = egraph::add_scan(eg, 1);
    for t in 2..nt + 1 {
        let rt = egraph::add_scan(eg, t);
        rel = egraph::add_join(eg, rel, rt, t - 1);
    }
    let single_imm: i64 = if nt == 1 { 1 } else { 0 };
    if has_key_eq {
        let pk = egraph::add_bin(eg, egraph::OP_EQ, egraph::add_var(eg, 1), egraph::add_var(eg, 2));
        rel = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: pk, b: rel, imm: 1 });
    }
    if has_range_pred {
        let rp = egraph::add_bool_var(eg, 3);
        rel = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: rp, b: rel, imm: single_imm });
    }
    if has_policy_pred {
        let pp = egraph::add_bool_var(eg, 4);
        rel = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: pp, b: rel, imm: single_imm });
    }
    if proj_field_mask != 0 {
        rel = egraph::add_project(eg, rel, proj_field_mask as! i64);
    }
    if rule_order.len == 0 {
        let _ = egraph::saturate(eg, 8);
    } else {
        var sc = egraph::BackoffScheduler {};
        egraph::sched_init(sc);
        for _ in 0..8 {
            if egraph::saturate_step_ordered(eg, sc, rule_order) == 0 { break; }
        }
    }
    let cm = if use_gpu_model { egraph::gpu_cost_model() } else { egraph::default_cost_model() };
    let best, cost = egraph::extract_best_with(eg, rel, cm);
    return best.op, cost;
}

// ============================================================================
// 3. Stage-1.5 `#query(...)` Comptime Plugin (`app::Plugin`) + Loop-Free Checker
// ============================================================================

fn p() -> app::Plugin {
    return app::Plugin {
        name:          "gfork_query",
        import_mod:    "gfork_query",
        assemble_call: "gfork_query::emit_queries()",
        check_call:    "gfork_query::check_queries()",
    };
}

pure fn ct_query_bad_key(args: const u8[:]) -> const u8[:] {
    var i: i64 = 0;
    while i < args.len {
        var in_q = false;
        var j = i;
        while j < args.len {
            let c = args[j];
            if c == '"' && (j == 0 || args[j - 1] != '\\') { in_q = !in_q; }
            else if c == ',' && !in_q { break; }
            j += 1;
        }
        let seg = ct_trim(args[i..j]);
        if seg.len > 0 {
            let eq = find_byte(seg, '=');
            if eq <= 0 { return seg; }
            let k = ct_trim(seg[..eq]);
            if k != "tables" && k != "fields" && k != "key_eq" && k != "range" && k != "table_ids" && k != "gpu" {
                return k;
            }
        }
        i = j + 1;
    }
    return args[0..0];
}

fn ct_split_csv(s: const u8[:], out: (const u8[:])[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < s.len {
        var j = i;
        while j < s.len && s[j] != ',' { j += 1; }
        let tok = ct_trim(s[i..j]);
        if tok.len > 0 { out.push(tok); }
        i = j + 1;
    }
}

pure fn ct_has_fn(pool: const u8[:], fns: const DeclFn[:], owner: const u8[:]) -> bool {
    for f in fns {
        if decl_str(pool, f.name) == owner { return true; }
    }
    return false;
}

pure fn ct_parse_bool_flag(s: const u8[:]) -> bool, bool {
    if s == "true" { return true, true; }
    if s == "false" { return false, true; }
    return false, false;
}

fn ct_has_global_in_ns(pool: const u8[:], globs: const DeclGlobal[:], owner: const u8[:], gshort: const u8[:]) -> bool {
    for g in globs {
        let gnm = decl_str(pool, g.name);
        if gnm == gshort || ct_same_ns_match(owner, gnm, gshort) { return true; }
    }
    return false;
}

// Stage-1.5 `assemble`: statically derives `(table_mask, field_mask, key_bloom_64, shared_view_safe)`,
// runs `egraph` relational planning, and emits `<Q>_READ_SET`, `<Q>_subscribe`, `<Q>_poll`, `<Q>_as_of`.
fn emit_queries() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fns = decl_fns();
    let globs = decl_globals();
    let qnotes = decl_notes_by(pool, "query");
    let pnotes = decl_notes_by(pool, "policy");
    let rnotes = decl_notes_by(pool, "record");
    if qnotes.len == 0 { return; }

    var out: u8[>..] = [];
    var seen: (const u8[:])[>..] = [];
    var tbls: (const u8[:])[>..] = [];
    var flds: (const u8[:])[>..] = [];
    var tids: (const u8[:])[>..] = [];

    for qn in qnotes {
        let owner = decl_str(pool, qn.owner);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_has_fn(pool, fns[..], owner) { continue; }
        let qname = ct_short_name(owner);
        if !ct_is_valid_ident(qname) { continue; }
        var dup = false;
        for s in seen { if s == qname { dup = true; break; } }
        if dup { continue; }

        let args = decl_str(pool, qn.args);
        if ct_query_bad_key(args).len > 0 { continue; }
        let tbl_csv, has_tbls = ct_note_arg(args, "tables");
        let fld_csv, _ = ct_note_arg(args, "fields");
        let tid_csv, has_tids = ct_note_arg(args, "table_ids");
        let keq_s, has_keq = ct_note_arg(args, "key_eq");
        let rng_s, has_rng = ct_note_arg(args, "range");
        let gpu_s, has_gpu = ct_note_arg(args, "gpu");
        if !has_tbls || tbl_csv.len == 0 { continue; }

        ct_split_csv(tbl_csv, tbls);
        if tbls.len == 0 { continue; }
        var all_ok = true;
        for t in tbls {
            if !ct_is_valid_ident(t) || !ct_has_struct_in_ns(pool, sts[..], owner, t) { all_ok = false; break; }
        }
        if !all_ok { continue; }

        var rng_b = false;
        if has_rng {
            let rv, rok = ct_parse_bool_flag(rng_s);
            if !rok { continue; }
            rng_b = rv;
        }
        var gpu_b = false;
        if has_gpu {
            let gv, gok = ct_parse_bool_flag(gpu_s);
            if !gok { continue; }
            gpu_b = gv;
        }
        if has_keq && keq_s.len > 0 && tbls.len > 1 { continue; }

        var tmask: u64 = 0;
        var primary_tid: u8 = 0;
        var auto_rec_tids = false;
        if has_tids {
            ct_split_csv(tid_csv, tids);
            if tids.len == 0 || tids.len < tbls.len { continue; }
            var tid_ok = true;
            for ti in 0..tids.len {
                let tid, ok_t = parse_int(tids[ti]);
                if !ok_t || tid < 0 || tid >= 64 { tid_ok = false; break; }
                if ti == 0 { primary_tid = tid as! u8; }
                tmask |= (1 as u64) << (tid as! u64);
            }
            if !tid_ok { continue; }
        } else {
            // Auto-consume Phase 41B's `const <Rec>_TABLE_ID: u8` ONLY when all referenced tables are
            // `#record`s AND `gfork_records::emit_records()` actually emitted `<Rec>_TABLE_ID`!
            auto_rec_tids = true;
            for t in tbls {
                let tid_name = str(t, "_TABLE_ID");
                if !ct_has_note_in_ns(pool, rnotes[..], owner, t) ||
                   !ct_has_global_in_ns(pool, globs[..], owner, tid_name[..]) {
                    auto_rec_tids = false;
                    break;
                }
            }
            if !auto_rec_tids {
                for t in tbls { tmask |= name_bit_hash(t); }
            }
        }
        seen.push(qname);

        ct_split_csv(fld_csv, flds);
        var fmask: u64 = 0;
        for f in flds { fmask |= name_bit_hash(f); }
        let single_tbl = if auto_rec_tids { tbls.len == 1 } else { tbls.len == 1 && popcount(tmask) == 1 };
        let kfilter: u64 = if !auto_rec_tids && single_tbl && has_keq && keq_s.len > 0 {
            gfork_core::key_hash64(primary_tid, keq_s)
        } else { 0 };
        let kbloom: u64 = if kfilter != 0 { (1 as u64) << (kfilter & 63) } else { 0 };

        var any_pol = false;
        var all_pol = true;
        for t in tbls {
            if ct_has_note_in_ns(pool, pnotes[..], owner, t) { any_pol = true; }
            else { all_pol = false; }
        }
        let best_op, best_cost = plan_query_egraph(
            tbls.len, has_keq && keq_s.len > 0, any_pol, rng_b, gpu_b, [], fmask
        );

        emit_line_dir(out, decl_str(pool, qn.file), qn.line);
        format(out, "const ", qname, "_PLAN_OP: u8 = ", best_op, ";\n");
        format(out, "const ", qname, "_PLAN_COST: i64 = ", best_cost, ";\n");
        if all_pol {
            format(out, "const ", qname, "_SHARED_VIEW_SAFE: bool = ");
            for ti in 0..tbls.len {
                if ti > 0 { out.append(" && "); }
                format(out, tbls[ti], "_SHARED_VIEW_SAFE");
            }
            out.append(";\n");
        } else {
            format(out, "const ", qname, "_SHARED_VIEW_SAFE: bool = false;\n");
        }
        if auto_rec_tids {
            format(out, "const ", qname, "_TABLE_MASK: u64 = ");
            for ti in 0..tbls.len {
                if ti > 0 { out.append(" | "); }
                format(out, "((1 as u64) << ", tbls[ti], "_TABLE_ID)");
            }
            out.append(";\n");
            format(out, "const ", qname, "_PRIMARY_TID: u8 = ", tbls[0], "_TABLE_ID;\n");
            if single_tbl && has_keq && keq_s.len > 0 {
                format(out, "const ", qname, "_KEY_FILTER: u64 = gfork_core::key_hash64(", tbls[0], "_TABLE_ID, \"");
                ct_escape_quoted(keq_s, out);
                out.append("\");\n");
                format(out, "const ", qname, "_KEY_BLOOM: u64 = if ", qname, "_KEY_FILTER != 0 { (1 as u64) << (",
                       qname, "_KEY_FILTER & 63) } else { 0 };\n");
            } else {
                format(out, "const ", qname, "_KEY_FILTER: u64 = 0;\n");
                format(out, "const ", qname, "_KEY_BLOOM: u64 = 0;\n");
            }
            format(out, "const ", qname, "_READ_SET: gfork_query::QueryReadSet = gfork_query::QueryReadSet {\n");
            format(out, "    table_mask: ", qname, "_TABLE_MASK, field_mask: ", fmask, ", key_bloom_64: ", qname, "_KEY_BLOOM,\n");
            format(out, "    key_filter: ", qname, "_KEY_FILTER, primary_tid: ", qname, "_PRIMARY_TID,\n");
            format(out, "    shared_view_safe: ", qname, "_SHARED_VIEW_SAFE, plan_op: ", best_op, ", plan_cost: ", best_cost, ",\n};\n");
        } else {
            format(out, "const ", qname, "_READ_SET: gfork_query::QueryReadSet = gfork_query::QueryReadSet {\n");
            format(out, "    table_mask: ", tmask, ", field_mask: ", fmask, ", key_bloom_64: ", kbloom, ",\n");
            format(out, "    key_filter: ", kfilter, ", primary_tid: ", primary_tid, ",\n");
            format(out, "    shared_view_safe: ", qname, "_SHARED_VIEW_SAFE, plan_op: ", best_op, ", plan_cost: ", best_cost, ",\n};\n");
        }
        format(out, "fn ", qname, "_subscribe(cap: i64 = 64, key_hint: const u8[:] = \"\") -> gfork_query::QuerySub {\n");
        format(out, "    return gfork_query::subscribe(", qname, "_READ_SET, cap, key_hint);\n}\n");
        format(out, "fn ", qname, "_poll(core: const gfork_core::GforkCore&, qsub: gfork_query::QuerySub&, out_lsn: u64&) -> gfork_query::PollStatus {\n");
        out.append("    return gfork_query::poll(core, qsub, out_lsn);\n}\n");
        format(out, "fn ", qname, "_as_of<D>(core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&, lsn: u64, out: gfork_core::TempSnap&) -> bool {\n");
        out.append("    return gfork_query::as_of(core, dev, s, lsn, out);\n}\n");
        if gpu_b {
            format(out, "fn ", qname, "_filter_sum_gpu(ctx: const gpu::DeviceContext&, gpu_ok: bool, vals: const u32[:], thresh: u32, cfg: gpu_hybrid::HybridConfig = gpu_hybrid::HybridConfig {}) -> u64, u64 {\n");
            out.append("    let r = gpu_hybrid::filter_sum_u32(ctx, gpu_ok, vals, thresh, cfg);\n");
            out.append("    return r.sum, r.hits;\n}\n");
        }
        emit_line_reset(out);
    }
    if out.len > 0 { emit(out); }
}

// Explicit allowlist of bounded O(1)/O(N) stdlib relational, index, and view primitives
// callable from loop-free `#query` functions (NEVER a blanket stdlib bypass!).
pure fn ct_is_allowed_query_primitive(qname: const u8[:]) -> bool {
    return qname == "gfork_query::rel_equi_join_i64" ||
           qname == "gfork_query::fma_score_f32_simd" ||
           qname == "gfork_query::subscribe" ||
           qname == "gfork_query::poll" ||
           qname == "gfork_query::as_of" ||
           qname == "gfork_records::i64_idx_get" ||
           qname == "gfork_records::str_idx_get" ||
           qname == "gfork_records::arena_view" ||
           qname == "gfork_records::junc_has" ||
           qname == "gfork_records::junc_count" ||
           qname == "gfork_views::group_get_count" ||
           qname == "gfork_views::group_get_sum" ||
           qname == "min" || qname == "max" || qname == "abs" || qname == "len";
}

pure fn ct_resolve_fn_by_target(pool: const u8[:], fns: const DeclFn[:], caller_qname: const u8[:],
                                target: const u8[:]) -> i64 {
    for i in 0..fns.len {
        let fnm = decl_str(pool, fns[i].name);
        if fnm == target || ct_same_ns_match(caller_qname, fnm, target) { return i; }
    }
    return -1;
}

// Stage 2 (`#check #run`): enforces LOOP-FREE + RECURSION-FREE `#query` functions via iterative
// 3-color DFS (`0=unvisited, 1=visiting, 2=done`) over BOTH `decl_call_edges()` AND `BODY_CALL`
// (catching unspecialized uncalled `#query` callees, indirect calls, and mutual recursion A -> B -> A!).
fn check_queries() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fns = decl_fns();
    let qnotes = decl_notes_by(pool, "query");
    if qnotes.len == 0 { return; }

    let nodes = decl_body_nodes();
    let edges = decl_call_edges();
    let facc = decl_field_accesses();
    let nf = fns.len;
    var has_loop: u8[>..] = [];
    has_loop.resize(nf, 0);
    for bn in nodes {
        if bn.fn_ >= 0 && bn.fn_ < nf && bn.kind == BODY_LOOP {
            has_loop[bn.fn_] = 1;
        }
    }

    var seen: (const u8[:])[>..] = [];
    var tbls: (const u8[:])[>..] = [];
    var tids: (const u8[:])[>..] = [];

    for qn in qnotes {
        let owner = decl_str(pool, qn.owner);
        let file = decl_str(pool, qn.file);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_has_fn(pool, fns[..], owner) {
            check_error(file, qn.line, "gfork_query: #query must annotate a function");
            continue;
        }
        let qname = ct_short_name(owner);
        var dup = false;
        for s in seen { if s == qname { dup = true; break; } }
        if dup {
            check_error(file, qn.line, str("gfork_query: duplicate #query on `", qname, "`")[..]);
            continue;
        }
        seen.push(qname);

        let args = decl_str(pool, qn.args);
        let bad_k = ct_query_bad_key(args);
        if bad_k.len > 0 {
            check_error(file, qn.line, str("gfork_query: unknown #query key `", bad_k, "` (fail-closed)")[..]);
            continue;
        }
        let tbl_csv, has_tbls = ct_note_arg(args, "tables");
        let tid_csv, has_tids = ct_note_arg(args, "table_ids");
        let keq_s, has_keq = ct_note_arg(args, "key_eq");
        let rng_s, has_rng = ct_note_arg(args, "range");
        let gpu_s, has_gpu = ct_note_arg(args, "gpu");
        if !has_tbls || tbl_csv.len == 0 {
            check_error(file, qn.line, str("gfork_query: #query `", qname, "` requires `tables = \"...\"`")[..]);
            continue;
        }
        ct_split_csv(tbl_csv, tbls);
        if tbls.len == 0 {
            check_error(file, qn.line, str("gfork_query: #query `", qname, "` has empty `tables` list")[..]);
            continue;
        }
        var arg_bad = false;
        for t in tbls {
            if !ct_is_valid_ident(t) || !ct_has_struct_in_ns(pool, sts[..], owner, t) {
                check_error(file, qn.line, str("gfork_query: #query `", qname, "` references unknown table `", t, "`")[..]);
                arg_bad = true;
            }
        }
        if has_rng {
            let _, rok = ct_parse_bool_flag(rng_s);
            if !rok {
                check_error(file, qn.line, str("gfork_query: #query `", qname, "` `range` must be \"true\" or \"false\"")[..]);
                arg_bad = true;
            }
        }
        if has_gpu {
            let _, gok = ct_parse_bool_flag(gpu_s);
            if !gok {
                check_error(file, qn.line, str("gfork_query: #query `", qname, "` `gpu` must be \"true\" or \"false\"")[..]);
                arg_bad = true;
            }
        }
        if has_keq && keq_s.len > 0 && tbls.len > 1 {
            check_error(file, qn.line, str("gfork_query: #query `", qname, "` cannot use single-key `key_eq` across multiple tables")[..]);
            arg_bad = true;
        }
        if has_tids {
            ct_split_csv(tid_csv, tids);
            if tids.len == 0 || tids.len < tbls.len {
                check_error(file, qn.line, str("gfork_query: #query `", qname, "` `table_ids` count must be >= `tables` count")[..]);
                arg_bad = true;
            } else {
                for ts in tids {
                    let tid, ok_t = parse_int(ts);
                    if !ok_t || tid < 0 || tid >= 64 {
                        check_error(file, qn.line, str("gfork_query: #query `", qname, "` invalid table_id `", ts, "` (must be 0..63)")[..]);
                        arg_bad = true;
                    }
                }
            }
        }
        if arg_bad { continue; }

        // Check every overload matching `owner` via iterative 3-color DFS + Stage-2 `DT_FIELD_ACCESS` count!
        var any_err = false;
        var field_reads: i64 = 0;
        for root_fn in 0..nf {
            if decl_str(pool, fns[root_fn].name) != owner { continue; }
            var color: u8[>..] = []; // 0 = unvisited, 1 = on DFS stack, 2 = finished
            color.resize(nf, 0);
            var st_fn:  i64[>..] = [root_fn];
            var st_out: i64[>..] = [0]; // 0 = enter, 1 = exit
            var adj:    i64[>..] = [];
            while st_fn.len > 0 {
                let top = st_fn.len - 1;
                let cur = st_fn[top];
                let phase = st_out[top];
                st_fn.pop();
                st_out.pop();
                if phase == 1 {
                    color[cur] = 2;
                    continue;
                }
                if color[cur] == 2 { continue; }
                let cname = decl_str(pool, fns[cur].name);
                if cur != root_fn && ct_is_allowed_query_primitive(cname) {
                    color[cur] = 2;
                    continue;
                }
                color[cur] = 1;
                for fa in facc {
                    if fa.fn_ == cur && (fa.access & FIELD_READ) != 0 { field_reads += 1; }
                }
                st_fn.push(cur);
                st_out.push(1);

                if (fns[cur].flags & DECL_RECURSIVE) != 0 {
                    any_err = true;
                    check_error(file, qn.line, str("gfork_query: #query `", qname, "` must be loop-free & recursion-free (found recursive fn `", cname, "`)")[..]);
                }
                if has_loop[cur] != 0 {
                    any_err = true;
                    check_error(file, qn.line, str("gfork_query: #query `", qname, "` must be loop-free to prevent 1+N traps (found loop in `", cname, "`)")[..]);
                }

                // Collect callees from both `decl_call_edges` (specialized) AND `BODY_CALL` (unspecialized/indirect)!
                adj.clear();
                for e in edges {
                    if e.caller == cur && e.callee >= 0 && e.callee < nf {
                        adj.push(e.callee);
                    }
                }
                for bn in nodes {
                    if bn.fn_ != cur || bn.kind != BODY_CALL { continue; }
                    let tgt = decl_str(pool, bn.target);
                    // shortcut: expression/field indirect calls emit empty target (caught here); named local/param
                    // fn-pointer calls emit their local name in `src/comptime.h:501` and are resolved in Stage 36B `effects<F>()`.
                    if tgt.len == 0 {
                        any_err = true;
                        check_error(file, qn.line, str("gfork_query: #query `", qname, "` forbids indirect calls in `", cname, "` (fail-closed)")[..]);
                        continue;
                    }
                    if ct_is_allowed_query_primitive(tgt) { continue; }
                    let ridx = ct_resolve_fn_by_target(pool, fns[..], cname, tgt);
                    if ridx >= 0 {
                        var seen_adj = false;
                        for a_id in adj { if a_id == ridx { seen_adj = true; break; } }
                        if !seen_adj { adj.push(ridx); }
                    }
                }

                for callee in adj {
                    if color[callee] == 1 {
                        any_err = true;
                        let tname = decl_str(pool, fns[callee].name);
                        check_error(file, qn.line, str("gfork_query: #query `", qname, "` must be recursion-free (call cycle involving `", tname, "`)")[..]);
                    } else if color[callee] == 0 {
                        st_fn.push(callee);
                        st_out.push(0);
                    }
                }
            }
        }
        if !any_err {
            ct_badge_sym(owner, str("@query(loop-free, tables=", tbl_csv, ", reads=", field_reads, ")")[..]);
        }
    }
}

// Stage 38B: Loop-free allowlisted 8-wide SIMD fused multiply-add scoring primitive (`a * b + c`)
// using `vsimd::fma_f32x8` (AVX2 FMA / NEON / WASM v128) + scalar tail for `#query` pipelines.
fn fma_score_f32_simd(a: const f32[:], b: const f32[:], c: const f32[:], out: f32[:]) {
    var n = a.len;
    if b.len < n { n = b.len; }
    if c.len < n { n = c.len; }
    if out.len < n { n = out.len; }
    var i: i64 = 0;
    while i + 8 <= n {
        let va = vsimd::f32x8 { v: [a[i], a[i + 1], a[i + 2], a[i + 3], a[i + 4], a[i + 5], a[i + 6], a[i + 7]] };
        let vb = vsimd::f32x8 { v: [b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]] };
        let vc = vsimd::f32x8 { v: [c[i], c[i + 1], c[i + 2], c[i + 3], c[i + 4], c[i + 5], c[i + 6], c[i + 7]] };
        let vr = vsimd::fma_f32x8(va, vb, vc);
        for k in 0..8 { out[i + k] = vr.v[k]; }
        i += 8;
    }
    while i < n {
        out[i] = a[i] * b[i] + c[i];
        i += 1;
    }
}
