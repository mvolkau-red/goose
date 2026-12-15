// Phase 35 / Stage 35B Track 2: Closed-Algebra DBSP-Lite Incremental `#view` (`stdlib/gfork_views.goose`).
//   - Strictly scoped to the closed Abelian group `(Z, +, 0, -)` combinator set:
//       * `Count`       (row multiplicity delta: +1 / -1)
//       * `Sum`         (field value delta: +v / -v)
//       * `GroupCount`  (per-key multiplicity delta, pruning 0-count/0-sum keys on retraction)
//       * `GroupSum`    (per-key value delta + multiplicity, pruning 0-count/0-sum keys on retraction)
//   - Non-Abelian semilattices (`Min` / `Max` / `Median` / `Percentile`) are REJECTED fail-closed
//     at compile time (`#check #run`), preventing Z3 `unknown` traps and unbounded multiset state!
//   - Z3 proves all Abelian group laws (identity, exact retraction inverse, commutativity,
//     associativity, and incremental update linearity) ONCE by construction.
//   - Stage-1.5 `app::Plugin` (`gfork_views::p()`) emits `<View>State`, O(1) `on_insert` /
//     `on_delete` / `on_update` / `get` / `rebuild`, inheriting `#policy` & `SHARED_VIEW_SAFE`.
namespace gfork_views;

import std, comptime, app, dictionary, gfork_columns;

// ============================================================================
// 1. Z3-Verified Closed Abelian Group `(Z, +, 0, -)` Core Laws (Proved ONCE!)
// ============================================================================

const VIEW_OP_COUNT:       i64 = 1;
const VIEW_OP_SUM:         i64 = 2;
const VIEW_OP_GROUP_COUNT: i64 = 3;
const VIEW_OP_GROUP_SUM:   i64 = 4;

// Bounded i64 range prevents signed overflow (and `-I64_MIN`) while keeping Z3 proofs instant.
const DBSP_LIM: i64 = 4611686018427387903; // (I64_MAX / 2)

// Z3 Proof #1: Identity (`acc + 0 == acc`).
pure fn __z3_dbsp_identity(acc: i64) -> bool
    requires acc >= -DBSP_LIM && acc <= DBSP_LIM
    ensures result == true
{
    return (acc + 0) == acc;
}

// Z3 Proof #2: Exact delete retraction inverse (`(acc + v) + (-v) == acc`).
pure fn __z3_dbsp_retract_inverse(acc: i64, v: i64) -> bool
    requires acc >= -(DBSP_LIM / 2) && acc <= (DBSP_LIM / 2) &&
             v >= -(DBSP_LIM / 2) && v <= (DBSP_LIM / 2)
    ensures result == true
{
    return ((acc + v) + (-v)) == acc;
}

// Z3 Proof #3: Commutativity (`a + b == b + a` — delta batch order independence).
pure fn __z3_dbsp_commutativity(a: i64, b: i64) -> bool
    requires a >= -DBSP_LIM && a <= DBSP_LIM && b >= -DBSP_LIM && b <= DBSP_LIM
    ensures result == true
{
    return (a + b) == (b + a);
}

// Z3 Proof #4: Associativity (`(a + b) + c == a + (b + c)` — batch partitioning invariance).
pure fn __z3_dbsp_associativity(a: i64, b: i64, c: i64) -> bool
    requires a >= -(DBSP_LIM / 4) && a <= (DBSP_LIM / 4) &&
             b >= -(DBSP_LIM / 4) && b <= (DBSP_LIM / 4) &&
             c >= -(DBSP_LIM / 4) && c <= (DBSP_LIM / 4)
    ensures result == true
{
    return ((a + b) + c) == (a + (b + c));
}

// Z3 Proof #5: Incremental update linearity (`acc + (new_v - old_v) == (acc - old_v) + new_v`).
pure fn __z3_dbsp_update_linearity(acc: i64, old_v: i64, new_v: i64) -> bool
    requires acc >= -(DBSP_LIM / 4) && acc <= (DBSP_LIM / 4) &&
             old_v >= -(DBSP_LIM / 4) && old_v <= (DBSP_LIM / 4) &&
             new_v >= -(DBSP_LIM / 4) && new_v <= (DBSP_LIM / 4)
    ensures result == true
{
    return (acc + (new_v - old_v)) == ((acc - old_v) + new_v);
}

// ============================================================================
// 2. Runtime O(1) Scalar & Grouped Abelian View States (GforkRecords + GforkColumns)
// ============================================================================

struct ScalarViewState {
    count: i64 = 0,
    total: i64 = 0,
    lsn:   u64 = 0,
}

fn scalar_apply_delta(st: ScalarViewState&, d_cnt: i64, d_val: i64, lsn: u64 = 0) {
    st.count += d_cnt;
    st.total += d_val;
    if lsn > st.lsn { st.lsn = lsn; }
}

fn scalar_reset(st: ScalarViewState&) {
    st.count = 0;
    st.total = 0;
    st.lsn = 0;
}

struct GroupBucket {
    cnt: i64 = 0,
    sum: i64 = 0,
}

// Grouped Abelian view state: single `dictionary<i64, GroupBucket>`, pruning keys when
// `(cnt == 0 && sum == 0)` so incremental state matches full `rebuild` 1:1.
struct GroupViewState {
    live_keys:  i64                         = 0,
    total_rows: i64                         = 0,
    lsn:        u64                         = 0,
    buckets:    dictionary<i64, GroupBucket> = dictionary<i64, GroupBucket> {},
}

fn group_reset(st: GroupViewState&) {
    st.buckets.clear();
    st.live_keys = 0;
    st.total_rows = 0;
    st.lsn = 0;
}

fn group_apply_delta(st: GroupViewState&, key: i64, d_cnt: i64, d_val: i64, lsn: u64 = 0) {
    let cur = st.buckets.get(key);
    let old_c: i64 = if cur != null { cur.cnt } else { 0 };
    let old_s: i64 = if cur != null { cur.sum } else { 0 };
    let new_c = old_c + d_cnt;
    let new_s = old_s + d_val;
    st.total_rows += d_cnt;
    if new_c == 0 && new_s == 0 {
        if cur != null {
            let _ = st.buckets.remove(key);
            if st.live_keys > 0 { st.live_keys -= 1; }
        }
    } else {
        if cur == null { st.live_keys += 1; }
        let _ = st.buckets.insert(key, GroupBucket { cnt: new_c, sum: new_s });
    }
    if lsn > st.lsn { st.lsn = lsn; }
}

fn group_get_count(st: const GroupViewState&, key: i64) -> i64 {
    let v = st.buckets.get(key);
    return if v != null { v.cnt } else { 0 };
}

fn group_get_sum(st: const GroupViewState&, key: i64) -> i64 {
    let v = st.buckets.get(key);
    return if v != null { v.sum } else { 0 };
}

pure fn col_chunk_bounds_ok(tbl: const gfork_columns::Table&, c: const gfork_columns::ChunkMeta&, n: i64) -> bool {
    if c.len != n || c.off < 0 || c.codec != gfork_columns::Codec.Plain { return false; }
    if c.valid_off >= 0 && n > 0 && c.valid_off + ((n + 63) >> 6) > tbl.valid_words.len { return false; }
    if c.col_type == gfork_columns::ColType.I64 { return c.off <= tbl.i64s.len && n <= tbl.i64s.len - c.off; }
    if c.col_type == gfork_columns::ColType.U32 { return c.off <= tbl.u32s.len && n <= tbl.u32s.len - c.off; }
    if c.col_type == gfork_columns::ColType.I32 { return c.off <= tbl.i32s.len && n <= tbl.i32s.len - c.off; }
    return false;
}

// Columnar DBSP delta helper: incrementally folds a `GforkColumns` row-group (`weight = +1` insert /
// `-1` retract) into `GroupViewState`, validating types/bounds upfront and skipping SQL NULL rows!
fn col_group_apply_rg(st: GroupViewState&, tbl: const gfork_columns::Table&,
                      rg_idx: i64, grp_col: i64, val_col: i64, weight: i64 = 1, lsn: u64 = 0) -> bool {
    if rg_idx < 0 || rg_idx >= tbl.rg_rows.len { return false; }
    let ncols = tbl.schema.len;
    if ncols <= 0 || grp_col < 0 || grp_col >= ncols || val_col < 0 || val_col >= ncols { return false; }
    if (rg_idx + 1) * ncols > tbl.chunks.len { return false; }
    let gc = tbl.chunks[rg_idx * ncols + grp_col];
    let vc = tbl.chunks[rg_idx * ncols + val_col];
    let n = tbl.rg_rows[rg_idx];
    if n < 0 || !col_chunk_bounds_ok(tbl, gc, n) || !col_chunk_bounds_ok(tbl, vc, n) { return false; }
    for r in 0..n {
        if !gfork_columns::chunk_is_valid(tbl, gc, r) || !gfork_columns::chunk_is_valid(tbl, vc, r) {
            continue;
        }
        let gk: i64 = if gc.col_type == gfork_columns::ColType.I64 { tbl.i64s[gc.off + r] }
                      else if gc.col_type == gfork_columns::ColType.U32 { tbl.u32s[gc.off + r] }
                      else { tbl.i32s[gc.off + r] };
        let fv: i64 = if vc.col_type == gfork_columns::ColType.I64 { tbl.i64s[vc.off + r] }
                      else if vc.col_type == gfork_columns::ColType.U32 { tbl.u32s[vc.off + r] }
                      else { tbl.i32s[vc.off + r] };
        group_apply_delta(st, gk, weight, fv * weight, lsn);
    }
    return true;
}

// ============================================================================
// 3. Stage-1.5 `#view(...)` Comptime Codegen & Fail-Closed `#check #run` Plugin
// ============================================================================

fn p() -> app::Plugin {
    return app::Plugin {
        name:          "gfork_views",
        import_mod:    "gfork_views",
        assemble_call: "gfork_views::emit_views()",
        check_call:    "gfork_views::check_views()",
    };
}

pure fn ct_view_bad_key(args: const u8[:]) -> const u8[:] {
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
            if k != "table" && k != "op" && k != "field" && k != "group_by" { return k; }
        }
        i = j + 1;
    }
    return args[0..0];
}

pure fn ct_parse_view_op(s: const u8[:]) -> i64 {
    if s == "count" { return VIEW_OP_COUNT; }
    if s == "sum" { return VIEW_OP_SUM; }
    if s == "group_count" { return VIEW_OP_GROUP_COUNT; }
    if s == "group_sum" { return VIEW_OP_GROUP_SUM; }
    return -1;
}

pure fn ct_is_non_abelian_op(s: const u8[:]) -> bool {
    return s == "min" || s == "max" || s == "median" || s == "percentile";
}

pure fn ct_is_i64_compat_ty(ty: const u8[:]) -> bool {
    return ty == "i64" || ty == "i32" || ty == "i16" || ty == "i8" ||
           ty == "u32" || ty == "u16" || ty == "u8";
}

pure fn ct_has_int_field(pool: const u8[:], fds: const DeclField[:], owner: const u8[:],
                         tbl: const u8[:], fld: const u8[:]) -> bool {
    for f in fds {
        if ct_same_ns_match(owner, decl_str(pool, f.owner), tbl) && decl_str(pool, f.name) == fld {
            return ct_is_i64_compat_ty(decl_str(pool, f.ty));
        }
    }
    return false;
}

pure fn ct_pk_field(pool: const u8[:], pks: const DeclNote[:], owner: const u8[:], tbl: const u8[:]) -> const u8[:] {
    for pk in pks {
        let own = decl_str(pool, pk.owner);
        let dot = find_byte(own, '.');
        if dot <= 0 || dot + 1 >= own.len { continue; }
        if ct_same_ns_match(owner, own[..dot], tbl) { return own[dot + 1..]; }
    }
    return pool[0..0];
}

// Stage-1.5 `assemble`: emits `<View>State`, O(1) incremental `on_insert`/`on_delete`/`on_update`,
// `get`/`get_count`, full `rebuild` (for parity), and `#policy` inheritance (`SHARED_VIEW_SAFE` + `can_read`).
fn emit_views() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let vnotes = decl_notes_by(pool, "view");
    let rnotes = decl_notes_by(pool, "record");
    let pnotes = decl_notes_by(pool, "policy");
    let pk_notes = decl_notes_by(pool, "pk");
    if vnotes.len == 0 { return; }

    var out: u8[>..] = [];
    var seen: (const u8[:])[>..] = [];

    for vn in vnotes {
        let owner = decl_str(pool, vn.owner);
        if owner.len == 0 || find_byte(owner, '.') >= 0 { continue; }
        if !ct_has_struct_in_ns(pool, sts[..], owner, owner) { continue; }
        let vname = ct_short_name(owner);
        if !ct_is_valid_ident(vname) { continue; }
        var dup = false;
        for s in seen { if s == vname { dup = true; break; } }
        if dup { continue; }

        let args = decl_str(pool, vn.args);
        if ct_view_bad_key(args).len > 0 { continue; }
        let tbl, has_tbl = ct_note_arg(args, "table");
        let op_s, has_op = ct_note_arg(args, "op");
        let fld, has_fld = ct_note_arg(args, "field");
        let grp, has_grp = ct_note_arg(args, "group_by");
        if !has_tbl || !has_op || !ct_is_valid_ident(tbl) { continue; }
        let op = ct_parse_view_op(op_s);
        if op < 0 { continue; }
        if !ct_has_struct_in_ns(pool, sts[..], owner, tbl) || !ct_has_note_in_ns(pool, rnotes[..], owner, tbl) {
            continue;
        }
        let need_fld = op == VIEW_OP_SUM || op == VIEW_OP_GROUP_SUM;
        let need_grp = op == VIEW_OP_GROUP_COUNT || op == VIEW_OP_GROUP_SUM;
        if (need_fld != has_fld) || (need_grp != has_grp) { continue; }
        if need_fld && !ct_has_int_field(pool, fds[..], owner, tbl, fld) { continue; }
        if need_grp && !ct_has_int_field(pool, fds[..], owner, tbl, grp) { continue; }
        seen.push(vname);

        let has_pol = ct_has_note_in_ns(pool, pnotes[..], owner, tbl);
        let pk_fld = ct_pk_field(pool, pk_notes[..], owner, tbl);
        emit_line_dir(out, decl_str(pool, vn.file), vn.line);
        format(out, "const ", vname, "_OP: i64 = ", op, ";\n");
        if has_pol {
            format(out, "const ", vname, "_SHARED_VIEW_SAFE: bool = ", tbl, "_SHARED_VIEW_SAFE;\n");
            format(out, "pure fn ", vname, "_can_read(row_owner: i64, viewer_uid: i64, is_admin: bool) -> bool {\n");
            format(out, "    return ", tbl, "_can_read(row_owner, viewer_uid, is_admin);\n}\n");
        } else {
            format(out, "const ", vname, "_SHARED_VIEW_SAFE: bool = false;\n");
        }

        if op == VIEW_OP_COUNT || op == VIEW_OP_SUM {
            format(out, "struct ", vname, "State { inner: gfork_views::ScalarViewState = gfork_views::ScalarViewState {} }\n");
            if op == VIEW_OP_COUNT {
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 1, 1, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, -1, -1, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 0, 0, lsn); }\n");
                format(out, "pure fn ", vname, "_get(st: const ", vname, "State&) -> i64 { return st.inner.count; }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::scalar_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                out.append("        gfork_views::scalar_apply_delta(st.inner, 1, 1, 0);\n");
                out.append("    }\n}\n");
            } else {
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, val: i64, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 1, val, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, val: i64, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, -1, -val, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, old_val: i64, new_val: i64, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 0, new_val - old_val, lsn); }\n");
                format(out, "pure fn ", vname, "_get(st: const ", vname, "State&) -> i64 { return st.inner.total; }\n");
                format(out, "pure fn ", vname, "_count(st: const ", vname, "State&) -> i64 { return st.inner.count; }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::scalar_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                format(out, "        gfork_views::scalar_apply_delta(st.inner, 1, tbl.hot[r].", fld, ", 0);\n");
                out.append("    }\n}\n");
            }
        } else {
            format(out, "root struct ", vname, "State { inner: gfork_views::GroupViewState = gfork_views::GroupViewState {} }\n");
            if op == VIEW_OP_GROUP_COUNT {
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, key: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, 1, 1, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, key: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, -1, -1, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, old_key: i64, new_key: i64, lsn: u64 = 0) {\n");
                out.append("    if old_key != new_key {\n");
                out.append("        gfork_views::group_apply_delta(st.inner, old_key, -1, -1, lsn);\n");
                out.append("        gfork_views::group_apply_delta(st.inner, new_key, 1, 1, lsn);\n");
                out.append("    } else if lsn > st.inner.lsn {\n");
                out.append("        st.inner.lsn = lsn;\n");
                out.append("    }\n}\n");
                format(out, "fn ", vname, "_get(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_count(st.inner, key); }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::group_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                format(out, "        gfork_views::group_apply_delta(st.inner, tbl.hot[r].", grp, ", 1, 1, 0);\n");
                out.append("    }\n}\n");
            } else {
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, key: i64, val: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, 1, val, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, key: i64, val: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, -1, -val, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, old_key: i64, old_val: i64, new_key: i64, new_val: i64, lsn: u64 = 0) {\n");
                out.append("    if old_key == new_key {\n");
                out.append("        gfork_views::group_apply_delta(st.inner, new_key, 0, new_val - old_val, lsn);\n");
                out.append("    } else {\n");
                out.append("        gfork_views::group_apply_delta(st.inner, old_key, -1, -old_val, lsn);\n");
                out.append("        gfork_views::group_apply_delta(st.inner, new_key, 1, new_val, lsn);\n");
                out.append("    }\n}\n");
                format(out, "fn ", vname, "_get(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_sum(st.inner, key); }\n");
                format(out, "fn ", vname, "_get_count(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_count(st.inner, key); }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::group_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                format(out, "        gfork_views::group_apply_delta(st.inner, tbl.hot[r].", grp, ", 1, tbl.hot[r].", fld, ", 0);\n");
                out.append("    }\n}\n");
            }
        }
        emit_line_reset(out);
    }
    if out.len > 0 { emit(out); }
}

// Stage 2 (`#check #run`): fail-closed validation of `#view` declarations.
// Explicitly rejects non-Abelian `min`/`max`/`median`/`percentile`, non-struct owners,
// non-`#record` target tables, non-integer fields, and spurious keys!
fn check_views() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let vnotes = decl_notes_by(pool, "view");
    let rnotes = decl_notes_by(pool, "record");
    var seen: (const u8[:])[>..] = [];

    for vn in vnotes {
        let owner = decl_str(pool, vn.owner);
        let file = decl_str(pool, vn.file);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_has_struct_in_ns(pool, sts[..], owner, owner) {
            check_error(file, vn.line, "gfork_views: #view must annotate a struct declaration");
            continue;
        }
        let vname = ct_short_name(owner);
        var dup = false;
        for s in seen { if s == vname { dup = true; break; } }
        if dup {
            check_error(file, vn.line, str("gfork_views: duplicate #view on `", vname, "`")[..]);
            continue;
        }
        seen.push(vname);

        let args = decl_str(pool, vn.args);
        let bad_k = ct_view_bad_key(args);
        if bad_k.len > 0 {
            check_error(file, vn.line, str("gfork_views: unknown #view key `", bad_k, "` (fail-closed)")[..]);
            continue;
        }
        let tbl, has_tbl = ct_note_arg(args, "table");
        let op_s, has_op = ct_note_arg(args, "op");
        let fld, has_fld = ct_note_arg(args, "field");
        let grp, has_grp = ct_note_arg(args, "group_by");
        if !has_tbl || !ct_is_valid_ident(tbl) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires valid `table = \"<Record>\"`")[..]);
            continue;
        }
        if !has_op || op_s.len == 0 {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires `op = \"count|sum|group_count|group_sum\"`")[..]);
            continue;
        }
        if ct_is_non_abelian_op(op_s) {
            check_error(file, vn.line, str("gfork_views: #view op `", op_s, "` is non-Abelian and cannot retract deletes in O(1) DBSP-Lite; use count, sum, group_count, or group_sum")[..]);
            continue;
        }
        let op = ct_parse_view_op(op_s);
        if op < 0 {
            check_error(file, vn.line, str("gfork_views: unknown #view op `", op_s, "` (allowed: count, sum, group_count, group_sum)")[..]);
            continue;
        }
        if !ct_has_struct_in_ns(pool, sts[..], owner, tbl) || !ct_has_note_in_ns(pool, rnotes[..], owner, tbl) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` target `", tbl, "` must be a `#record` struct in scope")[..]);
            continue;
        }
        let need_fld = op == VIEW_OP_SUM || op == VIEW_OP_GROUP_SUM;
        let need_grp = op == VIEW_OP_GROUP_COUNT || op == VIEW_OP_GROUP_SUM;
        if !need_fld && has_fld {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` op `", op_s, "` does not accept `field`")[..]);
            continue;
        }
        if !need_grp && has_grp {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` op `", op_s, "` does not accept `group_by`")[..]);
            continue;
        }
        if need_fld && (!has_fld || !ct_has_int_field(pool, fds[..], owner, tbl, fld)) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires integer `field` on `", tbl, "`")[..]);
            continue;
        }
        if need_grp && (!has_grp || !ct_has_int_field(pool, fds[..], owner, tbl, grp)) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires integer `group_by` on `", tbl, "`")[..]);
            continue;
        }
        ct_badge_sym(owner, str("@dbsp(", op_s, " on ", tbl, ")")[..]);
    }
}
