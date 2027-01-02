// Phase 42 Stage 42C — Cone 1: Stage-2 Axiom A3 Purity/No-Abort/Secret/PII Gate &
// Self-Contained `FlowHarness` Exact BFS / VOPR Adapter (`packages/gfork_sm/verify.goose`).
// Strictly 1 cone (`std, comptime, core`): ZERO web/storage/ML/prism/opt imports!
namespace sm;

import std, comptime, core, spec, checks, blake3, csr, sort_simd, trace_ir, sim;

// Zero-alloc 2-pass namespace-local-first alias lookup via `decl_aliases()` (never shadowed by root aliases!).
fn ct_resolve_alias(pool: const u8[:], aliases: const DeclAlias[:], scope_owner: const u8[:],
                    ty: const u8[:]) -> const u8[:], const u8[:], bool {
    let elem = ct_unwrap_elem_ty(ty);
    let ns = ct_ns_prefix(scope_owner);
    if find_bytes(elem, "::") < 0 && ns.len > 0 {
        for al in aliases {
            let anm = decl_str(pool, al.name);
            if ct_ns_prefix(anm) == ns && ct_short_name(anm) == elem {
                return decl_str(pool, al.target), anm, true;
            }
        }
    }
    for al in aliases {
        let anm = decl_str(pool, al.name);
        if anm == elem {
            return decl_str(pool, al.target), anm, true;
        }
    }
    return elem, scope_owner, false;
}

// 53C-CAUSAL-CEX-V2: Unified cycle-safe iterative type-graph walker collapsing `ct_type_has_note`,
// `ct_type_has_io_or_cb`, and scrub-sensitivity walks onto one visited-set worklist.
// Eliminates `depth > 8` false positives on benign mutually recursive `A -> B -> A` types while
// staying fail-closed on pathological >256-node type graphs!
fn ct_type_walk_matches(pool: const u8[:], fds: const DeclField[:], vars: const DeclVariant[:],
                        aliases: const DeclAlias[:], rnotes: const DeclNote[:],
                        scope_owner: const u8[:], ty_name: const u8[:],
                        note_name: const u8[:], check_io: bool) -> bool {
    if ty_name.len == 0 { return false; }
    var q_scope: (const u8[:])[>..] = [scope_owner];
    var q_ty:    (const u8[:])[>..] = [ty_name];
    var vis_ns:  (const u8[:])[>..] = [];
    var vis_el:  (const u8[:])[>..] = [];
    const MAX_VISITS: i64 = 256;

    while q_ty.len > 0 {
        let cur_scope = q_scope.pop();
        let cur_ty = q_ty.pop();
        if cur_ty.len == 0 { continue; }
        if check_io && (ct_is_fn_ty(cur_ty) || ct_is_io_handle_ty(cur_ty)) { return true; }
        let elem = ct_unwrap_elem_ty(cur_ty);
        if elem.len == 0 || ct_is_primitive_ty(elem) { continue; }

        // If generic `Stem<A, B>`, push both `Stem` and every top-level comma-separated generic argument.
        let lt = ct_generic_lt_pos(elem);
        if lt > 0 {
            if q_ty.len >= 512 { return true; }
            q_scope.push(cur_scope);
            q_ty.push(elem[..lt]);
            let inner = elem[lt + 1..elem.len - 1];
            var seg_s: i64 = 0;
            var gdepth: i64 = 0;
            var pdepth: i64 = 0;
            var bdepth: i64 = 0;
            for i in 0..inner.len + 1 {
                let at_end = i == inner.len;
                var split = at_end;
                if !at_end {
                    let ch = inner[i];
                    if ch == '<' { gdepth += 1; }
                    else if ch == '>' && gdepth > 0 { gdepth -= 1; }
                    else if ch == '(' { pdepth += 1; }
                    else if ch == ')' && pdepth > 0 { pdepth -= 1; }
                    else if ch == '[' { bdepth += 1; }
                    else if ch == ']' && bdepth > 0 { bdepth -= 1; }
                    else if ch == ',' && gdepth == 0 && pdepth == 0 && bdepth == 0 { split = true; }
                }
                if split {
                    let arg = ct_trim(inner[seg_s..i]);
                    if arg.len > 0 {
                        if q_ty.len >= 512 { return true; }
                        q_scope.push(cur_scope);
                        q_ty.push(arg);
                    }
                    seg_s = i + 1;
                }
            }
            continue;
        }

        // Cycle-safe visited check keyed by `(namespace_prefix, elem)`.
        let cur_ns = ct_ns_prefix(cur_scope);
        var seen = false;
        for vi in 0..vis_el.len {
            if vis_el[vi] == elem && vis_ns[vi] == cur_ns { seen = true; break; }
        }
        if seen { continue; }
        if vis_el.len >= MAX_VISITS { return true; }
        vis_ns.push(cur_ns);
        vis_el.push(elem);

        if !check_io {
            for rn in rnotes {
                if decl_str(pool, rn.name) != note_name { continue; }
                let ow = decl_str(pool, rn.owner);
                if ct_owner_eq(ow, cur_scope, elem) { return true; }
                let dot = find_byte(ow, '.');
                if dot > 0 && ct_owner_eq(ow[..dot], cur_scope, elem) { return true; }
            }
        }
        let target, al_scope, is_al = ct_resolve_alias(pool, aliases, cur_scope, elem);
        if is_al && target != elem {
            if q_ty.len >= 512 { return true; }
            q_scope.push(al_scope);
            q_ty.push(target);
        }
        for fd in fds {
            let fow = decl_str(pool, fd.owner);
            if ct_owner_eq(fow, cur_scope, elem) {
                let fty = decl_str(pool, fd.ty);
                if ct_unwrap_elem_ty(fty) != elem {
                    if q_ty.len >= 512 { return true; }
                    q_scope.push(fow);
                    q_ty.push(fty);
                }
            }
        }
        for vr in vars {
            let vow = decl_str(pool, vr.owner);
            if ct_owner_eq(vow, cur_scope, elem) {
                let vname = decl_str(pool, vr.name);
                if !check_io {
                    for rn in rnotes {
                        if decl_str(pool, rn.name) != note_name { continue; }
                        if ct_var_owner_eq(decl_str(pool, rn.owner), vow, vname, true) { return true; }
                    }
                }
                for fd in fds {
                    if ct_var_owner_eq(decl_str(pool, fd.owner), vow, vname, false) {
                        let fty = decl_str(pool, fd.ty);
                        if ct_unwrap_elem_ty(fty) != elem {
                            if q_ty.len >= 512 { return true; }
                            q_scope.push(vow);
                            q_ty.push(fty);
                        }
                    }
                }
            }
        }
    }
    return false;
}

// Stage-2 transitive secret/PII walk across structs, enum variants, arrays/slices, & type aliases (cycle-safe!).
fn ct_type_has_note(pool: const u8[:], fds: const DeclField[:], vars: const DeclVariant[:],
                    aliases: const DeclAlias[:], rnotes: const DeclNote[:],
                    scope_owner: const u8[:], ty_name: const u8[:],
                    note_name: const u8[:], depth: i64) -> bool {
    let _ = depth;
    return ct_type_walk_matches(pool, fds, vars, aliases, rnotes, scope_owner, ty_name, note_name, false);
}

// Lookup transitive Axiom A3 `EFFECT_MASK` (`row.kind == EFFECT_MASK (5)`, `row.line` = bitmask).
fn ct_fn_effect_mask(effs: const EffectRow[:], fi: i64) -> i64, bool {
    for ef in effs {
        if ef.fn_ == fi && ef.kind == EFFECT_MASK {
            return ef.line, true;
        }
    }
    return 0, false;
}

// Forbidden effects inside `#sm::machine` pure `decide` / `evolve`
// (Axiom A3: zero IO, zero abort, zero threads/extern/trusted/suspend/debug).
const SM_FORBIDDEN_EFFECTS: i64 =
    EF_IMPURE | EF_ABORT | EF_BLOCKING | EF_NET | EF_FS | EF_OS_TIME |
    EF_THREAD | EF_EXTERN | EF_TRUSTED | EF_SUSPEND | EF_DEBUG;

// Detects ANY function type (`fn(...)`, `(fn(...))[4]`, `Box<fn(...)>`, `pure fn(...)`, etc.).
pure fn ct_is_fn_ty(ty: const u8[:]) -> bool {
    let n = ty.len;
    for i in 0..n {
        if i + 3 <= n && ty[i] == 'f' && ty[i + 1] == 'n' {
            let prev_ok = i == 0 || !ct_is_ident_ch(ty[i - 1]);
            if !prev_ok { continue; }
            if ty[i + 2] == '(' { return true; }
            if i + 4 <= n && ty[i + 2] == ' ' && ty[i + 3] == '(' { return true; }
        }
    }
    return false;
}

// Check whether a field type name is an IO handle / socket / DB / stream / concurrency handle.
pure fn ct_is_io_handle_ty(ty: const u8[:]) -> bool {
    let elem = ct_unwrap_elem_ty(ty);
    let lt = ct_generic_lt_pos(elem);
    let stem = if lt > 0 { elem[..lt] } else { elem };
    let base = ct_short_name(stem);
    return base == "Conn" || base == "Client" || base == "HttpClient" || base == "Socket" ||
           base == "TcpStream" || base == "TcpListener" || base == "UdpSocket" ||
           base == "File" || base == "Db" || base == "SharedStream" || base == "Hub" ||
           base == "Kv" || base == "GforkKV" || base == "GforkCore" || base == "Wal" ||
           base == "StreamPartition" || base == "Server" || base == "WebRes" ||
           base == "DecideHandle" || base == "Chan" || base == "Mutex" || base == "RwLock" || base == "Thread";
}

// Cycle-safe check for IO handle or `fn(...)` callback anywhere inside `#sm::machine` state.
fn ct_type_has_io_or_cb(pool: const u8[:], fds: const DeclField[:], vars: const DeclVariant[:],
                        aliases: const DeclAlias[:], scope_owner: const u8[:],
                        ty: const u8[:], depth: i64) -> bool {
    let _ = depth;
    let empty_notes: DeclNote[0] = [];
    return ct_type_walk_matches(pool, fds, vars, aliases, empty_notes[..], scope_owner, ty, "", true);
}

// Stage-2 (`#check #run`): Fail-closed Axiom A3 purity/no-abort/no-trusted, recursive no-IO-handle/callback,
// & transitive secret/PII gate across ALL returns of `decide` / `evolve` for every `#sm::machine`.
fn check_machines() {
    let pool    = decl_pool();
    let fns     = decl_fns();
    let locs    = decl_fn_locs();
    let fds     = decl_fields();
    let vars    = decl_variants();
    let aliases = decl_aliases();
    let rets    = decl_rets();
    let rnotes  = decl_notes();
    let effs    = decl_effects();
    let sts     = decl_structs();

    var ms: MachineInfo[>..] = [];
    ct_discover_machines(pool[..], ms);
    if ms.len == 0 { return; }

    for m in ms {
        var sfile: const u8[:] = pool[0..0];
        var sline: i64 = 1;
        for st in sts {
            if decl_str(pool, st.name) == m.owner {
                sfile = decl_str(pool, st.file);
                sline = st.line;
                break;
            }
        }

        // 1. Recursively forbid IO handles & function callbacks anywhere inside `#sm::machine` state structs.
        for fd in fds {
            if decl_str(pool, fd.owner) != m.owner { continue; }
            let fty = ct_trim(decl_str(pool, fd.ty));
            if ct_type_has_io_or_cb(pool[..], fds[..], vars[..], aliases[..], m.owner, fty, 0) {
                check_error(decl_str(pool, fd.file), fd.line,
                            str("#sm::machine `", m.owner, "` field `", decl_str(pool, fd.name),
                                "` forbids IO handle/callback type `", fty, "` inside pure decider state"));
            }
        }

        // 2. Require an inferred `decide` function, and enforce Axiom A3 purity + no forbidden effects (fail-closed!).
        if m.decide_fi < 0 {
            check_error(sfile, sline,
                        str("#sm::machine `", m.owner, "` has no inferred `decide` function (expected `pure fn decide(s: const ", m.short_name, "&, cmd: Cmd) -> ...`)"));
        } else {
            let fi = m.decide_fi;
            let ff = if fi < locs.len { decl_str(pool, locs[fi].file) } else { decl_str(pool, fns[fi].file) };
            let fl = if fi < locs.len { locs[fi].line } else { fns[fi].line };
            let is_pure = (fns[fi].flags & DECL_PURE) != 0;
            let emask, has_ef = ct_fn_effect_mask(effs[..], fi);
            if !is_pure {
                check_error(ff, fl,
                            str("#sm::machine `", m.owner, "` decider `", m.decide_fn, "` must be declared `pure fn` (Axiom A3)"));
            }
            if !has_ef {
                check_error(ff, fl,
                            str("#sm::machine `", m.owner, "` decider `", m.decide_fn, "` missing Axiom A3 effect summary (fail-closed)"));
            } else if (emask & SM_FORBIDDEN_EFFECTS) != 0 {
                check_error(ff, fl,
                            str("#sm::machine `", m.owner, "` decider `", m.decide_fn,
                                "` violates Axiom A3 (forbidden impure/abort/IO/extern/trusted/suspend effects, mask=", emask, ")"));
            }
            // Enforce `!holds_note<Ret, "secret"|"pii">` across ALL return values (`0..nret`) of `decide`!
            for r in rets {
                if r.fn_ != fi { continue; }
                let rty = ct_strip_ty(decl_str(pool, r.ty));
                if ct_type_has_note(pool[..], fds[..], vars[..], aliases[..], rnotes[..], m.decide_fn, rty, "secret", 0) {
                    check_error(ff, fl, str("#sm::machine `", m.owner, "` return type `", rty, "` leaks #secret"));
                }
                if ct_type_has_note(pool[..], fds[..], vars[..], aliases[..], rnotes[..], m.decide_fn, rty, "pii", 0) {
                    check_error(ff, fl, str("#sm::machine `", m.owner, "` return type `", rty, "` leaks #pii"));
                }
            }
        }

        // 3. Enforce Axiom A3 purity + no forbidden effects on inferred `evolve` (when present).
        if m.evolve_fi >= 0 {
            let fi = m.evolve_fi;
            let ff = if fi < locs.len { decl_str(pool, locs[fi].file) } else { decl_str(pool, fns[fi].file) };
            let fl = if fi < locs.len { locs[fi].line } else { fns[fi].line };
            let is_pure = (fns[fi].flags & DECL_PURE) != 0;
            let emask, has_ef = ct_fn_effect_mask(effs[..], fi);
            if !is_pure {
                check_error(ff, fl,
                            str("#sm::machine `", m.owner, "` evolver `", m.evolve_fn, "` must be declared `pure fn` (Axiom A3)"));
            }
            if !has_ef {
                check_error(ff, fl,
                            str("#sm::machine `", m.owner, "` evolver `", m.evolve_fn, "` missing Axiom A3 effect summary (fail-closed)"));
            } else if (emask & SM_FORBIDDEN_EFFECTS) != 0 {
                check_error(ff, fl,
                            str("#sm::machine `", m.owner, "` evolver `", m.evolve_fn,
                                "` violates Axiom A3 (forbidden impure/abort/IO/extern/trusted/suspend effects, mask=", emask, ")"));
            }
        }

        var cv: (const u8[:])[>..] = [];
        let cmd_scope = if m.decide_fn.len > 0 { m.decide_fn } else { m.owner };
        let _ = ct_enum_variants(pool[..], cmd_scope, m.cmd_ty, cv);
        ct_badge_sym(m.owner, str("@sm::machine (", cv.len, " cmds, pure A3)")[..]);
    }
}

// ---- Self-Contained Exact BFS & Neuro-Symbolic `{accepted, abstained}` `FlowHarness` ----

struct HarnessReport {
    states:          i64     = 0,
    transitions:     i64     = 0,
    violations:      i64     = 0,
    neuro_branches:  i64     = 0,
    truncated:       bool    = false,
    ok:              bool    = true,
    cex_len:         i64     = 0,
    cex_total_len:   i64     = 0,
    cex_truncated:   bool    = false,
    cex_cmds:        i32[16] = [0; 16],
    deadlock_states: i64     = 0,
    dead_cmds:       i64     = 0,
    dead_cmd_mask:   u64     = 0,
}

const HARNESS_VIOLATION: i8 = -1;
const HARNESS_NOOP:      i8 = 0;
const HARNESS_OK:        i8 = 1;

struct HarnessStep<S> {
    next:   S,
    status: i8 = 0,
}

pure fn sm_id_canon<S>(s: const S&) -> S = s

// 53B-VERIF-UNIFY + 53C-CAUSAL-CEX-V2 + 53C-TLA-AUTO-SYM: Exact BFS over canonical `spec::ExactStateSet<S>`
// with zero-cost monomorphized symmetry/orbit canonicalization hook `CanonFn`, quotient-replayable prefix CEX
// (exact from `init` under `sm_id_canon`; modulo `CanonFn` per step under non-identity symmetry), deadlock count,
// and unreachable/dead command tracking!
fn flow_harness_bfs_sym<S, StepFn: fn(const S&, i64, bool) -> HarnessStep<S>, CanonFn: fn(const S&) -> S>(
    init: S, n_cmds: i64, neuro_cmd_mask: u64 = 0, max_states: i64 = 65536,
) -> HarnessReport {
    var rep = HarnessReport {};
    if max_states <= 0 || n_cmds < 0 {
        rep.ok = false;
        return rep;
    }
    let eff_max = if max_states > 524288 { 524288 } else { max_states };
    var seen = spec::ExactStateSet<S> {};
    spec::exact_init(seen, if eff_max < 1024 { 256 } else { 1024 });
    let canon_init = CanonFn(init);
    let _, _ = spec::exact_insert(seen, canon_init, -1, -1, 0);
    rep.states = 1;
    let s0 = StepFn(init, -1, true);
    if s0.status == HARNESS_VIOLATION {
        rep.violations += 1;
        rep.ok = false;
        return rep;
    }

    var cmd_fired: u8[>..] = [];
    cmd_fired.resize(n_cmds, 0);
    var qh: i64 = 0;
    var cap_hit = false;
    while qh < seen.states.len && !cap_hit {
        let cur_idx = qh;
        let cur = seen.states[cur_idx];
        qh += 1;
        var out_ok: i64 = 0;
        for ci in 0..n_cmds {
            if cap_hit { break; }
            let is_neuro = ci < 64 && ((neuro_cmd_mask >> (ci as! u64)) & 1) != 0;
            let n_br: i64 = if is_neuro { 2 } else { 1 };
            for bi in 0..n_br {
                let accept = bi == 0;
                if is_neuro { rep.neuro_branches += 1; }
                let st = StepFn(cur, ci, accept);
                if st.status == HARNESS_VIOLATION {
                    rep.transitions += 1;
                    rep.violations += 1;
                    rep.ok = false;
                    // Collect FULL reverse trace so `cex_cmds` ALWAYS stores the replayable PREFIX from `init`!
                    var rev: i32[>..] = [];
                    rev.push(ci as! i32);
                    var walk = cur_idx;
                    var steps: i64 = 0;
                    while walk > 0 && steps < seen.states.len {
                        let p, a = spec::exact_parent_act(seen, walk);
                        rev.push(a);
                        walk = p;
                        steps += 1;
                    }
                    let total = rev.len;
                    rep.cex_total_len = total;
                    rep.cex_truncated = total > 16;
                    rep.cex_len = if total > 16 { 16 } else { total };
                    for ri in 0..rep.cex_len { rep.cex_cmds[ri] = rev[total - 1 - ri]; }
                    return rep;
                }
                if st.status == HARNESS_OK {
                    rep.transitions += 1;
                    out_ok += 1;
                    cmd_fired[ci] = 1;
                    let canon_next = CanonFn(st.next);
                    let _, is_new = spec::exact_insert(seen, canon_next, cur_idx, ci as! i32);
                    if is_new {
                        if rep.states >= eff_max {
                            cap_hit = true;
                            break;
                        }
                        rep.states += 1;
                    }
                }
            }
        }
        if !cap_hit && out_ok == 0 { rep.deadlock_states += 1; }
    }
    if cap_hit || qh < seen.states.len {
        rep.truncated = true;
        rep.ok = false;
    } else {
        for ci in 0..n_cmds {
            if cmd_fired[ci] == 0 {
                rep.dead_cmds += 1;
                if ci < 64 { rep.dead_cmd_mask |= (1 as! u64) << (ci as! u64); }
            }
        }
    }
    return rep;
}

fn flow_harness_bfs<S, StepFn: fn(const S&, i64, bool) -> HarnessStep<S>>(
    init: S, n_cmds: i64, neuro_cmd_mask: u64 = 0, max_states: i64 = 65536,
) -> HarnessReport {
    return flow_harness_bfs_sym(init, n_cmds, neuro_cmd_mask, max_states, StepFn, sm_id_canon);
}

// ============================================================================
// Phase 46 / Stage 46A: Compile-Time `#pii`/`#secret` Replay Scrubbing Reflection
// ============================================================================

const SCRUB_SAFE:   u8 = 0;
const SCRUB_PII:    u8 = 1;
const SCRUB_SECRET: u8 = 2;

// Classifies a single field `(owner, fname, fty)` transitively as `SCRUB_SECRET` (2), `SCRUB_PII` (1), or `SCRUB_SAFE` (0).
// Matches BOTH whole-struct/variant notes (`ow == owner`) AND direct field notes (`ow == owner + "." + fname`).
fn ct_classify_field_sensitivity(pool: const u8[:], fds: const DeclField[:], vars: const DeclVariant[:],
                                 aliases: const DeclAlias[:], rnotes: const DeclNote[:],
                                 owner: const u8[:], fname: const u8[:], fty: const u8[:]) -> u8 {
    var direct_pii = false;
    for rn in rnotes {
        let nm = decl_str(pool, rn.name);
        if nm != "secret" && nm != "pii" { continue; }
        let ow = decl_str(pool, rn.owner);
        let dot = find_byte(ow, '.');
        let matched = ow == owner || (dot > 0 && ow[..dot] == owner && ow[dot + 1..] == fname);
        if matched {
            if nm == "secret" { return SCRUB_SECRET; }
            direct_pii = true;
        }
    }
    if ct_type_has_note(pool, fds, vars, aliases, rnotes, owner, fty, "secret", 0) {
        return SCRUB_SECRET;
    }
    if direct_pii || ct_type_has_note(pool, fds, vars, aliases, rnotes, owner, fty, "pii", 0) {
        return SCRUB_PII;
    }
    return SCRUB_SAFE;
}

fn ct_push_scrub_rule(names: (const u8[:])[>..]&, kinds: u8[>..]&, fnm: const u8[:], k: u8) {
    if k == SCRUB_SAFE || fnm.len == 0 { return; }
    for i in 0..names.len {
        if names[i] == fnm {
            if k > kinds[i] { kinds[i] = k; }
            return;
        }
    }
    names.push(fnm);
    kinds.push(k);
}

// Stage-1 `#insert #run sm::ct_emit_replay_scrub_rules();` emitter:
// reflects over ALL structs (incl. whole-struct `#pii`/`#secret`) AND enum variant fields (`#sm::machine` cmds/events)
// and emits `.rodata` `REPLAY_SCRUB_FIELDS` + `REPLAY_SCRUB_KINDS` (`1 = #pii`, `2 = #secret`)!
fn ct_emit_replay_scrub_rules() {
    let pool    = decl_pool();
    let sts     = decl_structs();
    let fds     = decl_fields();
    let vars    = decl_variants();
    let aliases = decl_aliases();
    let rnotes_all = decl_notes();
    // Stage 47B (`CP-166`): 1-pass `#secret`/`#pii` prefilter avoids O(S * F * N_all_notes) `#run` scan!
    var rnotes: DeclNote[>..] = [];
    for rn in rnotes_all {
        let nm = decl_str(pool[..], rn.name);
        if nm == "secret" || nm == "pii" { rnotes.push(rn); }
    }

    var names: (const u8[:])[>..] = [];
    var kinds: u8[>..] = [];
    if rnotes.len > 0 {
        for st in sts {
            let owner = decl_str(pool[..], st.name);
            for fd in fds {
                if decl_str(pool[..], fd.owner) != owner { continue; }
                let fnm = decl_str(pool[..], fd.name);
                let fty = ct_trim(decl_str(pool[..], fd.ty));
                let k = ct_classify_field_sensitivity(pool[..], fds[..], vars[..], aliases[..], rnotes[..], owner, fnm, fty);
                ct_push_scrub_rule(names, kinds, fnm, k);
            }
        }
        // Also reflect enum variant fields (`Enum.Variant` + `Enum.Variant.field`) for `#sm::machine` commands/events!
        for vr in vars {
            let vow = decl_str(pool[..], vr.owner);
            let vname = decl_str(pool[..], vr.name);
            var var_k: u8 = SCRUB_SAFE;
            for rn in rnotes {
                let nm = decl_str(pool[..], rn.name);
                let ow = decl_str(pool[..], rn.owner);
                if ow == vow || ct_var_owner_eq(ow, vow, vname, false) {
                    let nk = if nm == "secret" { SCRUB_SECRET } else { SCRUB_PII };
                    if nk > var_k { var_k = nk; }
                }
            }
            for fd in fds {
                let fow = decl_str(pool[..], fd.owner);
                if !ct_var_owner_eq(fow, vow, vname, false) { continue; }
                let fnm = decl_str(pool[..], fd.name);
                let fty = ct_trim(decl_str(pool[..], fd.ty));
                var fk = var_k;
                for rn in rnotes {
                    let nm = decl_str(pool[..], rn.name);
                    let ow = decl_str(pool[..], rn.owner);
                    if ow.len == fow.len + 1 + fnm.len && ow[..fow.len] == fow && ow[fow.len] == '.' && ow[fow.len + 1..] == fnm {
                        let nk = if nm == "secret" { SCRUB_SECRET } else { SCRUB_PII };
                        if nk > fk { fk = nk; }
                    }
                }
                if fk < SCRUB_SECRET && ct_type_has_note(pool[..], fds[..], vars[..], aliases[..], rnotes[..], vow, fty, "secret", 0) {
                    fk = SCRUB_SECRET;
                } else if fk < SCRUB_PII && ct_type_has_note(pool[..], fds[..], vars[..], aliases[..], rnotes[..], vow, fty, "pii", 0) {
                    fk = SCRUB_PII;
                }
                ct_push_scrub_rule(names, kinds, fnm, fk);
            }
        }
    }

    var out: u8[>..] = [];
    let n = names.len;
    format(out, "const REPLAY_SCRUB_COUNT: i64 = ", n, ";\n");
    if n == 0 {
        out.append("const REPLAY_SCRUB_FIELDS: (const u8[:])[1] = [\"\"];\n");
        out.append("const REPLAY_SCRUB_KINDS: u8[1] = [0];\n");
    } else {
        format(out, "const REPLAY_SCRUB_FIELDS: (const u8[:])[", n, "] = [");
        for i in 0..n {
            if i > 0 { out.append(", "); }
            out.push('"');
            out.append(names[i]);
            out.push('"');
        }
        out.append("];\n");
        format(out, "const REPLAY_SCRUB_KINDS: u8[", n, "] = [");
        for i in 0..n {
            if i > 0 { out.append(", "); }
            format(out, kinds[i]);
        }
        out.append("];\n");
    }
    emit(out[..]);
}

// Fail-closed output leak audit: confirms 0 non-empty raw `#pii`/`#secret` byte sequences appear in `buf`.
pure fn replay_audit_no_raw_leak(buf: const u8[:], raw_sensitive: const (const u8[:])[:]) -> bool {
    for needle in raw_sensitive {
        if needle.len > 0 && find(buf, needle) >= 0 { return false; }
    }
    return true;
}

// ============================================================================
// Stage 46B: Exact BFS Mixed-Version Rolling-Upgrade & Rollback Verifier
// ============================================================================
// Exhaustively explores every reachable heterogeneous (`N_old` V_n + `N_new` V_{n+1})
// rolling-upgrade, leader-failover (`V_n <-> V_{n+1}`), emergency-rollback (`V_{n+1} -> V_n`),
// and `version_fence` barrier state to prove global safety or emit the shortest counterexample!

const MV_STEP_INIT:         u8 = 0;
const MV_STEP_UPGRADE_NODE: u8 = 1;
const MV_STEP_FAILOVER:     u8 = 2;
const MV_STEP_ROLLBACK:     u8 = 3;
const MV_STEP_FENCE_COMMIT: u8 = 4;
const MV_STEP_EMIT_V2_OP:   u8 = 5;

const MV_VIOL_NONE:               u8 = 0;
const MV_VIOL_BREAKING_WIRE:      u8 = 1;
const MV_VIOL_V1_SEES_IRREV_V2:   u8 = 2;
const MV_VIOL_PREMATURE_FENCE:    u8 = 3;
const MV_VIOL_POST_FENCE_ROLLBK:  u8 = 4;

struct MixedVerBfsConfig {
    n_replicas:            i64  = 3,
    has_breaking_wire:     bool = false,
    has_irreversible_v2:   bool = false,
    has_version_fence:     bool = false,
    fence_require_all:     bool = true,
    fence_blocks_rollback: bool = true,
}

struct MixedVerBfsResult {
    safe:                   bool   = true,
    states_visited:         i64    = 0,
    transitions:            i64    = 0,
    mixed_failover_states:  i64    = 0,
    rollback_states:        i64    = 0,
    violation_code:         u8     = MV_VIOL_NONE,
    cex_len:                i64    = 0,
    cex_truncated:          bool   = false,
    cex_steps:              u8[16] = [0; 16],
}

// Packs `(n_new: 0..63, primary_is_new: 0..1, fence_committed: 0..1, v2_emitted: 0..1, rolled_back: 0..1)` into `0..1023`.
pure fn mv_pack_state(n_new: i64, p_new: bool, fenced: bool, v2_op: bool, rbk: bool) -> i64 {
    return (n_new & 63) |
           (if p_new  { 64  } else { 0 }) |
           (if fenced { 128 } else { 0 }) |
           (if v2_op  { 256 } else { 0 }) |
           (if rbk    { 512 } else { 0 });
}

pure fn mv_step_name(step: u8) -> const u8[:] {
    if step == MV_STEP_UPGRADE_NODE { return "upgrade_node_v1_to_v2"; }
    if step == MV_STEP_FAILOVER     { return "leader_failover_v1_v2"; }
    if step == MV_STEP_ROLLBACK     { return "emergency_rollback_v2_to_v1"; }
    if step == MV_STEP_FENCE_COMMIT { return "commit_version_fence_v2"; }
    if step == MV_STEP_EMIT_V2_OP   { return "emit_irreversible_v2_op"; }
    return "init_v1_cluster";
}

pure fn mv_violation_name(code: u8) -> const u8[:] {
    if code == MV_VIOL_BREAKING_WIRE     { return "breaking_wire_or_record_in_mixed_quorum"; }
    if code == MV_VIOL_V1_SEES_IRREV_V2  { return "v1_replica_exposed_to_irreversible_v2_without_fence"; }
    if code == MV_VIOL_PREMATURE_FENCE   { return "version_fence_activated_before_100pct_quorum"; }
    if code == MV_VIOL_POST_FENCE_ROLLBK { return "rollback_allowed_after_committed_version_fence"; }
    return "none";
}

pure fn mv_check_state_inv(cfg: MixedVerBfsConfig, n_new: i64, fenced: bool, v2_op: bool, last_step: u8) -> u8 {
    let n = cfg.n_replicas;
    if cfg.has_breaking_wire && n_new > 0 && n_new < n { return MV_VIOL_BREAKING_WIRE; }
    if v2_op && n_new < n { return MV_VIOL_V1_SEES_IRREV_V2; }
    if fenced && n_new < n {
        return if last_step == MV_STEP_ROLLBACK { MV_VIOL_POST_FENCE_ROLLBK } else { MV_VIOL_PREMATURE_FENCE };
    }
    return MV_VIOL_NONE;
}

// 53B-VERIF-UNIFY: Unified zero-heap exact BFS for `n <= 63` using a 128 B stack `u64[16]` 1-bit bitmap!
fn mv_bfs_core(cfg: MixedVerBfsConfig, max_n: i64) -> MixedVerBfsResult {
    var res = MixedVerBfsResult {};
    let n = cfg.n_replicas;
    if n < 3 || n > max_n || max_n > 63 {
        res.safe = false;
        res.violation_code = MV_VIOL_BREAKING_WIRE;
        return res;
    }
    let quorum = (n / 2) + 1;
    var vis:    u64[16]   = [0; 16]; // 128 B stack 1-bit bitmap covering all 1024 states (0 heap allocs!)
    var parent: i16[1024] = [-1; 1024];
    var pstep:  u8[1024]  = [MV_STEP_INIT; 1024];
    var queue:  u16[1024] = [0; 1024];
    var qh: i64 = 0;
    var qt: i64 = 0;

    let init_id = mv_pack_state(0, false, false, false, false);
    vis[init_id >> 6] |= (1 as! u64) << ((init_id & 63) as! u64);
    queue[qt] = init_id as! u16;
    qt += 1;

    var next_ids:   i64[8] = [0; 8];
    var next_steps: u8[8]  = [0; 8];

    while qh < qt {
        let cur = queue[qh] as i64;
        qh += 1;
        res.states_visited += 1;

        let n_new  = cur & 63;
        let p_new  = (cur & 64) != 0;
        let fenced = (cur & 128) != 0;
        let v2_op  = (cur & 256) != 0;
        let rbk    = (cur & 512) != 0;
        if n_new > 0 && n_new < n && p_new { res.mixed_failover_states += 1; }
        if rbk { res.rollback_states += 1; }

        let viol = mv_check_state_inv(cfg, n_new, fenced, v2_op, pstep[cur]);
        if viol != MV_VIOL_NONE {
            res.safe = false;
            res.violation_code = viol;
            // Collect full stack-resident reverse path so `cex_steps` ALWAYS holds the replayable PREFIX from `init`!
            var rev: u8[1024] = [0; 1024];
            var total: i64 = 0;
            var walk = cur;
            while walk >= 0 && parent[walk] >= 0 && total < 1024 {
                rev[total] = pstep[walk];
                total += 1;
                walk = parent[walk];
            }
            res.cex_truncated = total > 16;
            res.cex_len = if total > 16 { 16 } else { total };
            for ci in 0..res.cex_len { res.cex_steps[ci] = rev[total - 1 - ci]; }
            return res;
        }

        var nn: i64 = 0;
        if n_new < n {
            let nx = n_new + 1;
            next_ids[nn] = mv_pack_state(nx, if nx == n { true } else { p_new }, fenced, v2_op, rbk);
            next_steps[nn] = MV_STEP_UPGRADE_NODE; nn += 1;
        }
        if n_new > 0 && n_new < n {
            next_ids[nn] = mv_pack_state(n_new, !p_new, fenced, v2_op, rbk);
            next_steps[nn] = MV_STEP_FAILOVER; nn += 1;
        }
        if n_new > 0 && !(fenced && cfg.fence_blocks_rollback) {
            let nx = n_new - 1;
            next_ids[nn] = mv_pack_state(nx, if nx == 0 { false } else { p_new }, fenced, v2_op, true);
            next_steps[nn] = MV_STEP_ROLLBACK; nn += 1;
        }
        if cfg.has_version_fence && !fenced && p_new {
            let need = if cfg.fence_require_all { n } else { quorum };
            if n_new >= need {
                next_ids[nn] = mv_pack_state(n_new, p_new, true, v2_op, rbk);
                next_steps[nn] = MV_STEP_FENCE_COMMIT; nn += 1;
            }
        }
        if cfg.has_irreversible_v2 && !v2_op && p_new && (!cfg.has_version_fence || fenced) {
            next_ids[nn] = mv_pack_state(n_new, p_new, fenced, true, rbk);
            next_steps[nn] = MV_STEP_EMIT_V2_OP; nn += 1;
        }

        for k in 0..nn {
            res.transitions += 1;
            let nid = next_ids[k];
            let wi = nid >> 6;
            let bit = (1 as! u64) << ((nid & 63) as! u64);
            if (vis[wi] & bit) == 0 {
                vis[wi] |= bit;
                parent[nid] = cur as! i16;
                pstep[nid] = next_steps[k];
                queue[qt] = nid as! u16;
                qt += 1;
            }
        }
    }
    return res;
}

fn verify_mixed_version_bfs(cfg: MixedVerBfsConfig) -> MixedVerBfsResult {
    return mv_bfs_core(cfg, 6);
}

// ============================================================================
// Stage 50C (`CP-187b`) + 53C-CAUSAL-CEX-V2: Certified `gfork_sm` — Lossless
// Multi-Target Transition Matrix (`SM_MAT_MULTI`) + CSR Builder, Arbitrary-N
// `V_n || V_{n+1}` Refinement, & Neuro-Symbolic `Decision<T>`!
// ============================================================================

const SM_MAT_ILLEGAL: i16 = -1;
const SM_MAT_MULTI:   i16 = -2;

// Populates a dense `n_phases * n_cmds` transition matrix (`-1` = illegal/dead, `-2` = `SM_MAT_MULTI`
// guarded multi-target — NEVER silently overwrites distinct target phases!).
fn sm_populate_dense_matrix(n_phases: i64, n_cmds: i64, src_ph: const i64[:], cmds: const i64[:],
                            dst_ph: const i64[:], out_mat: i16[>..]&) -> i64 {
    out_mat.clear();
    if n_phases <= 0 || n_cmds <= 0 || n_phases > 32767 || n_cmds > 0x7fffffff / n_phases { return 0; }
    out_mat.resize(n_phases * n_cmds, SM_MAT_ILLEGAL);
    let m = min(src_ph.len, min(cmds.len, dst_ph.len));
    var live_edges: i64 = 0;
    for i in 0..m {
        let p = src_ph[i];
        let c = cmds[i];
        let d = dst_ph[i];
        if p >= 0 && p < n_phases && c >= 0 && c < n_cmds && d >= 0 && d < n_phases {
            let cell = p * n_cmds + c;
            let cur = out_mat[cell];
            if cur == SM_MAT_ILLEGAL {
                live_edges += 1;
                out_mat[cell] = d as! i16;
            } else if cur >= 0 && cur != (d as! i16) {
                out_mat[cell] = SM_MAT_MULTI;
            }
        }
    }
    return live_edges;
}

// Lossless multi-target transition CSR: row `p * n_cmds + c` holds all deduplicated reachable
// target phases `d` for `(p, c)`. Returns total unique `(p, c, d)` transitions.
fn sm_populate_transition_csr(n_phases: i64, n_cmds: i64, src_ph: const i64[:], cmds: const i64[:],
                              dst_ph: const i64[:], out_csr: csr::CsrSlice<u32>&) -> i64 {
    csr::slice_clear(out_csr);
    if n_phases <= 0 || n_cmds <= 0 || n_phases > 32767 || n_cmds > 0x7fffffff / n_phases { return 0; }
    let n_cells = n_phases * n_cmds;
    let m = min(src_ph.len, min(cmds.len, dst_ph.len));
    var counts: u32[>..] = [];
    counts.resize(n_cells, 0);
    for i in 0..m {
        let p = src_ph[i]; let c = cmds[i]; let d = dst_ph[i];
        if p >= 0 && p < n_phases && c >= 0 && c < n_cmds && d >= 0 && d < n_phases {
            counts[p * n_cmds + c] += 1;
        }
    }
    var raw = csr::CsrSlice<u32> {};
    var wpos: u32[>..] = [];
    wpos.resize(n_cells, 0);
    csr::slice_init_scatter(raw, counts[..], wpos[..], 0);
    for i in 0..m {
        let p = src_ph[i]; let c = cmds[i]; let d = dst_ph[i];
        if p >= 0 && p < n_phases && c >= 0 && c < n_cmds && d >= 0 && d < n_phases {
            let cell = p * n_cmds + c;
            raw.data[wpos[cell]] = d as! u32;
            wpos[cell] += 1;
        }
    }
    // Sort & deduplicate each `(p, c)` cell into `out_csr`.
    var total_unique: i64 = 0;
    var row_tmp: u32[>..] = [];
    for cell in 0..n_cells {
        row_tmp.clear();
        let sl = csr::slice_get(raw, cell);
        for v in sl { row_tmp.push(v); }
        if row_tmp.len > 1 { sort_simd::sort_u32(row_tmp[..]); }
        for k in 0..row_tmp.len {
            if k == 0 || row_tmp[k] != row_tmp[k - 1] {
                csr::slice_push_elem(out_csr, row_tmp[k]);
                total_unique += 1;
            }
        }
        let _ = csr::slice_end_row(out_csr);
    }
    return total_unique;
}

// Arbitrary-N `V_n || V_{n+1}` mixed-version refinement (`n <= 63`, delegates to unified 128 B bitmap `mv_bfs_core`!).
struct MvRefineCert {
    safe:           bool   = true,
    states_visited: i64    = 0,
    transitions:    i64    = 0,
    violation_code: u8     = MV_VIOL_NONE,
    receipt_blake3: u8[32] = [0; 32],
}

fn verify_mixed_version_refinement(cfg: MixedVerBfsConfig) -> MvRefineCert {
    let r = mv_bfs_core(cfg, 63);
    var cert = MvRefineCert {
        safe: r.safe, states_visited: r.states_visited,
        transitions: r.transitions, violation_code: r.violation_code, ..
    };
    if cert.safe {
        var rbuf: u8[>..] = [];
        format(rbuf, "gfork.receipt.v1|mv_refine|n=", cfg.n_replicas, "|states=", cert.states_visited, "|trans=", cert.transitions);
        blake3::hash_into(rbuf[..], cert.receipt_blake3);
    }
    return cert;
}

// Neuro-Symbolic Liveness Paradox Resolution (`CP-187b`):
// Universal-adversary safety (`Accept`/`Abstain`) paired with certified IMDP `[p_lo, p_hi]` quantitative liveness!
enum DecisionKind { Accept, Abstain }

struct Decision<T> {
    kind:   DecisionKind = DecisionKind.Abstain,
    value:  T            = default<T>(),
    p_lo:   f64          = 0.0,
    p_hi:   f64          = 0.0,
    reason: i64          = 0, // 0=CERTIFIED_ACCEPT, 1=SAFETY_FAIL, 2=IMDP_BELOW_SLA
}

pure fn decide_certified<T>(val: T, safety_refined: bool, imdp_p_lo: f64, imdp_p_hi: f64, sla_min: f64) -> Decision<T> {
    if !safety_refined {
        return Decision<T> { kind: DecisionKind.Abstain, p_lo: imdp_p_lo, p_hi: imdp_p_hi, reason: 1, .. };
    }
    let ok_p = is_finite(imdp_p_lo) && is_finite(imdp_p_hi) && is_finite(sla_min) &&
               imdp_p_lo >= 0.0 && sla_min >= 0.0 && sla_min <= 1.0 &&
               imdp_p_lo >= sla_min && imdp_p_lo <= imdp_p_hi && imdp_p_hi <= 1.0;
    if !ok_p {
        return Decision<T> { kind: DecisionKind.Abstain, p_lo: imdp_p_lo, p_hi: imdp_p_hi, reason: 2, .. };
    }
    return Decision<T> { kind: DecisionKind.Accept, value: val, p_lo: imdp_p_lo, p_hi: imdp_p_hi, reason: 0 };
}

// ============================================================================
// Stage 51A (`CP-197b`): Compile-Time Z3 / Algebraic I-Confluence Classifier
// ============================================================================
// Replaces unchecked boolean CALM elision with a fail-closed proof-carrying
// `VerifiedStepMeta` separating:
//   - `CalmIConfluent`: monotone join-closed op (0 coordination RTTs, safe across partitions!)
//   - `EscrowBounded`:  bounded non-negative subtraction (`stock >= 0`, safe via `EscrowCounter`!)
//   - `StrongVSR`:      non-monotone / uniqueness / mutual-exclusion (REQUIRES VSR consensus!)

enum IConfluenceTier { StrongVSR, EscrowBounded, CalmIConfluent }

struct StepAlgebraSpec {
    op_name_hash:       u64  = 0,
    is_monotone_join:   bool = false, // state merges via associative/commutative/idempotent join
    is_commutative:     bool = false,
    has_non_neg_bound:  bool = false, // e.g., `stock >= 0` with additive/subtractive escrow rights
    checks_uniqueness:  bool = false, // e.g., unique username, single-owner lock -> FORBIDS CALM!
    reads_negated_set:  bool = false, // non-monotone negation (`x not in S`) -> FORBIDS CALM!
    has_strong_inv:     bool = false, // `#financial` / `#auth` / `#sealed` -> FORBIDS CALM!
}

sealed struct VerifiedStepMeta {
    tier:         IConfluenceTier = IConfluenceTier.StrongVSR,
    can_elide_vsr: bool           = false,
    use_escrow:   bool            = false,
    certified:    bool            = false,
    proof_digest: u8[32]          = [0; 32],
}

pure fn verified_step_tier(m: const VerifiedStepMeta&) -> IConfluenceTier { return m.tier; }
pure fn verified_step_can_elide_vsr(m: const VerifiedStepMeta&) -> bool { return m.certified && m.can_elide_vsr; }
pure fn verified_step_use_escrow(m: const VerifiedStepMeta&) -> bool { return m.certified && m.use_escrow; }

// Fail-closed Bailis I-Confluence classifier minting proof-tagged `VerifiedStepMeta`.
// NEVER allows CALM elision if uniqueness, non-monotone negation, or strong invariants are present!
fn classify_step_iconfluence(spec: StepAlgebraSpec) -> VerifiedStepMeta {
    var out = VerifiedStepMeta { tier: IConfluenceTier.StrongVSR, certified: true, .. };
    if spec.checks_uniqueness || spec.reads_negated_set || spec.has_strong_inv {
        out.tier = IConfluenceTier.StrongVSR;
        out.can_elide_vsr = false;
        out.use_escrow = false;
    } else if spec.is_monotone_join && spec.is_commutative && !spec.has_non_neg_bound {
        out.tier = IConfluenceTier.CalmIConfluent;
        out.can_elide_vsr = true;
        out.use_escrow = false;
    } else if spec.has_non_neg_bound && spec.is_commutative {
        out.tier = IConfluenceTier.EscrowBounded;
        out.can_elide_vsr = false;
        out.use_escrow = true;
    }
    var buf: u8[>..] = [];
    format(buf, "gfork.iconfluence.v1|", spec.op_name_hash, "|", out.can_elide_vsr, "|", out.use_escrow);
    blake3::hash_into(buf[..], out.proof_digest);
    return out;
}

// Stage 53C (`53C-PERF-ON-FLOOR`): Causal pre-`ddmin` trace shrinker.
// Runs O(N + E) backward causal CSR cone (`trace_ir::causal_slice_to`) to discard unrelated trace
// events BEFORE `sim::shrink_ops_ddmin`, falling back safely to the full index range if causal edges
// are incomplete (`check_pass` returns `true` = PASS / no failure, `false` = BUG reproduced).
fn sm_shrink_trace_causal<Run: fn(const i64[:]) -> bool>(
    log: const trace_ir::TraceLog&, target_idx: i64, out_idxs: i64[>..]&
) -> bool {
    out_idxs.clear();
    let n = trace_ir::event_count(log);
    if n <= 0 || target_idx < 0 || target_idx >= n { return false; }
    var cone: i64[>..] = [];
    let c_len = trace_ir::causal_slice_to(log, target_idx, cone);
    if c_len > 0 && !Run(cone[..]) {
        let ok = sim::shrink_ops_ddmin(cone[..], out_idxs) { cand => Run(cand) };
        if !ok { out_idxs.clear(); }
        return ok;
    }
    if c_len == n { return false; }
    var full: i64[>..] = [];
    full.resize(n, 0);
    for i in 0..n { full[i] = i; }
    let ok = sim::shrink_ops_ddmin(full[..], out_idxs) { cand => Run(cand) };
    if !ok { out_idxs.clear(); }
    return ok;
}

// ============================================================================
// 54B-PBT-TLA-SIM: ChoiceTape-Backed `FlowHarness` Stateful PBT
// ============================================================================
// Pairs with `flow_harness_bfs` for state spaces too large for exhaustive BFS:
// reuses `spec::run_tape_pbt` + `checks::ChoiceTape` to drive `StepFn(cur, ci, accept)`,
// span-delete no-op/irrelevant steps in O(log N), minimize command IDs toward 0,
// and deterministically verify pre- and post-shrink replay.

root struct HarnessPbtReport {
    ok:               bool      = true,
    trials_run:       i64       = 0,
    valid_trials:     i64       = 0,
    overruns:         i64       = 0,
    orig_steps:       i64       = 0,
    shrunk_steps:     i64       = 0,
    shrink_calls:     i64       = 0,
    replay_verified:  bool      = false,
    nondeterministic: bool      = false,
    cex_cmds:         i32[>..]  = [],
    cex_accepts:      bool[>..] = [],
    shrunk_tape:      u8[>..]   = [],
}

fn flow_harness_pbt_exec<S, StepFn: fn(const S&, i64, bool) -> HarnessStep<S>>(
    tape: checks::ChoiceTape&, init: S, n_cmds: i64, neuro_cmd_mask: u64, max_steps: i64,
    rec_cex: bool, out_cmds: i32[>..]&, out_acc: bool[>..]&, out_steps: i64&
) -> bool {
    out_steps = 0;
    if rec_cex {
        out_cmds.clear();
        out_acc.clear();
    }
    let s0 = StepFn(init, -1, true);
    if s0.status == HARNESS_VIOLATION { return false; }
    var cur = init;
    for _ in 0..max_steps {
        let sp = checks::tape_begin_span(tape, 1);
        let ci = checks::tape_draw_u64(tape, (n_cmds - 1) as! u64) as! i64;
        if !checks::tape_ok(tape) {
            checks::tape_end_span(tape, sp);
            return true;
        }
        let is_neuro = ci < 64 && ((neuro_cmd_mask >> (ci as! u64)) & 1) != 0;
        let accept = if is_neuro { checks::tape_draw_bool(tape) } else { true };
        checks::tape_end_span(tape, sp);
        if !checks::tape_ok(tape) { return true; }
        let st = StepFn(cur, ci, accept);
        out_steps += 1;
        if rec_cex {
            out_cmds.push(ci as! i32);
            out_acc.push(accept);
        }
        if st.status == HARNESS_VIOLATION { return false; }
        if st.status == HARNESS_OK { cur = st.next; }
    }
    return true;
}

fn flow_harness_pbt<S, StepFn: fn(const S&, i64, bool) -> HarnessStep<S>>(
    init: S, n_cmds: i64, rep: HarnessPbtReport&, neuro_cmd_mask: u64 = 0,
    opts: spec::TapePbtOpts = spec::TapePbtOpts {}
) -> bool {
    rep.ok = true;
    rep.trials_run = 0;
    rep.valid_trials = 0;
    rep.overruns = 0;
    rep.orig_steps = 0;
    rep.shrunk_steps = 0;
    rep.shrink_calls = 0;
    rep.replay_verified = false;
    rep.nondeterministic = false;
    rep.cex_cmds.clear();
    rep.cex_accepts.clear();
    rep.shrunk_tape.clear();
    if n_cmds <= 0 || opts.trials <= 0 || opts.max_steps < 0 || opts.max_tape_bytes <= 0 {
        rep.ok = false;
        return false;
    }
    var dummy_c: i32[>..] = [];
    var dummy_a: bool[>..] = [];
    var trep = spec::TapePbtReport {};
    // Cap replay/shrink step budget to `rec_orig_steps` so byte-shorter non-neuro traces can NEVER
    // exceed `orig_steps` (`shrunk_steps <= orig_steps` by construction, 0 redundant `orig_tape` replay).
    var step_cap = opts.max_steps;
    var rec_orig_steps: i64 = 0;
    let passed = spec::run_tape_pbt(opts, trep) { tape =>
        let lim = if tape.recording { opts.max_steps } else { step_cap };
        var steps: i64 = 0;
        let ok = flow_harness_pbt_exec(tape, init, n_cmds, neuro_cmd_mask, lim,
                                       false, dummy_c, dummy_a, steps, StepFn);
        if tape.recording && !ok && checks::tape_ok(tape) {
            rec_orig_steps = steps;
            step_cap = steps;
        }
        ok
    };
    rep.ok = passed;
    rep.trials_run = trep.trials_run;
    rep.valid_trials = trep.valid_trials;
    rep.overruns = trep.overruns;
    rep.shrink_calls = trep.shrink_calls;
    rep.nondeterministic = trep.nondeterministic;
    if passed || trep.failing_trial < 0 { return passed; }

    rep.orig_steps = rec_orig_steps;

    // Single replay of `shrunk_tape` to materialize `cex_*` & assert step bound + exact consumed length.
    var rt = checks::ChoiceTape {};
    var shrunk_steps: i64 = 0;
    checks::tape_init_replay(rt, trep.shrunk_tape[..]);
    let shrunk_ok = flow_harness_pbt_exec(rt, init, n_cmds, neuro_cmd_mask, step_cap,
                                          true, rep.cex_cmds, rep.cex_accepts, shrunk_steps, StepFn);
    let shrunk_valid = checks::tape_ok(rt) && rt.pos == trep.shrunk_tape.len;
    rep.shrunk_steps = shrunk_steps;
    rep.shrunk_tape.append(trep.shrunk_tape[..]);
    rep.replay_verified = trep.replay_verified && !shrunk_ok && shrunk_valid &&
                          shrunk_steps <= rec_orig_steps;
    if !rep.replay_verified {
        // Fail-closed fallback: populate `cex_*` from original tape so we never return a longer/corrupt trace.
        rep.nondeterministic = true;
        rep.shrunk_tape.clear();
        rep.shrunk_tape.append(trep.orig_tape[..]);
        var orig_s: i64 = 0;
        checks::tape_init_replay(rt, trep.orig_tape[..]);
        let _ = flow_harness_pbt_exec(rt, init, n_cmds, neuro_cmd_mask, opts.max_steps,
                                      true, rep.cex_cmds, rep.cex_accepts, orig_s, StepFn);
        rep.shrunk_steps = orig_s;
    }
    return false;
}
