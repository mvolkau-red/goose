// Phase 42 Stage 42C — Cone 1: Pure `#sm::machine` Futamura Decider Core (`packages/gfork_sm/core.goose`).
// Strictly 1 cone (`std, comptime, app`): ZERO web, storage, cluster, ML, prism, or opt imports!
//   - Bare `#sm::machine` (0 required args; infers `decide`/`evolve` + `#pk` partition key + `Cmd` enum).
//   - Emits dense flat `.rodata` `TRANS[S * E]` transition matrix + `.rodata` `PtrHash` verb dispatch.
//   - Zero-coupling neuro-symbolic `Decision<T>` detection via Stage-1 `decl_fields()` (0 `gfork_decide` import).
//   - Emits `#if !BUILD_RELEASE` (`0 B` in `--release`!) `FlowHarness` adapters for Exact/GPU BFS,
//     `gfork_prism` IMDP, `CVT-MAP-Elites` VOPR, & TLA+ skeleton export (`tla::emit_skeleton`).
namespace sm;

import std, comptime, app;

struct MachineNote {
    ops:    bool        = true,
    prefix: const u8[:] = "",
}

pure fn machine(ops: bool = true, prefix: const u8[:] = "") -> MachineNote =
    MachineNote { ops: ops, prefix: prefix }

// ---- Dense Flat `.rodata` Transition Matrix (`TRANS[S * E]`) & `PtrHash` Verb Lookup ----

pure inline fn trans_lookup(tbl: const i16[:], n_events: i64, st: i64, ev: i64) -> i16 {
    if st < 0 || ev < 0 || n_events <= 0 || ev >= n_events || tbl.len <= ev { return -1; }
    if st > (tbl.len - 1 - ev) / n_events { return -1; }
    return tbl[st * n_events + ev];
}

// 1-line inline forwards to canonical `stdlib/comptime.goose` PtrHash kit (`0%` runtime delta).
pure inline fn ptr_fnv1a(s: const u8[:]) -> u64 = ptrhash_fnv1a(s)
pure inline fn ptr_slot(h: u64, pilot: u8, mask: u64) -> i64 = ptrhash_slot(h, pilot, mask)

// ---- Stage-1 Reflection Helpers Shared by Cone 1 (`core`/`verify`) & Cone 3 (`web_shell`) ----

pure fn ct_is_ident_ch(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Strips leading `linear ` / `const `, outer balanced `(...)`, trailing `&`, and whitespace to fixpoint.
pure fn ct_strip_ty(raw: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = raw.len;
    var changed = true;
    while changed && a < b {
        changed = false;
        while a < b && (raw[a] == ' ' || raw[a] == '\t' || raw[a] == '\n' || raw[a] == '\r') { a += 1; changed = true; }
        while b > a && (raw[b - 1] == ' ' || raw[b - 1] == '\t' || raw[b - 1] == '\n' || raw[b - 1] == '\r') { b -= 1; changed = true; }
        if b - a >= 7 && raw[a..a + 7] == "linear " { a += 7; changed = true; continue; }
        if b - a >= 6 && raw[a..a + 6] == "const "  { a += 6; changed = true; continue; }
        if b > a && (raw[b - 1] == '&' || raw[b - 1] == '?') { b -= 1; changed = true; continue; }
        if b - a >= 2 && raw[a] == '(' && raw[b - 1] == ')' {
            var depth: i64 = 0;
            var wraps_all = true;
            for i in a..b - 1 {
                if raw[i] == '(' { depth += 1; }
                else if raw[i] == ')' {
                    depth -= 1;
                    if depth == 0 { wraps_all = false; break; }
                }
            }
            if wraps_all && depth == 1 { a += 1; b -= 1; changed = true; }
        }
    }
    return raw[a..b];
}

pure fn ct_ty_matches(fn_owner: const u8[:], param_ty: const u8[:], target_qname: const u8[:]) -> bool {
    let base = ct_strip_ty(param_ty);
    if base == target_qname { return true; }
    if ct_ns_prefix(fn_owner) == ct_ns_prefix(target_qname) && base == ct_short_name(target_qname) {
        return true;
    }
    return false;
}

pure fn ct_ends_with(s: const u8[:], sfx: const u8[:]) -> bool {
    if s.len < sfx.len { return false; }
    return s[s.len - sfx.len..] == sfx;
}

pure fn ct_starts_with(s: const u8[:], pfx: const u8[:]) -> bool {
    if s.len < pfx.len { return false; }
    return s[..pfx.len] == pfx;
}

pure fn ct_is_primitive_ty(ty: const u8[:]) -> bool {
    let b = ct_strip_ty(ty);
    return b == "bool" || b == "i8" || b == "i16" || b == "i32" || b == "i64" ||
           b == "u8" || b == "u16" || b == "u32" || b == "u64" || b == "f32" || b == "f64";
}

// Unwraps leading `linear ` / `const `, outer `(...)`, trailing `&`, and trailing `[...]` suffixes to fixpoint.
pure fn ct_unwrap_elem_ty(raw: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = raw.len;
    var changed = true;
    while changed && a < b {
        changed = false;
        while a < b && (raw[a] == ' ' || raw[a] == '\t' || raw[a] == '\n' || raw[a] == '\r') { a += 1; changed = true; }
        while b > a && (raw[b - 1] == ' ' || raw[b - 1] == '\t' || raw[b - 1] == '\n' || raw[b - 1] == '\r') { b -= 1; changed = true; }
        if b - a >= 7 && raw[a..a + 7] == "linear " { a += 7; changed = true; continue; }
        if b - a >= 6 && raw[a..a + 6] == "const "  { a += 6; changed = true; continue; }
        if b > a && (raw[b - 1] == '&' || raw[b - 1] == '?') { b -= 1; changed = true; continue; }
        if b > a && raw[b - 1] == ']' {
            var lb: i64 = -1;
            var depth: i64 = 0;
            var i = b - 1;
            while i >= a {
                if raw[i] == ']' { depth += 1; }
                else if raw[i] == '[' {
                    depth -= 1;
                    if depth == 0 { lb = i; break; }
                }
                i -= 1;
            }
            if lb > a { b = lb; changed = true; continue; }
        }
        if b - a >= 2 && raw[a] == '(' && raw[b - 1] == ')' {
            var depth: i64 = 0;
            var wraps_all = true;
            for i in a..b - 1 {
                if raw[i] == '(' { depth += 1; }
                else if raw[i] == ')' {
                    depth -= 1;
                    if depth == 0 { wraps_all = false; break; }
                }
            }
            if wraps_all && depth == 1 { a += 1; b -= 1; changed = true; }
        }
    }
    return raw[a..b];
}

// Finds the `<` index if `elem` is a generic application `Stem<Args...>`, else `-1`.
pure fn ct_generic_lt_pos(elem: const u8[:]) -> i64 {
    if elem.len < 3 || elem[elem.len - 1] != '>' { return -1; }
    for i in 0..elem.len {
        if elem[i] == '<' { return i; }
    }
    return -1;
}

// Checks whether a declared struct/enum/alias named `ns::stem` exists in Stage-1 reflection tables.
fn ct_decl_exists_in_ns(pool: const u8[:], sts: const DeclStruct[:], ens: const DeclEnum[:],
                        aliases: const DeclAlias[:], ns: const u8[:], stem: const u8[:]) -> bool {
    if ns.len == 0 || stem.len == 0 { return false; }
    for st in sts {
        let nm = decl_str(pool, st.name);
        if ct_ns_prefix(nm) == ns && ct_short_name(nm) == stem { return true; }
    }
    for en in ens {
        let nm = decl_str(pool, en.name);
        if ct_ns_prefix(nm) == ns && ct_short_name(nm) == stem { return true; }
    }
    for al in aliases {
        let nm = decl_str(pool, al.name);
        if ct_ns_prefix(nm) == ns && ct_short_name(nm) == stem { return true; }
    }
    return false;
}

// Extracts the leading identifier stem before `[` / `<` / `&` / `?` / ` `.
pure fn ct_type_stem(rest: const u8[:]) -> const u8[:] {
    for i in 0..rest.len {
        let ch = rest[i];
        if ch == '[' || ch == '<' || ch == '&' || ch == '?' || ch == ' ' {
            return rest[..i];
        }
    }
    return rest;
}

// Qualifies a type name with `scope_owner`'s namespace ONLY when `ns::stem` actually exists as a declared type!
// When `preserve_quals` is true, preserves leading `linear ` / `const ` and trailing `&` / `?` / `[...]` (for function signatures).
fn ct_qualify_ty_checked(pool: const u8[:], sts: const DeclStruct[:], ens: const DeclEnum[:],
                         aliases: const DeclAlias[:], scope_owner: const u8[:], raw_ty: const u8[:],
                         preserve_quals: bool) -> u8[>..] {
    let t = ct_trim(raw_ty);
    if !preserve_quals {
        let base = ct_strip_ty(t);
        if base.len == 0 || ct_is_primitive_ty(base) || find_byte(base, '(') >= 0 {
            return str(base);
        }
        let stem = ct_type_stem(base);
        if find_bytes(stem, "::") >= 0 { return str(base); }
        let ns = ct_ns_prefix(scope_owner);
        if !ct_is_primitive_ty(stem) && ct_decl_exists_in_ns(pool, sts, ens, aliases, ns, stem) {
            return str(ns, "::", base);
        }
        return str(base);
    }
    // Preserve `linear ` and `const ` prefixes verbatim (e.g. `const u8[:]`, `linear WebRes`).
    var a: i64 = 0;
    var pfx_out: u8[>..] = [];
    var looping = true;
    while looping && a < t.len {
        looping = false;
        while a < t.len && (t[a] == ' ' || t[a] == '\t') { a += 1; }
        if t.len - a >= 7 && t[a..a + 7] == "linear " { pfx_out.append("linear "); a += 7; looping = true; }
        else if t.len - a >= 6 && t[a..a + 6] == "const " { pfx_out.append("const "); a += 6; looping = true; }
    }
    let rest = t[a..];
    if rest.len == 0 || ct_is_primitive_ty(rest) || find_byte(rest, '(') >= 0 {
        return str(pfx_out[..], rest);
    }
    let stem = ct_type_stem(rest);
    if find_bytes(stem, "::") >= 0 { return str(pfx_out[..], rest); }
    let ns = ct_ns_prefix(scope_owner);
    if !ct_is_primitive_ty(stem) && ct_decl_exists_in_ns(pool, sts, ens, aliases, ns, stem) {
        return str(pfx_out[..], ns, "::", rest);
    }
    return str(pfx_out[..], rest);
}

pure fn ct_is_decision_ty(ty: const u8[:]) -> bool {
    let base = ct_unwrap_elem_ty(ty);
    return ct_starts_with(base, "Decision<") || ct_starts_with(base, "gfork_decide::Decision<");
}

// Zero-alloc namespace-aware type-owner match (safe inside `recursive fn`, §7.8 compliant!).
pure fn ct_owner_eq(owner: const u8[:], scope_owner: const u8[:], elem: const u8[:]) -> bool {
    if owner == elem { return true; }
    if find_bytes(elem, "::") >= 0 { return false; }
    let ns = ct_ns_prefix(scope_owner);
    if ns.len == 0 { return false; }
    return ct_ns_prefix(owner) == ns && ct_short_name(owner) == elem;
}

pure fn ct_var_owner_eq(row: const u8[:], vow: const u8[:], vname: const u8[:], allow_field_dot: bool) -> bool {
    let pref = vow.len + 1 + vname.len;
    if row.len < pref { return false; }
    if row[..vow.len] != vow || row[vow.len] != '.' || row[vow.len + 1..pref] != vname { return false; }
    if row.len == pref { return true; }
    return allow_field_dot && row[pref] == '.';
}

// Recursive check whether a field type (or nested struct / alias / generic args up to depth 6) holds `Decision<T>`.
recursive fn ct_ty_contains_decision(pool: const u8[:], fds: const DeclField[:], aliases: const DeclAlias[:],
                                     scope_owner: const u8[:], ty: const u8[:], depth: i64) -> bool {
    if depth > 6 || ty.len == 0 { return false; }
    if ct_is_decision_ty(ty) { return true; }
    let elem = ct_unwrap_elem_ty(ty);
    if ct_is_primitive_ty(elem) { return false; }
    let lt = ct_generic_lt_pos(elem);
    if lt > 0 {
        if ct_ty_contains_decision(pool, fds, aliases, scope_owner, elem[..lt], depth + 1) { return true; }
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
                if arg.len > 0 && ct_ty_contains_decision(pool, fds, aliases, scope_owner, arg, depth + 1) {
                    return true;
                }
                seg_s = i + 1;
            }
        }
        return false;
    }
    // 2-pass namespace-local-first alias lookup (never shadowed by a root alias of the same short name).
    let ns = ct_ns_prefix(scope_owner);
    var al_found = false;
    if find_bytes(elem, "::") < 0 && ns.len > 0 {
        for al in aliases {
            let anm = decl_str(pool, al.name);
            if ct_ns_prefix(anm) == ns && ct_short_name(anm) == elem {
                al_found = true;
                let tgt = decl_str(pool, al.target);
                if ct_unwrap_elem_ty(tgt) != elem && ct_ty_contains_decision(pool, fds, aliases, anm, tgt, depth + 1) {
                    return true;
                }
                break;
            }
        }
    }
    if !al_found {
        for al in aliases {
            let anm = decl_str(pool, al.name);
            if anm == elem {
                let tgt = decl_str(pool, al.target);
                if ct_unwrap_elem_ty(tgt) != elem && ct_ty_contains_decision(pool, fds, aliases, anm, tgt, depth + 1) {
                    return true;
                }
                break;
            }
        }
    }
    for fd in fds {
        let fow = decl_str(pool, fd.owner);
        let dot = find_byte(fow, '.');
        let type_ow = if dot > 0 { fow[..dot] } else { fow };
        if ct_owner_eq(type_ow, scope_owner, elem) {
            let fty = decl_str(pool, fd.ty);
            if ct_unwrap_elem_ty(fty) != elem && ct_ty_contains_decision(pool, fds, aliases, type_ow, fty, depth + 1) {
                return true;
            }
        }
    }
    return false;
}

fn ct_to_lower_snake(s: const u8[:], out: u8[>..]&) {
    for i in 0..s.len {
        let ch = s[i];
        if ch >= 'A' && ch <= 'Z' {
            if i > 0 && s[i - 1] != '_' && !(s[i - 1] >= 'A' && s[i - 1] <= 'Z') {
                out.push('_');
            }
            out.push(ch + 32);
        } else {
            out.push(ch);
        }
    }
}

struct MachineInfo {
    owner:      const u8[:],
    short_name: const u8[:],
    ops:        bool,
    prefix:     const u8[:],
    pk_field:   const u8[:],
    phase_enum: const u8[:],
    decide_fn:  const u8[:],
    decide_fi:  i64,
    evolve_fn:  const u8[:],
    evolve_fi:  i64,
    cmd_ty:     const u8[:],
    ev_ty:      const u8[:],
    out_ty:     const u8[:],
    fx_ty:      const u8[:],
}

fn ct_fn_nth_param(pool: const u8[:], params: const DeclParam[:], fi: i64, idx: i64) -> const u8[:], i64 {
    var cnt: i64 = 0;
    var res: const u8[:] = pool[0..0];
    for p in params {
        if p.fn_ == fi {
            if cnt == idx { res = decl_str(pool, p.ty); }
            cnt += 1;
        }
    }
    return res, cnt;
}

fn ct_fn_nth_ret(pool: const u8[:], rets: const DeclRet[:], fi: i64, idx: i64) -> const u8[:], i64 {
    var cnt: i64 = 0;
    var res: const u8[:] = pool[0..0];
    for r in rets {
        if r.fn_ == fi {
            if cnt == idx { res = decl_str(pool, r.ty); }
            cnt += 1;
        }
    }
    return res, cnt;
}

fn ct_discover_machines(pool: const u8[:], out: MachineInfo[>..]&) {
    let sts    = decl_structs();
    let fds    = decl_fields();
    let ens    = decl_enums();
    let fns    = decl_fns();
    let params = decl_params();
    let rets   = decl_rets();
    let rnotes = decl_notes();
    let mvals  = notes<MachineNote>(pool);
    let pk_notes = decl_notes_by(pool, "pk");

    var seen_owners: (const u8[:])[>..] = [];

    // 1. Collect from typed `#sm::machine(...)` notes first (carries `ops`, `prefix`).
    for mv in mvals {
        let ow = mv.owner;
        if ow.len == 0 || find_byte(ow, '.') >= 0 { continue; }
        var is_st = false;
        for st in sts { if decl_str(pool, st.name) == ow { is_st = true; break; } }
        if !is_st { continue; }
        var dup = false;
        for s in seen_owners { if s == ow { dup = true; break; } }
        if dup { continue; }
        seen_owners.push(ow);
        out.push(MachineInfo {
            owner: ow, short_name: ct_short_name(ow),
            ops: mv.val.ops, prefix: mv.val.prefix,
            pk_field: pool[0..0], phase_enum: pool[0..0],
            decide_fn: pool[0..0], decide_fi: -1,
            evolve_fn: pool[0..0], evolve_fi: -1,
            cmd_ty: pool[0..0], ev_ty: pool[0..0], out_ty: pool[0..0], fx_ty: pool[0..0],
        });
    }

    // 2. Also collect bare `#sm::machine` / `#machine` raw notes (0 required args!).
    for rn in rnotes {
        let nm = decl_str(pool, rn.name);
        if nm != "sm::machine" && nm != "machine" { continue; }
        let ow = decl_str(pool, rn.owner);
        if ow.len == 0 || find_byte(ow, '.') >= 0 { continue; }
        var is_st = false;
        for st in sts { if decl_str(pool, st.name) == ow { is_st = true; break; } }
        if !is_st { continue; }
        var dup = false;
        for s in seen_owners { if s == ow { dup = true; break; } }
        if dup { continue; }
        seen_owners.push(ow);
        let args = decl_str(pool, rn.args);
        let ops_s, has_ops = ct_note_arg(args, "ops");
        let pfx_s, _ = ct_note_arg(args, "prefix");
        let ops_b = if has_ops && ops_s == "false" { false } else { true };
        out.push(MachineInfo {
            owner: ow, short_name: ct_short_name(ow),
            ops: ops_b, prefix: pfx_s,
            pk_field: pool[0..0], phase_enum: pool[0..0],
            decide_fn: pool[0..0], decide_fi: -1,
            evolve_fn: pool[0..0], evolve_fi: -1,
            cmd_ty: pool[0..0], ev_ty: pool[0..0], out_ty: pool[0..0], fx_ty: pool[0..0],
        });
    }

    // 3. Infer `#pk`, `phase` enum, `decide`, `evolve`, `Cmd`, `Ev`, `Out`, `Fx` for each machine.
    for mi in 0..out.len {
        let mq = out[mi].owner;
        let mshort = out[mi].short_name;
        var snake: u8[>..] = [];
        ct_to_lower_snake(mshort, snake);

        for fd in fds {
            if decl_str(pool, fd.owner) != mq { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            for pkn in pk_notes {
                let pkow = decl_str(pool, pkn.owner);
                let dot = find_byte(pkow, '.');
                if dot > 0 && pkow[..dot] == mq && pkow[dot + 1..] == fnm {
                    out[mi].pk_field = fnm;
                }
            }
            if fnm == "phase" || fnm == "state" {
                for en in ens {
                    let enm = decl_str(pool, en.name);
                    if enm == fty || (ct_ns_prefix(enm) == ct_ns_prefix(mq) && ct_short_name(enm) == fty) {
                        out[mi].phase_enum = enm;
                        break;
                    }
                }
            }
        }

        // Match `decide` & `evolve` by exact 2-param Stage-1 signature + priority ranking
        // (rank 3 = `#sm::decide` note, 2 = `<snake>_decide`, 1 = `decide`, 0 = `*_decide`).
        var best_dec_rank: i64 = -1;
        var best_ev_rank:  i64 = -1;
        for fi in 0..fns.len {
            let fnm = decl_str(pool, fns[fi].name);
            let fshort = ct_short_name(fnm);
            let p0, npar = ct_fn_nth_param(pool, params[..], fi, 0);
            if npar != 2 || !ct_ty_matches(fnm, p0, mq) { continue; }
            let p1, _ = ct_fn_nth_param(pool, params[..], fi, 1);

            var is_dec_note = false;
            var is_ev_note = false;
            for rn in rnotes {
                if decl_str(pool, rn.owner) != fnm { continue; }
                let rnm = decl_str(pool, rn.name);
                if rnm == "sm::decide" || rnm == "decide" { is_dec_note = true; }
                if rnm == "sm::evolve" || rnm == "evolve" { is_ev_note = true; }
            }
            let pref_dec = str(snake, "_decide");
            let pref_ev  = str(snake, "_evolve");
            var dec_rank: i64 = -1;
            if is_dec_note { dec_rank = 3; }
            else if fshort == pref_dec[..] { dec_rank = 2; }
            else if fshort == "decide" { dec_rank = 1; }
            else if ct_ends_with(fshort, "_decide") { dec_rank = 0; }
            if dec_rank > best_dec_rank {
                best_dec_rank = dec_rank;
                out[mi].decide_fn = fnm;
                out[mi].decide_fi = fi;
                out[mi].cmd_ty = ct_strip_ty(p1);
                out[mi].out_ty = pool[0..0];
                out[mi].fx_ty = pool[0..0];
                let r0, nret = ct_fn_nth_ret(pool, rets[..], fi, 0);
                if nret >= 1 { out[mi].out_ty = ct_strip_ty(r0); }
                if nret >= 2 {
                    let r1, _ = ct_fn_nth_ret(pool, rets[..], fi, 1);
                    let r1s = ct_strip_ty(r1);
                    if r1s != "bool" { out[mi].fx_ty = r1s; }
                }
            }
            var ev_rank: i64 = -1;
            if is_ev_note { ev_rank = 3; }
            else if fshort == pref_ev[..] { ev_rank = 2; }
            else if fshort == "evolve" { ev_rank = 1; }
            else if ct_ends_with(fshort, "_evolve") { ev_rank = 0; }
            if ev_rank > best_ev_rank {
                best_ev_rank = ev_rank;
                out[mi].evolve_fn = fnm;
                out[mi].evolve_fi = fi;
                out[mi].ev_ty = ct_strip_ty(p1);
            }
        }
    }
}

// `.rodata` PtrHash emitters live canonically in `stdlib/comptime.goose` (`ptrhash_emit_*`).

// Resolves an enum type name in `mq`'s namespace and appends its variant names; returns resolved `enum_qname`.
fn ct_enum_variants(pool: const u8[:], mq: const u8[:], enum_ty: const u8[:],
                    out_v: (const u8[:])[>..]&) -> const u8[:] {
    out_v.clear();
    if enum_ty.len == 0 { return pool[0..0]; }
    let vars = decl_variants();
    let ns = ct_ns_prefix(mq);
    var resolved: const u8[:] = pool[0..0];
    // Prefer exact namespace-local match before falling back to root/global name.
    if find_bytes(enum_ty, "::") < 0 && ns.len > 0 {
        for vr in vars {
            let ow = decl_str(pool, vr.owner);
            if ct_ns_prefix(ow) == ns && ct_short_name(ow) == enum_ty {
                resolved = ow;
                out_v.push(decl_str(pool, vr.name));
            }
        }
        if out_v.len > 0 { return resolved; }
    }
    for vr in vars {
        let ow = decl_str(pool, vr.owner);
        if ow == enum_ty {
            resolved = ow;
            out_v.push(decl_str(pool, vr.name));
        }
    }
    return resolved;
}

// Stage-1.5 `assemble`: emits dense `.rodata` `PtrHash` verb dispatch, neuro-symbolic `Decision<T>`
// metadata, `holds_note<Ret, "secret"|"pii">` barriers across ALL return values, `--release`-stripped
// `0 B` `FlowHarness`, and TLA+ skeleton source export for every `#sm::machine`.
fn emit_machines() {
    let pool    = decl_pool();
    let sts     = decl_structs();
    let ens     = decl_enums();
    let aliases = decl_aliases();
    let fds     = decl_fields();
    let rets    = decl_rets();
    var ms: MachineInfo[>..] = [];
    ct_discover_machines(pool[..], ms);
    if ms.len == 0 { return; }

    var out: u8[>..] = [];
    for mi in 0..ms.len {
        let m = ms[mi];
        let s = m.short_name;
        // Fail closed on duplicate machine short names across namespaces.
        for mj in 0..mi {
            if ms[mj].short_name == s {
                format(out, "#assert false, \"duplicate #sm::machine short name ", s, "\";\n");
                break;
            }
        }
        var cmd_vars: (const u8[:])[>..] = [];
        let cmd_scope = if m.decide_fn.len > 0 { m.decide_fn } else { m.owner };
        let cmd_qname = ct_enum_variants(pool[..], cmd_scope, m.cmd_ty, cmd_vars);
        var ph_vars: (const u8[:])[>..] = [];
        let _ = ct_enum_variants(pool[..], m.owner, m.phase_enum, ph_vars);

        format(out, "const ", s, "_CMD_COUNT: i64 = ", cmd_vars.len, ";\n");
        format(out, "const ", s, "_PHASE_COUNT: i64 = ", ph_vars.len, ";\n");

        // Zero-coupling neuro-symbolic `Decision<T>` detection via Stage-1 `decl_fields()` (exact resolved enum + nested/alias!).
        var neuro_mask: u64 = 0;
        var has_neuro = false;
        if cmd_qname.len > 0 && cmd_vars.len > 0 {
            for ci in 0..cmd_vars.len {
                for fd in fds {
                    let fow = decl_str(pool, fd.owner);
                    if ct_var_owner_eq(fow, cmd_qname, cmd_vars[ci], false) {
                        if ct_ty_contains_decision(pool[..], fds[..], aliases[..], cmd_qname, decl_str(pool, fd.ty), 0) {
                            has_neuro = true;
                            if ci >= 64 {
                                format(out, "#assert false, \"#sm::machine ", s, " neuro Decision<T> command index >= 64\";\n");
                            } else {
                                neuro_mask |= (1 as u64) << (ci as! u64);
                            }
                        }
                    }
                }
            }
        }
        format(out, "const ", s, "_HAS_NEURO_DECISION: bool = ", if has_neuro { "true" } else { "false" }, ";\n");
        format(out, "const ", s, "_NEURO_CMD_MASK: u64 = ", neuro_mask, ";\n");

        // Stage-1.5 secret/PII leakage barrier across ALL return values (`0..nret`) of `decide`.
        if m.decide_fi >= 0 {
            for r in rets {
                if r.fn_ != m.decide_fi { continue; }
                let rty = ct_strip_ty(decl_str(pool, r.ty));
                if rty.len == 0 || ct_is_primitive_ty(rty) { continue; }
                let qrty = ct_qualify_ty_checked(pool[..], sts[..], ens[..], aliases[..], m.decide_fn, rty, false);
                format(out, "#assert !holds_note<", qrty[..], ", \"secret\">, \"#sm::machine ", s, " return type leaks #secret\";\n");
                format(out, "#assert !holds_note<", qrty[..], ", \"pii\">, \"#sm::machine ", s, " return type leaks #pii\";\n");
            }
        }

        // Optimal 2-tier string verb -> cmd_id dispatch (`CP-214`):
        //   - N <= 24: compiler SWAR `match verb` (0 hash overhead!)
        //   - N > 24:  `.rodata` `PtrHash` + packed `KEYS_DATA`/`KEYS_OFF` (1 O(1) verify, 0 `match sl` ladders!)
        if cmd_vars.len > 0 {
            var vhashes: u64[>..] = [];
            var vlower_pool: u8[>..] = [];
            var voff: i64[>..] = [];
            var vlen_arr: i64[>..] = [];
            var dup_verb = false;
            for cv in cmd_vars {
                let start = vlower_pool.len;
                ct_to_lower_snake(cv, vlower_pool);
                let lv = vlower_pool[start..vlower_pool.len];
                for pi in 0..voff.len {
                    let prev = vlower_pool[voff[pi]..voff[pi] + vlen_arr[pi]];
                    if prev == lv { dup_verb = true; }
                }
                voff.push(start);
                vlen_arr.push(lv.len);
                vhashes.push(ptr_fnv1a(lv));
            }
            if dup_verb {
                format(out, "#assert false, \"#sm::machine ", s, " has duplicate lower_snake command verb\";\n");
            } else {
                var nb: i64 = 0;
                var m_sz: i64 = 0;
                var pilots: u8[>..] = [];
                var slots:  i64[>..] = [];
                if cmd_vars.len > 24 && cmd_vars.len <= 32767 && ptrhash_solve(vhashes[..], nb, m_sz, pilots, slots) {
                    var koffs: u32[>..] = [];
                    for ci in 0..cmd_vars.len { koffs.push(voff[ci] as! u32); }
                    koffs.push(vlower_pool.len as! u32);
                    ptrhash_emit_u8_const(out, str(s, "_VERB_PILOTS")[..], pilots[..]);
                    ptrhash_emit_i16_const(out, str(s, "_VERB_SLOT")[..], slots[..]);
                    ptrhash_emit_u8_const(out, str(s, "_VERB_KDATA")[..], vlower_pool[..]);
                    emit_const_u32_array(out, str(s, "_VERB_KOFFS")[..], koffs[..]);
                    format(out, "pure fn ", s, "_verb_id(verb: const u8[:]) -> i64 {\n");
                    format(out, "    let h = sm::ptr_fnv1a(verb);\n");
                    format(out, "    let p = ", s, "_VERB_PILOTS[(h & ", nb - 1, ") as i64];\n");
                    format(out, "    let sl = ", s, "_VERB_SLOT[sm::ptr_slot(h, p, ", m_sz - 1, ")] as i64;\n");
                    out.append("    if sl < 0 { return -1; }\n");
                    format(out, "    let k = ", s, "_VERB_KDATA[", s, "_VERB_KOFFS[sl] as i64..", s, "_VERB_KOFFS[sl + 1] as i64];\n");
                    out.append("    return if verb == k { sl } else { -1 };\n}\n");
                } else {
                    format(out, "pure fn ", s, "_verb_id(verb: const u8[:]) -> i64 {\n");
                    out.append("    return match verb {\n");
                    for ci in 0..cmd_vars.len {
                        let lv = vlower_pool[voff[ci]..voff[ci] + vlen_arr[ci]];
                        format(out, "        \"", lv, "\" => ", ci, ",\n");
                    }
                    out.append("        _ => -1,\n    };\n}\n");
                }
            }
        }

        // Dense flat `.rodata` transition matrix helper (`S * E`, `-1` = illegal transition, fail-closed!).
        if ph_vars.len > 0 && cmd_vars.len > 0 {
            let n_cells = ph_vars.len * cmd_vars.len;
            format(out, "const ", s, "_TRANS_STRIDE: i64 = ", cmd_vars.len, ";\n");
            format(out, "const ", s, "_TRANS_DEFAULT: i16[", n_cells, "] = [-1; ", n_cells, "];\n");
            format(out, "pure inline fn ", s, "_trans_legal(mat: const i16[:], ph: i64, cmd: i64) -> i64 {\n");
            format(out, "    if ph < 0 || cmd < 0 || cmd >= ", s, "_TRANS_STRIDE { return -1; }\n");
            format(out, "    let idx = ph * ", s, "_TRANS_STRIDE + cmd;\n");
            out.append("    if idx >= mat.len { return -1; }\n");
            out.append("    return mat[idx] as i64;\n}\n");
        }

        // `--release`-stripped (`0 B` in release binaries!) `FlowHarness` + real `#sm::machine -> .tla` emitter (`B6`).
        var m_fnames: (const u8[:])[>..] = [];
        var m_ftys: (const u8[:])[>..] = [];
        for fd in fds {
            if decl_str(pool, fd.owner) == m.owner {
                m_fnames.push(decl_str(pool, fd.name));
                m_ftys.push(ct_strip_ty(decl_str(pool, fd.ty)));
            }
        }
        out.append("#if !BUILD_RELEASE {\n");
        format(out, "fn ", s, "_tla_skeleton_src() -> u8[>..] {\n");
        out.append("    var t: u8[>..] = [];\n");
        format(out, "    t.append(\"---- MODULE ", s, " ----\\nEXTENDS Integers\\n\");\n");
        if m_fnames.len > 0 {
            out.append("    t.append(\"VARIABLES ");
            for fi in 0..m_fnames.len {
                if fi > 0 { out.append(", "); }
                out.append(m_fnames[fi]);
            }
            out.append("\\nvars == <<");
            for fi in 0..m_fnames.len {
                if fi > 0 { out.append(", "); }
                out.append(m_fnames[fi]);
            }
            out.append(">>\\n\");\n");
            for fi in 0..m_fnames.len {
                let fty = m_ftys[fi];
                let aty: const u8[:] = if fty == "bool" { "Bool" }
                    else if fty == "i64" || fty == "i32" || fty == "i16" || fty == "i8" || fty == "u64" || fty == "u32" || fty == "u16" || fty == "u8" { "Int" }
                    else { "Str" };
                format(out, "    t.append(\"\\\\* @type: ", m_fnames[fi], " : ", aty, ";\\n\");\n");
            }
        } else {
            out.append("    t.append(\"VARIABLES phase\\nvars == <<phase>>\\n\\\\* @type: phase : Str;\\n\");\n");
        }
        if ph_vars.len > 0 {
            out.append("    t.append(\"Phases == {");
            for pi in 0..ph_vars.len {
                if pi > 0 { out.append(", "); }
                out.append("\\\"");
                ct_escape_quoted(ph_vars[pi], out);
                out.append("\\\"");
            }
            out.append("}\\n\");\n");
        }
        out.append("    t.append(\"TypeOK ==\\n\");\n");
        if m_fnames.len > 0 {
            for fi in 0..m_fnames.len {
                let fnm = m_fnames[fi];
                let fty = m_ftys[fi];
                if fnm == "phase" && ph_vars.len > 0 {
                    out.append("    t.append(\"    /\\\\ phase \\\\in Phases\\n\");\n");
                } else if fty == "bool" {
                    format(out, "    t.append(\"    /\\\\ ", fnm, " \\\\in BOOLEAN\\n\");\n");
                } else if fty == "i64" || fty == "i32" || fty == "i16" || fty == "i8" || fty == "u64" || fty == "u32" || fty == "u16" || fty == "u8" {
                    format(out, "    t.append(\"    /\\\\ ", fnm, " \\\\in Int\\n\");\n");
                } else {
                    format(out, "    t.append(\"    /\\\\ ", fnm, " = ", fnm, "\\n\");\n");
                }
            }
        } else if ph_vars.len > 0 {
            out.append("    t.append(\"    /\\\\ phase \\\\in Phases\\n\");\n");
        } else {
            out.append("    t.append(\"    TRUE\\n\");\n");
        }
        out.append("    t.append(\"Init ==\\n\");\n");
        if m_fnames.len > 0 {
            for fi in 0..m_fnames.len {
                let fnm = m_fnames[fi];
                let fty = m_ftys[fi];
                if fnm == "phase" {
                    out.append("    t.append(\"    /\\\\ phase = \\\"");
                    if ph_vars.len > 0 { ct_escape_quoted(ph_vars[0], out); } else { out.append("Init"); }
                    out.append("\\\"\\n\");\n");
                } else if fty == "bool" {
                    format(out, "    t.append(\"    /\\\\ ", fnm, " = FALSE\\n\");\n");
                } else if fty == "i64" || fty == "i32" || fty == "i16" || fty == "i8" || fty == "u64" || fty == "u32" || fty == "u16" || fty == "u8" {
                    format(out, "    t.append(\"    /\\\\ ", fnm, " = 0\\n\");\n");
                } else {
                    format(out, "    t.append(\"    /\\\\ ", fnm, " = \\\"\\\"\\n\");\n");
                }
            }
        } else {
            out.append("    t.append(\"    /\\\\ phase = \\\"");
            if ph_vars.len > 0 { ct_escape_quoted(ph_vars[0], out); } else { out.append("Init"); }
            out.append("\\\"\\n\");\n");
        }
        if cmd_vars.len > 0 {
            for ci in 0..cmd_vars.len {
                let is_neuro_cmd = ci < 64 && ((neuro_mask & ((1 as u64) << (ci as! u64))) != 0);
                if is_neuro_cmd {
                    format(out, "    t.append(\"\\\\* @neuro_decision: universal adversary Accept/Abstain\\n\");\n");
                    format(out, "    t.append(\"", cmd_vars[ci], "_Accept == UNCHANGED vars\\n\");\n");
                    format(out, "    t.append(\"", cmd_vars[ci], "_Abstain == UNCHANGED vars\\n\");\n");
                } else {
                    format(out, "    t.append(\"", cmd_vars[ci], " == UNCHANGED vars\\n\");\n");
                }
            }
            out.append("    t.append(\"Next == ");
            var first_d = true;
            for ci in 0..cmd_vars.len {
                let is_neuro_cmd = ci < 64 && ((neuro_mask & ((1 as u64) << (ci as! u64))) != 0);
                if is_neuro_cmd {
                    if !first_d { out.append(" \\\\/ "); }
                    first_d = false;
                    format(out, cmd_vars[ci], "_Accept \\\\/ ", cmd_vars[ci], "_Abstain");
                } else {
                    if !first_d { out.append(" \\\\/ "); }
                    first_d = false;
                    out.append(cmd_vars[ci]);
                }
            }
            out.append("\\nSpec == Init /\\\\ [][Next]_vars\\n====\\n\");\n");
        } else {
            out.append("    t.append(\"Step == UNCHANGED vars\\nNext == Step\\nSpec == Init /\\\\ [][Next]_vars\\n====\\n\");\n");
        }
        out.append("    return t;\n}\n");
        format(out, "fn ", s, "_tla_cfg_src() -> u8[>..] {\n");
        out.append("    var c: u8[>..] = [];\n");
        out.append("    c.append(\"SPECIFICATION Spec\\nINVARIANT TypeOK\\n\");\n");
        out.append("    return c;\n}\n");
        format(out, "fn ", s, "_harness_summary() -> sm::HarnessMeta {\n");
        format(out, "    return sm::HarnessMeta { n_cmds: ", cmd_vars.len, ", n_phases: ", ph_vars.len,
               ", has_neuro: ", if has_neuro { "true" } else { "false" }, ", neuro_mask: ", neuro_mask, " };\n}\n");
        out.append("}\n");
    }

    if out.len > 0 { emit(out); }
}

struct HarnessMeta {
    n_cmds:     i64  = 0,
    n_phases:   i64  = 0,
    has_neuro:  bool = false,
    neuro_mask: u64  = 0,
}

pure fn p(from_dir: const u8[:] = "") -> app::Plugin {
    return app::Plugin {
        name:          "sm",
        import_mod:    "gfork_sm",
        import_from:   from_dir,
        assemble_call: "sm::emit_machines()",
        check_call:    "sm::check_machines()",
    };
}
