// Stage 32D: Unified Recursive Pattern Matching (`RPat`), Multi-Scrutinee `match`,
// 6-Site Irrefutable Destructuring, `#extract`, and `#bits` Lowering.
// Included directly from `src/typecheck_flow.h` (works in both modular TU & unity builds).
#pragma once

namespace goose {

// Evaluates a compile-time integer bound inside `RPat` (`RP_INT` / `RP_STR` range).
static inline bool PmEvalConstInt(TypeCheck &tc, Node *n, int64_t &out, bool &uns) {
    if (!n) return false;
    Val v;
    bool lit = false;
    set<VarDecl *> visiting;
    if (!tc.ConstIntValue(n, v, lit, visiting)) return false;
    out = v.ival;
    uns = v.uns;
    return true;
}

static inline int PmFieldIndex(const SStruct *st, string_view name) {
    for (size_t i = 0; i < st->fields.size(); i++)
        if (!st->fields[i].ispad && st->fields[i].name == name) return (int)i;
    return -1;
}

static inline bool PmMatchesStruct(TypeCheck &tc, const SStruct *st, string_view written, string_view ns) {
    if (written.empty()) return true;
    if (auto found = tc.ast.LookupStruct(written, ns)) return found == st;
    if (auto al = tc.ast.LookupAlias(written, ns); al && al->type && al->type->kind == TY_STRUCT)
        return al->type->struc->st == st;
    return st->qname == written || st->name == written;
}

static inline bool PmMatchesEnum(TypeCheck &tc, const SEnum *en, string_view written, string_view ns) {
    if (written.empty()) return true;
    if (auto found = tc.ast.LookupEnum(written, ns)) return found == en;
    if (auto al = tc.ast.LookupAlias(written, ns); al && al->type && al->type->kind == TY_ENUM)
        return al->type->enu->en == en;
    return en->qname == written || en->name == written;
}

static inline bool PmIsIntConstGlobal(TypeCheck &tc, string_view name, string_view ns) {
    auto g = tc.ast.LookupGlobal(name, ns);
    if (!g || g->isvar || g->defs.empty() || !g->defs[0]) return false;
    auto gt = g->defs[0]->type;
    return gt && IsIntT(tc.LoadType(gt));
}

// Extracts capture names from a flat `StrLit` pattern (for duplicate/OR/is-binding checks).
static inline void PmCollectFlatStrCaps(Ast &ast, const string &raw, vector<string_view> &out) {
    auto trim = [](string_view s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
        return s;
    };
    auto is_id = [](string_view s) {
        if (s.empty()) return false;
        auto c0 = s[0];
        if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_')) return false;
        for (size_t k = 1; k < s.size(); k++) {
            auto c = s[k];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
                return false;
        }
        return true;
    };
    for (size_t i = 0; i < raw.size(); ) {
        if (raw[i] == '$' && i + 2 < raw.size() && raw[i + 1] == '$' && raw[i + 2] == '{') { i += 3; continue; }
        if (raw[i] == '$' && i + 1 < raw.size() && raw[i + 1] == '$') { i += 2; continue; }
        if (raw[i] == '{' && i + 1 < raw.size() && raw[i + 1] == '{') { i += 2; continue; }
        if (raw[i] == '}' && i + 1 < raw.size() && raw[i + 1] == '}') { i += 2; continue; }
        if (raw[i] == '$' && i + 1 < raw.size() && raw[i + 1] == '{') {
            auto end = raw.find('}', i + 2);
            if (end == string::npos) break;
            string_view hole(raw.data() + i + 2, end - (i + 2));
            auto col = hole.find(':');
            auto nm = trim(col == string_view::npos ? hole : hole.substr(0, col));
            if (is_id(nm) && nm != "_") out.push_back(ast.Intern(string(nm)));
            i = end + 1;
            continue;
        }
        if (raw[i] == '{') {
            auto end = raw.find('}', i + 1);
            if (end != string::npos) {
                string_view nm(raw.data() + i + 1, end - (i + 1));
                if (is_id(nm)) {
                    if (nm != "_") out.push_back(ast.Intern(string(nm)));
                    i = end + 1;
                    continue;
                }
            }
        }
        i++;
    }
}

// Whether `p` is guaranteed to match statically for every value of type `t` (irrefutable).
// Used both for unconditional tail lowering in `match` and for 6-site irrefutable destructuring.
static inline bool PmIsIrrefutable(TypeCheck &tc, TypeExpr *t, const RPat *p) {
    if (!p) return true;
    auto bare = (t && t->kind == TY_REF) ? t->ref->sub : t;
    switch (p->kind) {
        case RP_WILD: return true;
        case RP_BIND: {
            if (!p->byref && bare) {
                if (bare->kind == TY_ENUM && bare->enu->en->FindVariant(p->name)) return false;
                if (IsIntT(tc.LoadType(bare)) && PmIsIntConstGlobal(tc, p->name, p->ns)) return false;
            }
            return true;
        }
        case RP_STRUCT: {
            if (!bare || (bare->kind != TY_STRUCT && bare->kind != TY_VARIANT)) return false;
            if (bare->kind == TY_STRUCT) {
                auto si = tc.GetStructInst(bare);
                if (!PmMatchesStruct(tc, si->st, p->type_name, p->ns)) return false;
                for (auto &f : p->fields) {
                    int fi = PmFieldIndex(si->st, f.name);
                    if (fi < 0 || fi >= (int)si->ftypes.size()) return false;
                    if (!PmIsIrrefutable(tc, si->ftypes[fi], f.pat)) return false;
                }
                return true;
            }
            if (!p->type_name.empty()) return false;
            auto en = bare->var->adt->enu->en;
            auto v = bare->var->variant;
            if (!v) return false;
            auto einst = tc.GetEnumInst(bare->var->adt);
            auto vi = en->VariantIndex(v);
            auto &vfts = einst->vftypes[vi];
            for (auto &f : p->fields) {
                int fi = -1;
                for (size_t k = 0; k < v->fields.size(); k++)
                    if (!v->fields[k].ispad && v->fields[k].name == f.name) { fi = (int)k; break; }
                if (fi < 0 || fi >= (int)vfts.size()) return false;
                if (!PmIsIrrefutable(tc, vfts[fi], f.pat)) return false;
            }
            return true;
        }
        case RP_NEWTYP: {
            if (!bare || bare->kind != TY_STRUCT || p->subs.empty()) return false;
            auto si = tc.GetStructInst(bare);
            if (!PmMatchesStruct(tc, si->st, p->name, p->ns) || si->st->fields.size() != p->subs.size()) return false;
            for (size_t k = 0; k < p->subs.size(); k++) {
                if (si->st->fields[k].name != cat("_", k)) return false;
                if (!PmIsIrrefutable(tc, si->ftypes[k], p->subs[k])) return false;
            }
            return true;
        }
        case RP_SLICE: {
            if (!bare || bare->kind != TY_ARRAY || bare->arr->akind != A_FIXED) return false;
            int64_t n = bare->arr->size;
            int64_t req = (int64_t)p->subs.size();
            if (!p->has_rest && n != req) return false;
            if (p->has_rest && n < req) return false;
            for (auto s : p->subs) if (!PmIsIrrefutable(tc, bare->arr->sub, s)) return false;
            return true;
        }
        case RP_TUPLE: return false;
        default: return false;
    }
}

// Converts a legacy flat `Pattern` (no `rpat`) into an equivalent `RPat` for mixed arms.
static inline RPat *PmFromLegacyPat(Ast &ast, const Pattern &pat, Line l) {
    if (pat.rpat) return pat.rpat;
    if (pat.kind == P_WILDCARD) return ast.NewRPat(l, RP_WILD);
    auto one = [&](const PatItem &pi) -> RPat * {
        if (Is<StrLit>(pi.lo)) {
            auto r = ast.NewRPat(pi.lo->line, RP_STR);
            r->lo = pi.lo;
            return r;
        }
        if (pi.hi || Is<IntLit>(pi.lo) || Is<Unary>(pi.lo)) {
            auto r = ast.NewRPat(pi.lo->line, RP_INT);
            r->lo = pi.lo;
            r->hi = pi.hi;
            r->inclusive = pi.inclusive;
            return r;
        }
        if (auto id = Is<Ident>(pi.lo)) {
            if (!pat.binder.empty()) {
                auto r = ast.NewRPat(id->line, RP_VARIANT);
                r->name = id->name;
                r->ns = id->ns;
                r->variantowner = pi.variantowner;
                auto b = ast.NewRPat(id->line, RP_BIND);
                b->name = pat.binder;
                b->byref = pat.byref;
                b->ns = id->ns;
                r->subs.push_back(b);
                return r;
            }
            auto r = ast.NewRPat(id->line, RP_BIND);
            r->name = id->name;
            r->ns = id->ns;
            r->variantowner = pi.variantowner;
            return r;
        }
        return ast.NewRPat(l, RP_WILD);
    };
    if (pat.items.size() == 1) return one(pat.items[0]);
    auto orp = ast.NewRPat(l, RP_OR);
    for (auto &pi : pat.items) orp->subs.push_back(one(pi));
    return orp;
}

// Shared struct/variant field resolver (checks type match, omitted fields, unknown fields, duplicate fields).
static inline void PmResolveStructFields(TypeCheck &tc, Node *at, TypeExpr *bare, const RPat *p,
                                         vector<TypeExpr *> &out_ftypes) {
    out_ftypes.clear();
    if (!bare || (bare->kind != TY_STRUCT && bare->kind != TY_VARIANT))
        tc.Error(at, cat("struct pattern cannot match non-struct type ", tc.TypeStr(bare)));
    set<string_view> seen_fields;
    if (bare->kind == TY_STRUCT) {
        auto si = tc.GetStructInst(bare);
        if (!PmMatchesStruct(tc, si->st, p->type_name, p->ns))
            tc.Error(at, cat("struct pattern ", p->type_name, " does not match type ", si->st->name));
        size_t real_fields = 0;
        for (auto &sf : si->st->fields) if (!sf.ispad) real_fields++;
        for (auto &f : p->fields) {
            if (!seen_fields.insert(f.name).second)
                tc.Error(at, cat("duplicate field ", f.name, " in struct pattern on ", si->st->name));
            int fi = PmFieldIndex(si->st, f.name);
            if (fi < 0) tc.Error(at, cat("struct ", si->st->name, " has no field ", f.name));
            out_ftypes.push_back(si->ftypes[fi]);
        }
        if (!p->has_rest && seen_fields.size() < real_fields)
            tc.Error(at, cat("struct pattern on ", si->st->name, " omits fields: list them or add `..`"));
        return;
    }
    auto en = bare->var->adt->enu->en;
    auto v = bare->var->variant;
    if (!v) tc.Error(at, "internal: null variant in struct pattern");
    if (!p->type_name.empty())
        tc.Error(at, cat("struct pattern expects ", p->type_name, ", got variant ", en->name, ".", v->name));
    auto einst = tc.GetEnumInst(bare->var->adt);
    auto vi = en->VariantIndex(v);
    auto &vfts = einst->vftypes[vi];
    for (auto &f : p->fields) {
        if (!seen_fields.insert(f.name).second)
            tc.Error(at, cat("duplicate field ", f.name, " in variant pattern on ", en->name, ".", v->name));
        int fi = -1;
        for (size_t k = 0; k < v->fields.size(); k++)
            if (!v->fields[k].ispad && v->fields[k].name == f.name) { fi = (int)k; break; }
        if (fi < 0) tc.Error(at, cat("variant ", en->name, ".", v->name, " has no field ", f.name));
        out_ftypes.push_back(vfts[fi]);
    }
    size_t real_vfields = 0;
    for (auto &vf : v->fields) if (!vf.ispad) real_vfields++;
    if (!p->has_rest && seen_fields.size() < real_vfields)
        tc.Error(at, cat("variant pattern on ", en->name, ".", v->name, " omits fields: list them or add `..`"));
}

// Validates that no pattern binds the same name twice and all `|` alternatives bind the same set of names.
// Threads resolved child types so nested enum variants and int const globals are not misclassified as binders.
static inline void PmCollectBindings(TypeCheck &tc, Node *at, TypeExpr *val_t, const RPat *p,
                                     set<string_view> &out, bool check_errors = true,
                                     bool is_top_tuple = false, const vector<TypeExpr *> *tuple_ts = nullptr) {
    if (!p || p->kind == RP_WILD) return;
    auto bare = (val_t && val_t->kind == TY_REF) ? val_t->ref->sub : val_t;
    auto add_bind = [&](string_view nm) {
        if (nm.empty() || nm == "_") return;
        if (!out.insert(nm).second && check_errors)
            tc.Error(at, cat("duplicate pattern binding name: ", nm));
    };
    if (p->kind == RP_BIND) {
        if (!p->byref && bare) {
            if (bare->kind == TY_ENUM && bare->enu->en->FindVariant(p->name)) return;
            if (IsIntT(tc.LoadType(bare)) && PmIsIntConstGlobal(tc, p->name, p->ns)) return;
        }
        add_bind(p->name);
        return;
    }
    if (p->kind == RP_OR) {
        if (p->subs.empty()) return;
        set<string_view> first_set;
        PmCollectBindings(tc, at, val_t, p->subs[0], first_set, check_errors);
        for (size_t i = 1; i < p->subs.size(); i++) {
            set<string_view> alt_set;
            PmCollectBindings(tc, at, val_t, p->subs[i], alt_set, check_errors);
            if (check_errors && alt_set != first_set)
                tc.Error(at, "alternatives of `|` pattern must bind the exact same set of variables");
            for (auto nm : alt_set) first_set.insert(nm);
        }
        for (auto nm : first_set) add_bind(nm);
        return;
    }
    if (p->kind == RP_TUPLE && is_top_tuple && tuple_ts) {
        for (size_t k = 0; k < p->subs.size() && k < tuple_ts->size(); k++)
            PmCollectBindings(tc, at, (*tuple_ts)[k], p->subs[k], out, check_errors);
        return;
    }
    if (p->kind == RP_SLICE) {
        if (p->rest_pos >= 0) add_bind(p->name);
        TypeExpr *et = (bare && bare->kind == TY_SLICE) ? bare->sub
                     : (bare && bare->kind == TY_ARRAY ? bare->arr->sub : nullptr);
        for (auto s : p->subs) PmCollectBindings(tc, at, et, s, out, check_errors);
        return;
    }
    if (p->kind == RP_STRUCT) {
        if (bare && bare->kind == TY_STRUCT) {
            auto si = tc.GetStructInst(bare);
            for (auto &f : p->fields) {
                int fi = PmFieldIndex(si->st, f.name);
                TypeExpr *ft = (fi >= 0 && fi < (int)si->ftypes.size()) ? si->ftypes[fi] : nullptr;
                PmCollectBindings(tc, at, ft, f.pat, out, check_errors);
            }
            return;
        }
        if (bare && bare->kind == TY_VARIANT && bare->var->variant) {
            auto en = bare->var->adt->enu->en;
            auto v = bare->var->variant;
            auto einst = tc.GetEnumInst(bare->var->adt);
            auto &vfts = einst->vftypes[en->VariantIndex(v)];
            for (auto &f : p->fields) {
                TypeExpr *ft = nullptr;
                for (size_t k = 0; k < v->fields.size(); k++)
                    if (!v->fields[k].ispad && v->fields[k].name == f.name && k < vfts.size()) { ft = vfts[k]; break; }
                PmCollectBindings(tc, at, ft, f.pat, out, check_errors);
            }
            return;
        }
        for (auto &f : p->fields) PmCollectBindings(tc, at, nullptr, f.pat, out, check_errors);
        return;
    }
    if (p->kind == RP_VARIANT) {
        TypeExpr *vt = nullptr;
        if (bare && bare->kind == TY_ENUM) {
            if (auto v = bare->enu->en->FindVariant(p->name))
                vt = tc.ast.VariantTypeOf(bare, v, p->line);
        }
        for (auto s : p->subs) PmCollectBindings(tc, at, vt, s, out, check_errors);
        return;
    }
    if (p->kind == RP_NEWTYP) {
        if (bare && bare->kind == TY_ENUM) {
            if (auto v = bare->enu->en->FindVariant(p->name)) {
                auto vt = tc.ast.VariantTypeOf(bare, v, p->line);
                for (auto s : p->subs) PmCollectBindings(tc, at, vt, s, out, check_errors);
                return;
            }
        }
        if (bare && bare->kind == TY_STRUCT) {
            auto si = tc.GetStructInst(bare);
            for (size_t k = 0; k < p->subs.size(); k++) {
                TypeExpr *ft = k < si->ftypes.size() ? si->ftypes[k] : nullptr;
                PmCollectBindings(tc, at, ft, p->subs[k], out, check_errors);
            }
            return;
        }
        for (auto s : p->subs) PmCollectBindings(tc, at, nullptr, s, out, check_errors);
        return;
    }
    if (p->kind == RP_STR) {
        if (p->strholes.empty()) {
            if (auto sl = Is<StrLit>(p->lo)) {
                vector<string_view> caps;
                PmCollectFlatStrCaps(tc.ast, sl->val, caps);
                for (auto nm : caps) add_bind(nm);
            }
            return;
        }
        for (auto &h : p->strholes) {
            TypeExpr *ht = nullptr;
            if (!h.builtin_type.empty()) {
                ht = h.builtin_type == "bool" ? tc.ast.booltype : tc.ast.inttypes[IS_I64];
            } else if (h.range_pat) {
                ht = tc.ast.inttypes[IS_I64];
            } else if (!h.ext) {
                ht = tc.ast.ConstOf(tc.ast.SliceOf(tc.ast.inttypes[IS_U8], h.line));
            }
            PmCollectBindings(tc, at, ht, h.sub, out, check_errors);
        }
        return;
    }
    if (p->kind == RP_BITS) {
        for (auto &bf : p->bitfields) {
            add_bind(bf.name);
            if (bf.sub) {
                TypeExpr *bt = (bf.spec == "bytes")
                    ? tc.ast.ConstOf(tc.ast.SliceOf(tc.ast.inttypes[IS_U8], bf.line))
                    : tc.ast.inttypes[IS_U64];
                PmCollectBindings(tc, at, bt, bf.sub, out, check_errors);
            }
        }
        return;
    }
}

GOOSE_IMPL bool TypeCheck::PatHasBindings(Node *at, TypeExpr *t, const RPat *p) {
    set<string_view> binds;
    PmCollectBindings(*this, at, t, p, binds, false);
    return !binds.empty();
}

// Helper: emits irrefutable destructuring `VarDecl`s for `val_expr` into `out_stmts`.
// Used by 6-site irrefutable destructuring (`let`/`var`, `for`, `fn`/Case-Fn params, closures).
static inline void PmEmitIrrefutableImpl(TypeCheck &tc, Node *val_expr, TypeExpr *val_t,
                                         const RPat *p, bool is_var, bool top_byref,
                                         string_view ns, set<string_view> &seen_b,
                                         vector<Node *> &out_stmts) {
    if (!p || p->kind == RP_WILD) return;
    auto &ast = tc.ast;
    auto bare = (val_t && val_t->kind == TY_REF) ? val_t->ref->sub : val_t;
    auto mk_var = [&](Line vl, string_view nm, Node *init, bool var_flag, bool ref_flag) {
        if (!seen_b.insert(nm).second)
            tc.Error(val_expr, cat("duplicate destructuring binding name: ", nm));
        auto vd = ast.New<VarDecl>(vl, var_flag);
        vd->names.push_back(nm);
        vd->inits.push_back(init);
        vd->byref = ref_flag;
        vd->ns = ns;
        out_stmts.push_back(vd);
    };
    if (p->kind == RP_BIND) {
        if (p->name == "_") return;
        mk_var(p->line, p->name, val_expr->Clone(ast), is_var, top_byref || p->byref);
        return;
    }
    if (p->kind == RP_STRUCT) {
        vector<TypeExpr *> ftypes;
        PmResolveStructFields(tc, val_expr, bare, p, ftypes);
        for (size_t k = 0; k < p->fields.size(); k++) {
            auto &f = p->fields[k];
            auto dot = ast.New<Dot>(f.line, val_expr->Clone(ast), f.name, ns);
            PmEmitIrrefutableImpl(tc, dot, ftypes[k], f.pat, is_var, top_byref, ns, seen_b, out_stmts);
        }
        return;
    }
    if (p->kind == RP_NEWTYP) {
        if (!bare || bare->kind != TY_STRUCT || p->subs.empty())
            tc.Error(val_expr, cat("newtype/tuple pattern ", p->name, "(...) does not match type ", tc.TypeStr(val_t)));
        auto si = tc.GetStructInst(bare);
        bool ok_pos = (PmMatchesStruct(tc, si->st, p->name, p->ns) && si->st->fields.size() == p->subs.size());
        for (size_t k = 0; ok_pos && k < p->subs.size(); k++)
            if (si->st->fields[k].name != cat("_", k)) ok_pos = false;
        if (!ok_pos)
            tc.Error(val_expr, cat("newtype/tuple pattern ", p->name, "(...) expects positional struct ", si->st->name));
        for (size_t k = 0; k < p->subs.size(); k++) {
            auto dot = ast.New<Dot>(p->line, val_expr->Clone(ast), ast.Intern(cat("_", k)), ns);
            PmEmitIrrefutableImpl(tc, dot, si->ftypes[k], p->subs[k], is_var, top_byref, ns, seen_b, out_stmts);
        }
        return;
    }
    if (p->kind == RP_SLICE) {
        if (!bare || bare->kind != TY_ARRAY || bare->arr->akind != A_FIXED)
            tc.Error(val_expr, "cannot irrefutably destructure dynamic slice in let/for/fn: use `guard x is [...] else` or `match`");
        int64_t n = bare->arr->size;
        int64_t prefix = p->rest_pos >= 0 ? p->rest_pos : (int64_t)p->subs.size();
        int64_t suffix = p->rest_pos >= 0 ? ((int64_t)p->subs.size() - p->rest_pos) : 0;
        if (!p->has_rest && n != prefix)
            tc.Error(val_expr, cat("array pattern has ", prefix, " element(s), expected ", n));
        if (p->has_rest && n < prefix + suffix)
            tc.Error(val_expr, cat("array pattern requires at least ", prefix + suffix, " elements, array has ", n));
        auto et = bare->arr->sub;
        for (int64_t k = 0; k < prefix; k++) {
            auto idx = ast.New<Index>(p->subs[k]->line, val_expr->Clone(ast), ast.New<IntLit>(p->line, k));
            PmEmitIrrefutableImpl(tc, idx, et, p->subs[k], is_var, top_byref, ns, seen_b, out_stmts);
        }
        if (p->rest_pos >= 0 && !p->name.empty()) {
            auto sl = ast.New<SliceExpr>(p->line, val_expr->Clone(ast));
            sl->lo = ast.New<IntLit>(p->line, prefix);
            sl->hi = ast.New<IntLit>(p->line, n - suffix);
            mk_var(p->line, p->name, sl, is_var, false);
        }
        for (int64_t k = 0; k < suffix; k++) {
            auto idx = ast.New<Index>(p->subs[prefix + k]->line, val_expr->Clone(ast),
                                      ast.New<IntLit>(p->line, n - suffix + k));
            PmEmitIrrefutableImpl(tc, idx, et, p->subs[prefix + k], is_var, top_byref, ns, seen_b, out_stmts);
        }
        return;
    }
    tc.Error(val_expr, "pattern is refutable and cannot be used here: use `guard x is Pat else` or `match`");
}

static inline void PmEmitIrrefutable(TypeCheck &tc, Node *val_expr, TypeExpr *val_t,
                                     const RPat *p, bool is_var, bool top_byref,
                                     string_view ns, vector<Node *> &out_stmts) {
    set<string_view> seen_b;
    PmEmitIrrefutableImpl(tc, val_expr, val_t, p, is_var, top_byref, ns, seen_b, out_stmts);
}

// Checks if `t` is a byte slice or u8 array (same rule as flat `CheckMatch`).
static inline bool PmIsBytes(TypeExpr *t) {
    if (!t) return false;
    if (t->kind == TY_SLICE && IsU8(t->sub)) return true;
    if (t->kind == TY_ARRAY && IsU8(t->arr->sub)) return true;
    if (IsPlainRef(t) && t->ref->sub->kind == TY_ARRAY && IsU8(t->ref->sub->arr->sub)) return true;
    if (IsPlainRef(t) && t->ref->sub->kind == TY_SLICE && IsU8(t->ref->sub->sub)) return true;
    return false;
}

// Lowers a rich / multi-scrutinee / nested / struct / slice / `#bits` / `#extract` MatchExpr into
// checked Goose AST (`m->lowered`) with O(1) enum+StrPat fast specialization and O(N) linear AST size.
GOOSE_IMPL Val TypeCheck::LowerRichMatch(MatchExpr *m, TypeExpr *expected, bool wantvalue) {
    auto line = m->line;
    auto ns = frames.empty() ? string_view {} : (frames.back().sf ? frames.back().sf->ns : string_view {});
    vector<Node *> scrut_nodes = { m->scrutinee };
    for (auto s : m->extra_scrutinees) scrut_nodes.push_back(s);
    size_t nscrut = scrut_nodes.size();

    // Probe scrutinee types in a clean snapshot so we don't mutate flow state twice.
    vector<TypeExpr *> stypes(nscrut, nullptr);
    vector<bool> s_is_lval(nscrut, false);
    {
        auto snap = SaveFlow();
        for (size_t i = 0; i < nscrut; i++) {
            auto probe = scrut_nodes[i]->Clone(ast);
            FlagScope rs(inreturn, false);
            DestScope ds(*this, Dest {});
            auto sv = CheckV(probe, nullptr);
            stypes[i] = sv.type;
            if (IsPlainRef(sv.type)) {
                s_is_lval[i] = !sv.Any([](const RootAlt &a) { return IsTemp(a.root); });
            } else if (sv.lvalue) {
                try {
                    auto lv = CheckLValue(scrut_nodes[i]->Clone(ast));
                    s_is_lval[i] = !lv.Any([](const RootAlt &a) { return IsTemp(a.root); });
                } catch (CompileError &) {
                    s_is_lval[i] = false;
                }
            }
        }
        RestoreFlow(snap);
    }

    int tmp_seq = 0;
    auto fresh = [&](const char *pfx) -> string_view {
        return ast.Intern(cat("__pm_", pfx, "_", tmp_seq++));
    };
    auto mk_id = [&](Line l, string_view nm) -> Ident * {
        return ast.New<Ident>(l, nm, ns);
    };

    // ---- O(1) Fast Specialization: `match enum_s, str_s` -> outer `match __s0` -> inner `match __s1`! ----
    // Compiles `match r.method(), r.path()` directly into `switch (tag)` -> `switch (len)` -> byte-trie + `gs_pm_le64`!
    auto enum_of = [&](TypeExpr *t) -> TypeExpr * {
        if (!t) return nullptr;
        if (t->kind == TY_ENUM) return t;
        if (t->kind == TY_REF && !t->ref->optional && t->ref->sub->kind == TY_ENUM) return t->ref->sub;
        return nullptr;
    };
    if (nscrut == 2 && enum_of(stypes[0]) && PmIsBytes(stypes[1])) {
        auto et0 = enum_of(stypes[0]);
        auto en0 = GetEnumInst(et0)->en;
        bool can_split = true;
        // Every arm must have RP_TUPLE of size 2 where pos-0 is unit variant(s) / RP_OR of unit variants / RP_WILD,
        // and pos-1 is a flat StrPat or RP_WILD.
        struct SplitArm {
            vector<int> vidxs; // empty if wildcard
            bool wild0 = false;
            Pattern pat1;
            Node *guard = nullptr;
            Node *body = nullptr;
        };
        vector<SplitArm> split_arms;
        for (auto &arm : m->arms) {
            auto rp = arm.pat.rpat;
            if (!rp || rp->kind != RP_TUPLE || rp->subs.size() != 2) { can_split = false; break; }
            SplitArm sa;
            sa.guard = arm.guard;
            sa.body = arm.body;
            auto p0 = rp->subs[0];
            auto collect_v = [&](const RPat *vp) -> bool {
                if (vp->kind == RP_WILD) { sa.wild0 = true; return true; }
                if (vp->kind == RP_BIND && !vp->byref) {
                    auto v = en0->FindVariant(vp->name);
                    if (!v) return false;
                    sa.vidxs.push_back(en0->VariantIndex(v));
                    return true;
                }
                if (vp->kind == RP_VARIANT && vp->subs.empty()) {
                    if (!PmMatchesEnum(*this, en0, vp->type_name, vp->ns)) return false;
                    auto v = en0->FindVariant(vp->name);
                    if (!v) return false;
                    sa.vidxs.push_back(en0->VariantIndex(v));
                    return true;
                }
                return false;
            };
            if (p0->kind == RP_OR) {
                for (auto s : p0->subs) if (!collect_v(s)) { can_split = false; break; }
            } else {
                if (!collect_v(p0)) can_split = false;
            }
            if (!can_split) break;
            auto p1 = rp->subs[1];
            auto to_str_pat = [&](const RPat *sp, Pattern &out) -> bool {
                if (sp->kind == RP_WILD) { out.kind = P_WILDCARD; return true; }
                if (sp->kind == RP_STR && sp->strholes.empty()) {
                    out.kind = P_LIST;
                    out.items.push_back({ sp->lo, nullptr, false, nullptr });
                    return true;
                }
                if (sp->kind == RP_OR) {
                    out.kind = P_LIST;
                    for (auto sub : sp->subs) {
                        if (sub->kind != RP_STR || !sub->strholes.empty()) return false;
                        // Flat `P_LIST` with >1 items cannot bind captures; fall back to `LowerRichMatch`.
                        if (auto sl = Is<StrLit>(sub->lo); !sl || sl->val.find('{') != string::npos) return false;
                        out.items.push_back({ sub->lo, nullptr, false, nullptr });
                    }
                    return true;
                }
                return false;
            };
            if (!to_str_pat(p1, sa.pat1)) { can_split = false; break; }
            split_arms.push_back(std::move(sa));
        }
        if (can_split) {
            auto blk = ast.New<Block>(line);
            auto s0_nm = fresh("s0"), s1_nm = fresh("s1");
            auto vd0 = ast.New<VarDecl>(line, false);
            vd0->names.push_back(s0_nm);
            vd0->inits.push_back(scrut_nodes[0]);
            vd0->byref = IsPlainRef(stypes[0]);
            vd0->ns = ns;
            auto vd1 = ast.New<VarDecl>(line, false);
            vd1->names.push_back(s1_nm);
            vd1->inits.push_back(scrut_nodes[1]);
            vd1->byref = s_is_lval[1] && stypes[1] && stypes[1]->kind == TY_ARRAY;
            vd1->ns = ns;
            blk->stmts.push_back(vd0);
            blk->stmts.push_back(vd1);
            auto outer_m = ast.New<MatchExpr>(line, mk_id(line, s0_nm));
            for (size_t vi = 0; vi < en0->variants.size(); vi++) {
                auto inner_m = ast.New<MatchExpr>(line, mk_id(line, s1_nm));
                set<string> cov_exact;
                for (auto &sa : split_arms) {
                    bool hit = sa.wild0;
                    if (!hit) {
                        for (int idx : sa.vidxs) if (idx == (int)vi) { hit = true; break; }
                    }
                    if (!hit) continue;
                    MatchArm ia;
                    ia.pat = sa.pat1;
                    if (ia.pat.kind == P_LIST) {
                        vector<PatItem> kept;
                        for (auto &pi : ia.pat.items) {
                            auto sl = Is<StrLit>(pi.lo);
                            bool is_exact = sl && sl->val.find('{') == string::npos;
                            if (is_exact && cov_exact.count(sl->val)) continue;
                            PatItem npi = pi;
                            npi.lo = pi.lo ? pi.lo->Clone(ast) : nullptr;
                            kept.push_back(npi);
                            if (is_exact && !sa.guard) cov_exact.insert(sl->val);
                        }
                        if (kept.empty()) continue;
                        ia.pat.items = std::move(kept);
                    }
                    ia.guard = sa.guard ? sa.guard->Clone(ast) : nullptr;
                    ia.body = sa.body ? sa.body->Clone(ast) : nullptr;
                    inner_m->arms.push_back(std::move(ia));
                    if (sa.pat1.kind == P_WILDCARD && !sa.guard) break;
                }
                if (inner_m->arms.empty())
                    Error(m, cat("match does not cover variant ", en0->name, ".", en0->variants[vi].name));
                MatchArm oa;
                oa.pat.kind = P_LIST;
                oa.pat.items.push_back({ ast.New<Ident>(line, en0->variants[vi].name, ns), nullptr, false, nullptr });
                oa.body = inner_m;
                outer_m->arms.push_back(std::move(oa));
            }
            if (wantvalue) blk->tail = outer_m;
            else blk->stmts.push_back(outer_m);
            m->lowered = blk;
            NodeScope ns_scope(*this, blk);
            auto res = CheckBlockVal(blk, expected, wantvalue);
            m->exprtype = res.type ? res.type : ast.voidtype;
            return res;
        }
    }

    // ---- General Unified Recursive Lowering (`EarlyBlock(pm_block = true)` + `EmitPat`) ----
    auto outer = ast.New<Block>(line);
    vector<string_view> snames(nscrut);
    for (size_t i = 0; i < nscrut; i++) {
        snames[i] = fresh("s");
        bool want_ref = false;
        if (s_is_lval[i]) {
            for (auto &arm : m->arms) {
                auto rp = PmFromLegacyPat(ast, arm.pat, line);
                const RPat *sub = (nscrut == 1) ? rp : (rp->kind == RP_TUPLE && i < rp->subs.size() ? rp->subs[i] : nullptr);
                if (RPatHasByRef(sub)) { want_ref = true; break; }
            }
        }
        auto vd = ast.New<VarDecl>(line, false);
        vd->names.push_back(snames[i]);
        vd->inits.push_back(scrut_nodes[i]);
        bool borrow_arr = s_is_lval[i] && stypes[i] && stypes[i]->kind == TY_ARRAY;
        vd->byref = want_ref || borrow_arr || (IsPlainRef(stypes[i]) && stypes[i]->ref->sub->kind != TY_INT);
        vd->ns = ns;
        outer->stmts.push_back(vd);
    }

    // Shared extractor return-type prober (reused by `StrPat` `${pat: ext}` and `#extract`).
    auto probe_call_rets = [&](Line pl, Call *ecall, string_view arg_nm, TypeExpr *arg_t) -> vector<TypeExpr *> {
        vector<TypeExpr *> rts;
        auto snap = SaveFlow();
        PushScope(SK_PLAIN);
        auto dummy = ResetLocal(nullptr);
        dummy->name = arg_nm; dummy->type = arg_t;
        dummy->line = pl; dummy->depth = CurDepth();
        dummy->ownerspec = frames.back().spec; dummy->assigned = dummy->maybeassigned = true;
        vars.push_back(dummy);
        {
            FlagScope rs(inreturn, false);
            DestScope ds(*this, Dest {});
            auto pc = (Call *)ecall->Clone(ast);
            auto pv = CheckV(pc, nullptr);
            if (!pc->rettypes.empty()) rts = pc->rettypes;
            else if (pv.type && pv.type->kind != TY_VOID) rts.push_back(pv.type);
        }
        PopScope();
        RestoreFlow(snap);
        return rts;
    };

    // Helper to build an arm exit block (`Break(pm_exit=true, body)`), always cloning `body` for `RP_OR` safety.
    auto mk_exit = [&](Line al, Node *body) -> Block * {
        auto b = ast.New<Block>(al);
        auto bclone = body->Clone(ast);
        if (wantvalue) {
            auto brk = ast.New<Break>(al, bclone);
            brk->pm_exit = true;
            b->stmts.push_back(brk);
        } else {
            b->stmts.push_back(bclone);
            auto brk = ast.New<Break>(al, nullptr);
            brk->pm_exit = true;
            b->stmts.push_back(brk);
        }
        return b;
    };

    // Core recursive pattern emitter: appends check/bind statements to `dst`, running `cont(inner_blk)` on match!
    function<void(Node *, TypeExpr *, const RPat *, Block *, function<void(Block *)>)> emit_pat =
        [&](Node *val_expr, TypeExpr *val_t, const RPat *p, Block *dst, function<void(Block *)> cont) {
            if (!p || p->kind == RP_WILD) { cont(dst); return; }
            auto pl = p->line;
            auto bare = (val_t && val_t->kind == TY_REF) ? val_t->ref->sub : val_t;

            if (p->kind == RP_BIND) {
                // Disambiguate against enum variant or int const global when not `&x`.
                if (!p->byref && bare && bare->kind == TY_ENUM) {
                    if (bare->enu->en->FindVariant(p->name)) {
                        RPat vp;
                        vp.line = pl; vp.kind = RP_VARIANT; vp.name = p->name; vp.ns = p->ns;
                        emit_pat(val_expr, val_t, &vp, dst, cont);
                        return;
                    }
                }
                if (!p->byref && bare && IsIntT(LoadType(bare)) && PmIsIntConstGlobal(*this, p->name, p->ns)) {
                    auto cond = ast.New<Binary>(pl, T_EQ, val_expr->Clone(ast),
                                                ast.New<Ident>(pl, p->name, p->ns));
                    auto tb = ast.New<Block>(pl);
                    cont(tb);
                    dst->stmts.push_back(ast.New<IfExpr>(pl, cond, tb, nullptr));
                    return;
                }
                if (p->name != "_") {
                    auto vd = ast.New<VarDecl>(pl, false);
                    vd->names.push_back(p->name);
                    vd->inits.push_back(val_expr->Clone(ast));
                    vd->byref = p->byref;
                    vd->ns = ns;
                    dst->stmts.push_back(vd);
                }
                cont(dst);
                return;
            }

            if (p->kind == RP_BOOL) {
                auto cond = ast.New<Binary>(pl, T_EQ, val_expr->Clone(ast), ast.New<BoolLit>(pl, p->bool_val));
                auto tb = ast.New<Block>(pl);
                cont(tb);
                dst->stmts.push_back(ast.New<IfExpr>(pl, cond, tb, nullptr));
                return;
            }

            if (p->kind == RP_INT) {
                Node *cond = nullptr;
                if (!p->hi) {
                    cond = ast.New<Binary>(pl, T_EQ, val_expr->Clone(ast), p->lo->Clone(ast));
                } else {
                    auto ge = ast.New<Binary>(pl, T_GTEQ, val_expr->Clone(ast), p->lo->Clone(ast));
                    auto hi_op = p->inclusive ? T_LTEQ : T_LT;
                    auto le = ast.New<Binary>(pl, hi_op, val_expr->Clone(ast), p->hi->Clone(ast));
                    cond = ast.New<Binary>(pl, T_ANDAND, ge, le);
                }
                auto tb = ast.New<Block>(pl);
                cont(tb);
                dst->stmts.push_back(ast.New<IfExpr>(pl, cond, tb, nullptr));
                return;
            }

            if (p->kind == RP_STR) {
                if (!PmIsBytes(val_t))
                    Error(m, cat("string pattern cannot match value of type ", TypeStr(val_t)));
                if (p->strholes.empty()) {
                    // Reuse flat O(1) `StrPat` directly via 2-arm inner `MatchExpr`!
                    auto im = ast.New<MatchExpr>(pl, val_expr->Clone(ast));
                    MatchArm hit;
                    hit.pat.kind = P_LIST;
                    hit.pat.items.push_back({ p->lo->Clone(ast), nullptr, false, nullptr });
                    auto tb = ast.New<Block>(pl);
                    cont(tb);
                    hit.body = tb;
                    MatchArm miss;
                    miss.pat.kind = P_WILDCARD;
                    miss.generated = true;
                    miss.body = ast.New<Block>(pl);
                    im->arms.push_back(std::move(hit));
                    im->arms.push_back(std::move(miss));
                    dst->stmts.push_back(im);
                    return;
                }
                // Recursive `${pat: ext}` string pattern! Build synthetic flat string with `${__pm_shK}` holes.
                string flat_str;
                auto append_lit = [&](const string &lit) {
                    for (size_t k = 0; k < lit.size(); ) {
                        if (lit[k] == '$' && k + 1 < lit.size() && lit[k + 1] == '{') {
                            flat_str += "$${"; k += 2;
                        } else if (lit[k] == '$') { flat_str += "$$"; k++; }
                        else if (lit[k] == '{') { flat_str += "{{"; k++; }
                        else if (lit[k] == '}') { flat_str += "}}"; k++; }
                        else { flat_str.push_back(lit[k]); k++; }
                    }
                };
                vector<string_view> sh_names;
                for (size_t hi = 0; hi < p->strholes.size(); hi++) {
                    append_lit(p->strlits[hi]);
                    auto nm = fresh("sh");
                    sh_names.push_back(nm);
                    Append(flat_str, "${", nm, "}");
                }
                append_lit(p->strlits.back());
                auto im = ast.New<MatchExpr>(pl, val_expr->Clone(ast));
                MatchArm hit;
                hit.pat.kind = P_LIST;
                hit.pat.items.push_back({ ast.New<StrLit>(pl, flat_str, false), nullptr, false, nullptr });
                auto tb = ast.New<Block>(pl);
                // Chain each hole's extraction + recursive `emit_pat`.
                auto slice_t = ast.ConstOf(ast.SliceOf(ast.inttypes[IS_U8], pl));
                function<void(size_t, Block *)> chain_holes = [&](size_t hi, Block *cur) {
                    if (hi >= p->strholes.size()) { cont(cur); return; }
                    auto &h = p->strholes[hi];
                    auto sh_id = mk_id(h.line, sh_names[hi]);
                    if (!h.builtin_type.empty() || h.range_pat) {
                        // Builtin scalar parse or int range via inner 2-arm `StrPat`.
                        auto pv = fresh("pv");
                        string spec;
                        if (!h.builtin_type.empty()) {
                            spec = cat("${", pv, ": ", h.builtin_type, "}");
                        } else {
                            int64_t rlo = 0, rhi = 0; bool ul = false, uh = false;
                            if (!PmEvalConstInt(*this, h.range_pat->lo, rlo, ul) ||
                                !PmEvalConstInt(*this, h.range_pat->hi, rhi, uh))
                                Error(m, "integer constant expected in string pattern range");
                            if (ul || uh) Error(m, "string pattern range bounds must fit in signed i64");
                            if (!h.range_pat->inclusive && rhi == INT64_MIN)
                                Error(m, "empty integer range in string pattern");
                            spec = cat("${", pv, ": ", rlo, h.range_pat->inclusive ? "..=" : "..", rhi, "}");
                        }
                        auto pm = ast.New<MatchExpr>(h.line, sh_id);
                        MatchArm pa;
                        pa.pat.kind = P_LIST;
                        pa.pat.items.push_back({ ast.New<StrLit>(h.line, spec, false), nullptr, false, nullptr });
                        auto inner = ast.New<Block>(h.line);
                        TypeExpr *pt = ast.inttypes[IS_I64];
                        if (h.builtin_type == "u64") pt = ast.inttypes[IS_U64];
                        else if (h.builtin_type == "i32") pt = ast.inttypes[IS_I32];
                        else if (h.builtin_type == "u32") pt = ast.inttypes[IS_U32];
                        else if (h.builtin_type == "i16") pt = ast.inttypes[IS_I16];
                        else if (h.builtin_type == "u16") pt = ast.inttypes[IS_U16];
                        else if (h.builtin_type == "i8") pt = ast.inttypes[IS_I8];
                        else if (h.builtin_type == "u8") pt = ast.inttypes[IS_U8];
                        else if (h.builtin_type == "bool") pt = ast.booltype;
                        emit_pat(mk_id(h.line, pv), pt, h.sub, inner, [&](Block *b2) { chain_holes(hi + 1, b2); });
                        pa.body = inner;
                        MatchArm pmiss;
                        pmiss.pat.kind = P_WILDCARD; pmiss.generated = true; pmiss.body = ast.New<Block>(h.line);
                        pm->arms.push_back(std::move(pa));
                        pm->arms.push_back(std::move(pmiss));
                        cur->stmts.push_back(pm);
                        return;
                    }
                    if (h.ext) {
                        // Build call `ext(sh_id)` (or if `h.ext` is `fn(extra...)`, prepend `sh_id` -> `fn(sh_id, extra...)`).
                        Call *ecall = nullptr;
                        if (auto c0 = Is<Call>(h.ext)) {
                            ecall = (Call *)c0->Clone(ast);
                            ecall->args.insert(ecall->args.begin(), sh_id);
                        } else {
                            ecall = ast.New<Call>(h.line, h.ext->Clone(ast));
                            ecall->args.push_back(sh_id);
                        }
                        // Probe extractor return type(s): `(T, bool)` (fallible) vs `T` (total)!
                        auto rts = probe_call_rets(h.line, ecall, sh_names[hi], slice_t);
                        if (rts.size() == 2 && rts[1]->kind == TY_BOOL) {
                            auto ev_nm = fresh("ev"), ok_nm = fresh("ok");
                            auto vd = ast.New<VarDecl>(h.line, false);
                            vd->names = { ev_nm, ok_nm };
                            vd->inits.push_back(ecall);
                            vd->ns = ns;
                            cur->stmts.push_back(vd);
                            auto okb = ast.New<Block>(h.line);
                            emit_pat(mk_id(h.line, ev_nm), rts[0], h.sub, okb, [&](Block *b2) { chain_holes(hi + 1, b2); });
                            cur->stmts.push_back(ast.New<IfExpr>(h.line, mk_id(h.line, ok_nm), okb, nullptr));
                        } else if (rts.size() == 1) {
                            auto ev_nm = fresh("ev");
                            auto vd = ast.New<VarDecl>(h.line, false);
                            vd->names.push_back(ev_nm);
                            vd->inits.push_back(ecall);
                            vd->ns = ns;
                            cur->stmts.push_back(vd);
                            emit_pat(mk_id(h.line, ev_nm), rts[0], h.sub, cur, [&](Block *b2) { chain_holes(hi + 1, b2); });
                        } else {
                            Error(m, "string pattern extractor must return `(T, bool)` or `T`");
                        }
                        return;
                    }
                    emit_pat(sh_id, slice_t, h.sub, cur, [&](Block *b2) { chain_holes(hi + 1, b2); });
                };
                chain_holes(0, tb);
                hit.body = tb;
                MatchArm miss;
                miss.pat.kind = P_WILDCARD; miss.generated = true; miss.body = ast.New<Block>(pl);
                im->arms.push_back(std::move(hit));
                im->arms.push_back(std::move(miss));
                dst->stmts.push_back(im);
                return;
            }

            if (p->kind == RP_VARIANT) {
                auto et = enum_of(val_t);
                if (!et) Error(m, cat("variant pattern ", p->name, " cannot match non-enum type ", TypeStr(val_t)));
                auto en = GetEnumInst(et)->en;
                if (!PmMatchesEnum(*this, en, p->type_name, p->ns))
                    Error(m, cat("variant pattern ", p->type_name, ".", p->name, " does not match enum ", en->name));
                auto v = en->FindVariant(p->name);
                if (!v) Error(m, cat("enum ", en->name, " has no variant named ", p->name));
                auto vt = ast.VariantTypeOf(et, v, pl);
                auto im = ast.New<MatchExpr>(pl, val_expr->Clone(ast));
                MatchArm hit;
                hit.pat.kind = P_LIST;
                hit.pat.items.push_back({ ast.New<Ident>(pl, p->name, ns), nullptr, false, p->variantowner });
                auto tb = ast.New<Block>(pl);
                if (!p->subs.empty()) {
                    bool need_ref = RPatHasByRef(p->subs[0]);
                    if (need_ref && !et->enu->varmode)
                        Error(m, cat("cannot bind payload of fixed-mode enum ", en->name, " by reference (&)"));
                    auto vp_nm = fresh("vp");
                    hit.pat.binder = vp_nm;
                    hit.pat.byref = need_ref;
                    auto vpt = need_ref ? ast.RefTo(vt, pl) : vt;
                    emit_pat(mk_id(pl, vp_nm), vpt, p->subs[0], tb, cont);
                } else {
                    cont(tb);
                }
                hit.body = tb;
                MatchArm miss;
                miss.pat.kind = P_WILDCARD; miss.generated = true; miss.body = ast.New<Block>(pl);
                im->arms.push_back(std::move(hit));
                im->arms.push_back(std::move(miss));
                dst->stmts.push_back(im);
                return;
            }

            if (p->kind == RP_STRUCT) {
                vector<TypeExpr *> ftypes;
                PmResolveStructFields(*this, m, bare, p, ftypes);
                function<void(size_t, Block *)> chain_f = [&](size_t fi_i, Block *cur) {
                    if (fi_i >= p->fields.size()) { cont(cur); return; }
                    auto &f = p->fields[fi_i];
                    auto dot = ast.New<Dot>(f.line, val_expr->Clone(ast), f.name, ns);
                    emit_pat(dot, ftypes[fi_i], f.pat, cur, [&](Block *b2) { chain_f(fi_i + 1, b2); });
                };
                chain_f(0, dst);
                return;
            }

            if (p->kind == RP_NEWTYP) {
                // Case A: Enum variant `Some(sub)`
                if (auto et = enum_of(val_t)) {
                    if (et->enu->en->FindVariant(p->name)) {
                        if (p->subs.size() > 1)
                            Error(m, cat("enum variant pattern ", p->name, "(...) takes at most 1 payload pattern"));
                        RPat vp;
                        vp.line = pl; vp.kind = RP_VARIANT; vp.name = p->name; vp.ns = p->ns;
                        vp.subs = p->subs;
                        emit_pat(val_expr, val_t, &vp, dst, cont);
                        return;
                    }
                }
                // Case B: Positional newtype / tuple struct `Kr(sub)` or `Pair(a, b)`
                if (bare && bare->kind == TY_STRUCT && !p->subs.empty()) {
                    auto si = GetStructInst(bare);
                    bool ok_pos = (PmMatchesStruct(*this, si->st, p->name, p->ns) && si->st->fields.size() == p->subs.size());
                    for (size_t k = 0; ok_pos && k < p->subs.size(); k++)
                        if (si->st->fields[k].name != cat("_", k)) ok_pos = false;
                    if (ok_pos) {
                        function<void(size_t, Block *)> chain_nt = [&](size_t k, Block *cur) {
                            if (k >= p->subs.size()) { cont(cur); return; }
                            auto dot = ast.New<Dot>(pl, val_expr->Clone(ast), ast.Intern(cat("_", k)), ns);
                            emit_pat(dot, si->ftypes[k], p->subs[k], cur, [&](Block *b2) { chain_nt(k + 1, b2); });
                        };
                        chain_nt(0, dst);
                        return;
                    }
                }
                // Case C: `#extract` user extractor function `MyExtract(a, b)` -> `(T0, T1, bool)` or `(T0, bool)` or `T0`
                auto &cands = ast.LookupFunctions(p->name, p->ns);
                bool has_ext = false;
                for (auto sf : cands) if (HasNote(sf->notes, "extract")) { has_ext = true; break; }
                if (!has_ext)
                    Error(m, cat("pattern ", p->name, "(...) is not a variant, newtype, or `#extract` function"));
                auto ecall = ast.New<Call>(pl, ast.New<Ident>(pl, p->name, p->ns));
                ecall->args.push_back(val_expr->Clone(ast));
                auto probe_nm = fresh("exprobe");
                auto pc = ast.New<Call>(pl, ast.New<Ident>(pl, p->name, p->ns));
                pc->args.push_back(mk_id(pl, probe_nm));
                auto rts = probe_call_rets(pl, pc, probe_nm, val_t);
                bool fallible = (rts.size() == p->subs.size() + 1 && rts.back()->kind == TY_BOOL);
                bool total = (rts.size() == p->subs.size());
                if (!fallible && !total)
                    Error(m, cat("`#extract` function ", p->name, " return arity (", rts.size(),
                                 ") does not match ", p->subs.size(), " pattern argument(s)"));
                vector<string_view> enames;
                auto vd = ast.New<VarDecl>(pl, false);
                for (size_t k = 0; k < p->subs.size(); k++) {
                    auto nm = fresh("ex");
                    enames.push_back(nm);
                    vd->names.push_back(nm);
                }
                string_view ok_nm;
                if (fallible) { ok_nm = fresh("exok"); vd->names.push_back(ok_nm); }
                vd->inits.push_back(ecall);
                vd->ns = ns;
                dst->stmts.push_back(vd);
                function<void(size_t, Block *)> chain_ex = [&](size_t k, Block *cur) {
                    if (k >= p->subs.size()) { cont(cur); return; }
                    emit_pat(mk_id(pl, enames[k]), rts[k], p->subs[k], cur, [&](Block *b2) { chain_ex(k + 1, b2); });
                };
                if (fallible) {
                    auto okb = ast.New<Block>(pl);
                    chain_ex(0, okb);
                    dst->stmts.push_back(ast.New<IfExpr>(pl, mk_id(pl, ok_nm), okb, nullptr));
                } else {
                    chain_ex(0, dst);
                }
                return;
            }

            if (p->kind == RP_SLICE) {
                TypeExpr *et = nullptr;
                bool is_fixed = false;
                int64_t fixed_n = 0;
                if (bare && bare->kind == TY_SLICE) {
                    et = bare->sub;
                } else if (bare && bare->kind == TY_ARRAY) {
                    et = bare->arr->sub;
                    if (bare->arr->akind == A_FIXED) { is_fixed = true; fixed_n = bare->arr->size; }
                } else {
                    Error(m, cat("slice/array pattern cannot match value of type ", TypeStr(val_t)));
                }
                int64_t prefix = p->rest_pos >= 0 ? p->rest_pos : (int64_t)p->subs.size();
                int64_t suffix = p->rest_pos >= 0 ? ((int64_t)p->subs.size() - p->rest_pos) : 0;
                int64_t min_len = prefix + suffix;
                if (is_fixed) {
                    if (!p->has_rest && fixed_n != min_len)
                        Error(m, cat("fixed array pattern has ", min_len, " element(s), expected ", fixed_n));
                    if (p->has_rest && fixed_n < min_len)
                        Error(m, cat("fixed array pattern requires at least ", min_len, " elements, array has ", fixed_n));
                }
                auto emit_elems = [&](Block *cur) {
                    function<void(size_t, Block *)> chain_el = [&](size_t idx_i, Block *b) {
                        if (idx_i == (size_t)prefix) {
                            if (p->rest_pos >= 0 && !p->name.empty()) {
                                auto sl = ast.New<SliceExpr>(pl, val_expr->Clone(ast));
                                sl->lo = ast.New<IntLit>(pl, prefix);
                                if (suffix > 0) {
                                    auto len_n = is_fixed ? (Node *)ast.New<IntLit>(pl, fixed_n)
                                                          : (Node *)ast.New<Dot>(pl, val_expr->Clone(ast), ast.Intern("len"), ns);
                                    sl->hi = ast.New<Binary>(pl, T_MINUS, len_n, ast.New<IntLit>(pl, suffix));
                                }
                                auto vd = ast.New<VarDecl>(pl, false);
                                vd->names.push_back(p->name);
                                vd->inits.push_back(sl);
                                vd->ns = ns;
                                b->stmts.push_back(vd);
                            }
                        }
                        if (idx_i >= p->subs.size()) { cont(b); return; }
                        Node *idx_expr = nullptr;
                        if ((int64_t)idx_i < prefix) {
                            idx_expr = ast.New<IntLit>(pl, (int64_t)idx_i);
                        } else {
                            int64_t from_end = suffix - ((int64_t)idx_i - prefix);
                            auto len_n = is_fixed ? (Node *)ast.New<IntLit>(pl, fixed_n)
                                                  : (Node *)ast.New<Dot>(pl, val_expr->Clone(ast), ast.Intern("len"), ns);
                            idx_expr = ast.New<Binary>(pl, T_MINUS, len_n, ast.New<IntLit>(pl, from_end));
                        }
                        auto elem = ast.New<Index>(p->subs[idx_i]->line, val_expr->Clone(ast), idx_expr);
                        emit_pat(elem, et, p->subs[idx_i], b, [&](Block *b2) { chain_el(idx_i + 1, b2); });
                    };
                    chain_el(0, cur);
                };
                if (is_fixed) {
                    emit_elems(dst);
                } else {
                    auto len_n = ast.New<Dot>(pl, val_expr->Clone(ast), ast.Intern("len"), ns);
                    auto op = p->has_rest ? T_GTEQ : T_EQ;
                    auto cond = ast.New<Binary>(pl, op, len_n, ast.New<IntLit>(pl, min_len));
                    auto tb = ast.New<Block>(pl);
                    emit_elems(tb);
                    dst->stmts.push_back(ast.New<IfExpr>(pl, cond, tb, nullptr));
                }
                return;
            }

            if (p->kind == RP_BITS) {
                if (!PmIsBytes(val_t))
                    Error(m, cat("#bits pattern requires a byte slice/array (u8[:]), not ", TypeStr(val_t)));
                auto spec_bits = [&](string_view sp) -> int64_t {
                    if (sp == "u8" || sp == "i8") return 8;
                    if (sp == "u16be" || sp == "u16le" || sp == "i16be" || sp == "i16le" || sp == "u16" || sp == "i16") return 16;
                    if (sp == "u32be" || sp == "u32le" || sp == "i32be" || sp == "i32le" || sp == "u32" || sp == "i32") return 32;
                    if (sp == "u64be" || sp == "u64le" || sp == "i64be" || sp == "i64le" || sp == "u64" || sp == "i64") return 64;
                    if (sp.size() == 2 && sp[0] == 'u' && sp[1] >= '1' && sp[1] <= '7') return sp[1] - '0';
                    return -1;
                };
                // Validate ALL bitfields across all fixed runs (before AND after dynamic `bytes(len)`).
                vector<int64_t> run_bytes(p->bitfields.size(), 0);
                int64_t prefix_bytes = 0;
                bool seen_dyn = false;
                bool has_dyn_bytes = false;
                bool has_rest_bf = false;
                size_t run_start = 0;
                int64_t run_bits = 0;
                auto close_run = [&]() {
                    if ((run_bits & 7) != 0)
                        Error(m, "#bits sub-byte bitfields must sum to whole bytes before dynamic fields/end");
                    if (run_start < p->bitfields.size()) run_bytes[run_start] = run_bits / 8;
                    if (!seen_dyn) prefix_bytes = run_bits / 8;
                    run_bits = 0;
                };
                for (size_t bi = 0; bi < p->bitfields.size(); bi++) {
                    auto &bf = p->bitfields[bi];
                    if (bf.is_rest) {
                        close_run();
                        has_rest_bf = true;
                        seen_dyn = true;
                        run_start = bi + 1;
                        continue;
                    }
                    if (bf.spec == "bytes") {
                        close_run();
                        has_dyn_bytes = true;
                        seen_dyn = true;
                        run_start = bi + 1;
                        continue;
                    }
                    int64_t bw = spec_bits(bf.spec);
                    if (bw < 0) Error(m, cat("unknown #bits width specifier: ", bf.spec));
                    if (bw >= 8 && (run_bits & 7) != 0)
                        Error(m, cat("#bits multi-byte/byte field ", bf.name, " must start on a byte boundary"));
                    if (bw < 8 && ((run_bits & 7) + bw) > 8)
                        Error(m, cat("#bits sub-byte field ", bf.name, " crosses a byte boundary"));
                    run_bits += bw;
                }
                close_run();

                // Single upfront length check for the fixed prefix (exact if no `bytes`/`..rest`, else `>= prefix_bytes`).
                auto len_n = ast.New<Dot>(pl, val_expr->Clone(ast), ast.Intern("len"), ns);
                auto cond = ast.New<Binary>(pl, seen_dyn ? T_GTEQ : T_EQ, len_n,
                                            ast.New<IntLit>(pl, prefix_bytes));
                auto tb = ast.New<Block>(pl);
                // Use immutable per-step `let __pm_boff_K` bindings (never mutated across `RP_OR` branches).
                string_view init_off;
                if (has_dyn_bytes) {
                    init_off = fresh("boff");
                    auto ovd = ast.New<VarDecl>(pl, false);
                    ovd->names.push_back(init_off);
                    ovd->inits.push_back(ast.New<IntLit>(pl, prefix_bytes));
                    ovd->ns = ns;
                    tb->stmts.push_back(ovd);
                }
                auto idx_node = [&](Line bl, int64_t rel_off, string_view cur_off) -> Node * {
                    if (cur_off.empty()) return ast.New<IntLit>(bl, rel_off);
                    if (rel_off == 0) return mk_id(bl, cur_off);
                    return ast.New<Binary>(bl, T_PLUS, mk_id(bl, cur_off), ast.New<IntLit>(bl, rel_off));
                };
                auto byte_at = [&](Line bl, Node *idx_n) -> Node * {
                    return ast.New<Index>(bl, val_expr->Clone(ast), idx_n);
                };
                auto load_u_expr = [&](Line bl, int64_t boff, string_view cur_off, int nbytes, bool be, TypeExpr *dst_t) -> Node * {
                    Node *acc = nullptr;
                    for (int k = 0; k < nbytes; k++) {
                        int bidx = be ? k : (nbytes - 1 - k);
                        int shift = (nbytes - 1 - k) * 8;
                        Node *b = byte_at(bl, idx_node(bl, boff + bidx, cur_off));
                        if (shift > 0) {
                            b = ast.New<AsCast>(bl, b, dst_t, false);
                            b = ast.New<Binary>(bl, T_SHL, b, ast.New<IntLit>(bl, shift));
                        }
                        acc = acc ? (Node *)ast.New<Binary>(bl, T_BITOR, acc, b) : b;
                    }
                    return acc;
                };
                function<void(size_t, Block *, int64_t, string_view, bool)> chain_bf =
                    [&](size_t bi, Block *cur, int64_t cur_bit, string_view cur_off, bool run_guarded) {
                        if (bi >= p->bitfields.size()) {
                            if (!cur_off.empty() && !has_rest_bf) {
                                // Exact match without `..rest` must consume the entire buffer!
                                auto eq_end = ast.New<Binary>(pl, T_EQ, mk_id(pl, cur_off),
                                                              ast.New<Dot>(pl, val_expr->Clone(ast), ast.Intern("len"), ns));
                                auto eb2 = ast.New<Block>(pl);
                                cont(eb2);
                                cur->stmts.push_back(ast.New<IfExpr>(pl, eq_end, eb2, nullptr));
                            } else {
                                cont(cur);
                            }
                            return;
                        }
                        auto &bf = p->bitfields[bi];
                        if (bf.is_rest) {
                            if (!bf.name.empty() && bf.name != "_") {
                                auto sl = ast.New<SliceExpr>(bf.line, val_expr->Clone(ast));
                                sl->lo = !cur_off.empty() ? (Node *)mk_id(bf.line, cur_off)
                                                          : (Node *)ast.New<IntLit>(bf.line, prefix_bytes);
                                auto vd = ast.New<VarDecl>(bf.line, false);
                                vd->names.push_back(bf.name);
                                vd->inits.push_back(sl);
                                vd->ns = ns;
                                cur->stmts.push_back(vd);
                            }
                            chain_bf(bi + 1, cur, 0, cur_off, false);
                            return;
                        }
                        if (bf.spec == "bytes") {
                            auto blen_nm = fresh("blen");
                            auto lvd = ast.New<VarDecl>(bf.line, false);
                            lvd->names.push_back(blen_nm);
                            lvd->inits.push_back(ast.New<AsCast>(bf.line, bf.len_expr->Clone(ast), ast.inttypes[IS_I64], false));
                            lvd->ns = ns;
                            cur->stmts.push_back(lvd);
                            string_view base_off = cur_off.empty() ? init_off : cur_off;
                            // Overflow-safe bounds check: `blen >= 0 && blen <= buf.len - off`.
                            auto rem_n = ast.New<Binary>(bf.line, T_MINUS,
                                                         ast.New<Dot>(bf.line, val_expr->Clone(ast), ast.Intern("len"), ns),
                                                         mk_id(bf.line, base_off));
                            auto c1 = ast.New<Binary>(bf.line, T_GTEQ, mk_id(bf.line, blen_nm), ast.New<IntLit>(bf.line, 0));
                            auto c2 = ast.New<Binary>(bf.line, T_LTEQ, mk_id(bf.line, blen_nm), rem_n);
                            auto okb = ast.New<Block>(bf.line);
                            auto next_off = fresh("boff");
                            auto nvd = ast.New<VarDecl>(bf.line, false);
                            nvd->names.push_back(next_off);
                            nvd->inits.push_back(ast.New<Binary>(bf.line, T_PLUS, mk_id(bf.line, base_off), mk_id(bf.line, blen_nm)));
                            nvd->ns = ns;
                            okb->stmts.push_back(nvd);
                            auto sl = ast.New<SliceExpr>(bf.line, val_expr->Clone(ast));
                            sl->lo = mk_id(bf.line, base_off);
                            sl->hi = mk_id(bf.line, next_off);
                            auto slice_t = ast.ConstOf(ast.SliceOf(ast.inttypes[IS_U8], bf.line));
                            string_view bnm = (bf.name == "_") ? fresh("bsl") : bf.name;
                            auto bvd = ast.New<VarDecl>(bf.line, false);
                            bvd->names.push_back(bnm);
                            bvd->inits.push_back(sl);
                            bvd->ns = ns;
                            okb->stmts.push_back(bvd);
                            if (bf.sub) {
                                emit_pat(mk_id(bf.line, bnm), slice_t, bf.sub, okb,
                                         [&](Block *b2) { chain_bf(bi + 1, b2, 0, next_off, false); });
                            } else {
                                chain_bf(bi + 1, okb, 0, next_off, false);
                            }
                            cur->stmts.push_back(ast.New<IfExpr>(bf.line, ast.New<Binary>(bf.line, T_ANDAND, c1, c2), okb, nullptr));
                            return;
                        }
                        // If starting a fixed run AFTER a dynamic `bytes(len)` field, guard `buf.len - off >= run_bytes[bi]`.
                        if (!cur_off.empty() && !run_guarded && run_bytes[bi] > 0) {
                            auto rem_n = ast.New<Binary>(bf.line, T_MINUS,
                                                         ast.New<Dot>(bf.line, val_expr->Clone(ast), ast.Intern("len"), ns),
                                                         mk_id(bf.line, cur_off));
                            auto okc = ast.New<Binary>(bf.line, T_GTEQ, rem_n, ast.New<IntLit>(bf.line, run_bytes[bi]));
                            auto okb = ast.New<Block>(bf.line);
                            chain_bf(bi, okb, 0, cur_off, true);
                            cur->stmts.push_back(ast.New<IfExpr>(bf.line, okc, okb, nullptr));
                            return;
                        }
                        int64_t bw = spec_bits(bf.spec);
                        int64_t boff = cur_bit / 8;
                        int64_t bit_in_byte = cur_bit & 7;
                        int64_t next_bit = cur_bit + bw;
                        Node *val_n = nullptr;
                        TypeExpr *ft = ast.inttypes[IS_U8];
                        if (bw < 8) {
                            int shift = (int)(8 - bit_in_byte - bw);
                            int mask = (1 << bw) - 1;
                            Node *rawb = byte_at(bf.line, idx_node(bf.line, boff, cur_off));
                            if (shift > 0) rawb = ast.New<Binary>(bf.line, T_SHR, rawb, ast.New<IntLit>(bf.line, shift));
                            val_n = ast.New<Binary>(bf.line, T_BITAND, rawb, ast.New<IntLit>(bf.line, mask));
                            ft = ast.inttypes[IS_U8];
                        } else if (bw == 8) {
                            val_n = byte_at(bf.line, idx_node(bf.line, boff, cur_off));
                            if (bf.spec == "i8") {
                                ft = ast.inttypes[IS_I8];
                                val_n = ast.New<AsCast>(bf.line, val_n, ft, true);
                            }
                        } else {
                            bool be = bf.spec.size() >= 2 && bf.spec.substr(bf.spec.size() - 2) == "be";
                            bool sig = bf.spec[0] == 'i';
                            int nb = (int)(bw / 8);
                            TypeExpr *ut = nb == 2 ? ast.inttypes[IS_U16] : (nb == 4 ? ast.inttypes[IS_U32] : ast.inttypes[IS_U64]);
                            val_n = load_u_expr(bf.line, boff, cur_off, nb, be, ut);
                            if (sig) {
                                ft = nb == 2 ? ast.inttypes[IS_I16] : (nb == 4 ? ast.inttypes[IS_I32] : ast.inttypes[IS_I64]);
                                val_n = ast.New<AsCast>(bf.line, val_n, ft, true);
                            } else {
                                ft = ut;
                            }
                        }
                        string_view fnm = (bf.name == "_") ? fresh("bf") : bf.name;
                        auto fvd = ast.New<VarDecl>(bf.line, false);
                        fvd->names.push_back(fnm);
                        fvd->inits.push_back(val_n);
                        fvd->ns = ns;
                        cur->stmts.push_back(fvd);
                        // Advance immutable `next_off` when finishing whole byte(s) after a dynamic `bytes(len)` field.
                        string_view next_off = cur_off;
                        if (!cur_off.empty() && (next_bit & 7) == 0) {
                            int64_t adv = next_bit / 8;
                            if (adv > 0) {
                                next_off = fresh("boff");
                                auto avd = ast.New<VarDecl>(bf.line, false);
                                avd->names.push_back(next_off);
                                avd->inits.push_back(ast.New<Binary>(bf.line, T_PLUS, mk_id(bf.line, cur_off),
                                                                     ast.New<IntLit>(bf.line, adv)));
                                avd->ns = ns;
                                cur->stmts.push_back(avd);
                                next_bit = 0;
                            }
                        }
                        if (bf.sub) {
                            emit_pat(mk_id(bf.line, fnm), ft, bf.sub, cur,
                                     [&](Block *b2) { chain_bf(bi + 1, b2, next_bit, next_off, run_guarded); });
                        } else {
                            chain_bf(bi + 1, cur, next_bit, next_off, run_guarded);
                        }
                    };
                chain_bf(0, tb, 0, string_view {}, false);
                dst->stmts.push_back(ast.New<IfExpr>(pl, cond, tb, nullptr));
                return;
            }

            if (p->kind == RP_OR) {
                for (auto sub : p->subs) {
                    auto alt_b = ast.New<Block>(sub->line);
                    emit_pat(val_expr, val_t, sub, alt_b, cont);
                    dst->stmts.push_back(alt_b);
                }
                return;
            }

            if (p->kind == RP_TUPLE) {
                function<void(size_t, Block *)> chain_t = [&](size_t k, Block *cur) {
                    if (k >= p->subs.size()) { cont(cur); return; }
                    emit_pat(mk_id(pl, snames[k]), stypes[k], p->subs[k], cur,
                             [&](Block *b2) { chain_t(k + 1, b2); });
                };
                chain_t(0, dst);
                return;
            }
        };

    // Check exhaustiveness & detect final unconditional irrefutable arm (which becomes `eb->body->tail`!).
    bool has_uncond_tail = false;
    bool bool_t = false, bool_f = false;
    vector<bool> enum_cov;
    auto single_et = (nscrut == 1) ? enum_of(stypes[0]) : nullptr;
    if (single_et) enum_cov.assign(GetEnumInst(single_et)->en->variants.size(), false);
    for (size_t i = 0; i < m->arms.size(); i++) {
        auto &arm = m->arms[i];
        auto rp = PmFromLegacyPat(ast, arm.pat, line);
        // Validate duplicate bindings & consistent `|` binding sets per arm.
        set<string_view> arm_binds;
        PmCollectBindings(*this, arm.body ? arm.body : (Node *)m,
                          nscrut == 1 ? stypes[0] : nullptr, rp, arm_binds,
                          true, nscrut > 1, &stypes);
        bool irref = false;
        if (!arm.guard) {
            if (nscrut == 1) {
                irref = PmIsIrrefutable(*this, stypes[0], rp);
            } else if (rp->kind == RP_TUPLE && rp->subs.size() == nscrut) {
                irref = true;
                for (size_t k = 0; k < nscrut; k++)
                    if (!PmIsIrrefutable(*this, stypes[k], rp->subs[k])) { irref = false; break; }
            }
            auto st0_bare = (nscrut == 1 && stypes[0])
                ? (IsPlainRef(stypes[0]) ? stypes[0]->ref->sub : stypes[0]) : nullptr;
            if (st0_bare && st0_bare->kind == TY_BOOL) {
                if (rp->kind == RP_BOOL) { if (rp->bool_val) bool_t = true; else bool_f = true; }
                if (rp->kind == RP_OR) {
                    for (auto s : rp->subs)
                        if (s->kind == RP_BOOL) { if (s->bool_val) bool_t = true; else bool_f = true; }
                }
            }
            if (single_et && !arm.guard) {
                auto mark_v = [&](const RPat *vp) {
                    if (vp->kind == RP_VARIANT || vp->kind == RP_NEWTYP) {
                        if (auto v = single_et->enu->en->FindVariant(vp->name)) {
                            auto vi = single_et->enu->en->VariantIndex(v);
                            if (vp->subs.empty() || PmIsIrrefutable(*this, ast.VariantTypeOf(single_et, v, line), vp->subs[0]))
                                enum_cov[vi] = true;
                        }
                    } else if (vp->kind == RP_BIND && !vp->byref) {
                        if (auto v = single_et->enu->en->FindVariant(vp->name))
                            enum_cov[single_et->enu->en->VariantIndex(v)] = true;
                    }
                };
                if (rp->kind == RP_OR) for (auto s : rp->subs) mark_v(s);
                else mark_v(rp);
            }
        }
        if (irref && i + 1 == m->arms.size()) has_uncond_tail = true;
    }
    auto st0_bare_exh = (nscrut == 1 && stypes[0])
        ? (IsPlainRef(stypes[0]) ? stypes[0]->ref->sub : stypes[0]) : nullptr;
    bool exhaustive_bool = (st0_bare_exh && st0_bare_exh->kind == TY_BOOL && bool_t && bool_f);
    bool exhaustive_enum = (single_et && !enum_cov.empty() &&
                            std::all_of(enum_cov.begin(), enum_cov.end(), [](bool c) { return c; }));
    if (!has_uncond_tail && !exhaustive_bool && !exhaustive_enum)
        Error(m, "match requires a _ arm (or exhaustive pattern coverage)");

    auto eb_body = ast.New<Block>(line);
    auto eb = ast.New<EarlyBlock>(line, eb_body);
    eb->pm_block = true;

    for (size_t i = 0; i < m->arms.size(); i++) {
        auto &arm = m->arms[i];
        auto rp = PmFromLegacyPat(ast, arm.pat, line);
        bool is_tail = (i + 1 == m->arms.size()) && (has_uncond_tail || exhaustive_bool || exhaustive_enum);
        auto emit_arm_body = [&](Block *cur) {
            if (arm.guard) {
                auto gb = mk_exit(arm.body->line, arm.body);
                cur->stmts.push_back(ast.New<IfExpr>(arm.guard->line, arm.guard->Clone(ast), gb, nullptr));
            } else if (is_tail && has_uncond_tail) {
                auto bc = arm.body->Clone(ast);
                if (wantvalue) cur->tail = bc;
                else cur->stmts.push_back(bc);
            } else {
                auto ex = mk_exit(arm.body->line, arm.body);
                for (auto st : ex->stmts) cur->stmts.push_back(st);
            }
        };
        if (is_tail && has_uncond_tail) {
            // Unconditional irrefutable final arm: bind directly in `eb_body` and set `eb_body->tail`!
            if (nscrut == 1) {
                emit_pat(mk_id(line, snames[0]), stypes[0], rp, eb_body, emit_arm_body);
            } else {
                emit_pat(nullptr, nullptr, rp, eb_body, emit_arm_body);
            }
        } else {
            // Scope every non-tail arm in its own fresh Block so failed-arm bindings never leak!
            auto arm_scope = ast.New<Block>(arm.body ? arm.body->line : line);
            if (nscrut == 1) {
                emit_pat(mk_id(line, snames[0]), stypes[0], rp, arm_scope, emit_arm_body);
            } else {
                emit_pat(nullptr, nullptr, rp, arm_scope, emit_arm_body);
            }
            eb_body->stmts.push_back(arm_scope);
            if (is_tail) {
                // Exhaustive bool/enum without `_`: emit `::abort("unreachable")` tail.
                auto ab = ast.New<Call>(line, ast.New<Ident>(line, ast.Intern("::abort"), string_view {}));
                ab->args.push_back(ast.New<StrLit>(line, "unreachable match arm", false));
                eb_body->stmts.push_back(ab);
            }
        }
    }

    if (wantvalue) outer->tail = eb;
    else outer->stmts.push_back(eb);

    m->lowered = outer;
    NodeScope ns_scope(*this, outer);
    auto res = CheckBlockVal(outer, expected, wantvalue);
    m->exprtype = res.type ? res.type : ast.voidtype;
    return res;
}

}  // namespace goose
