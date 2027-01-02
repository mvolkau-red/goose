// Goose compiler — alpha-renamed, comment/whitespace/location-stripped,
// dependency-closed BLAKE3-256 semantic AST hashing for unified CAS.
//
// Guarantees:
// - Renaming local variables, function parameters, or generic type/const parameters,
//   reformatting whitespace/comments, or moving definitions across lines/files
//   produces the exact same BLAKE3-256 semantic hash.
// - Struct field names, enum variant names, extern/export ABI names, @note
//   names/payloads, operators, qualifiers, and literals are preserved verbatim.
// - Pre-TC and post-TC ASTs hash identically (implicit casts, synthetic ref unaries,
//   defaulted Call args, fromdefault StructLit inits, and evaluated A_FIXED sizes
//   when sizeexpr exists are normalized away).
// - Mutual recursion never poisons memoized hashes (`min_rec_depth >= aid` guard).
// - GPU `HashFnSpec` hashes full monomorphized concrete code (entry/param names,
//   `bindings`, `argtypes`, `rets`, `sp->body`, `constknown` globals, unit enum tags,
//   `SharedTile` layouts, and full transitive reachable `FnSpec` worklist).
#pragma once

namespace goose::ast_hash {

struct AstSemanticHasher {
    const Ast &ast;
    unordered_map<const SFunction *, string> fn_memo;
    unordered_map<const SStruct *, string> st_memo;
    unordered_map<const StructInst *, string> si_memo;
    unordered_map<const SEnum *, string> en_memo;
    unordered_map<const SAlias *, string> al_memo;
    unordered_map<const VarDecl *, string> gl_memo;
    struct ModularSpecSelf {
        string self_hex;
        vector<const FnSpec *> direct_callees;
        vector<const FnSpec *> opaque_callees;
    };
    unordered_map<const FnSpec *, ModularSpecSelf> spec_self_memo;
    unordered_map<const FnSpec *, string> opq_sig_memo;
    unordered_map<const void *, int> active;  // Recursion cycle breaker -> $rec<k>
    int cur_min_rec = INT32_MAX;              // Shallowest active id touched in current frame
    string_view cur_fn_qname = "<global>";    // Enclosing fn qname for `src_func()` CAS soundness
    bool globals_idx_built = false;
    unordered_map<string_view, vector<const VarDecl *>> globals_by_name;

    explicit AstSemanticHasher(const Ast &_ast) : ast(_ast) {}

    struct Scope {
        vector<pair<string_view, int>> vars;
        vector<pair<string_view, int>> tys;
        int next_var = 0;
        int next_ty = 0;

        int BindVar(string_view name) {
            int id = next_var++;
            if (!name.empty() && name != "_") vars.push_back({ name, id });
            return id;
        }
        int BindTy(string_view name) {
            int id = next_ty++;
            if (!name.empty()) tys.push_back({ name, id });
            return id;
        }
        int LookupVar(string_view name) const {
            for (size_t i = vars.size(); i-- > 0;)
                if (vars[i].first == name) return vars[i].second;
            return -1;
        }
        int LookupTy(string_view name) const {
            for (size_t i = tys.size(); i-- > 0;)
                if (tys[i].first == name) return tys[i].second;
            return -1;
        }
    };

    static void Tag(Blake3 &h, string_view t) {
        h.UpdateByte(0x1D);
        h.Update(t);
        h.UpdateByte(0x1E);
    }
    static void U64(Blake3 &h, uint64_t v) {
        uint8_t buf[8];
        for (int i = 0; i < 8; i++) buf[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
        h.Update(buf, 8);
    }
    static void Str(Blake3 &h, string_view s) {
        U64(h, (uint64_t)s.size());
        h.Update(s);
    }

    static void HashNoteTokens(Blake3 &h, const string &raw) {
        if (raw.empty()) { U64(h, 0); return; }
        try {
            Lexer lx("", raw.c_str());
            while (lx.tok != T_EOF) {
                if (lx.tok == T_COMMA) {
                    auto nt = lx.PeekTok();
                    if (nt == T_RCURLY || nt == T_RPAREN || nt == T_RBRACKET) { lx.Next(); continue; }
                }
                h.UpdateByte((uint8_t)lx.tok);
                Str(h, lx.attr);
                lx.Next();
            }
            h.UpdateByte(0xFF);
        } catch (CompileError &) {
            Str(h, raw);
        }
    }

    static void HashNotes(Blake3 &h, const vector<Note> &notes) {
        U64(h, (uint64_t)notes.size());
        for (auto &n : notes) {
            h.UpdateByte((uint8_t)n.kind);
            h.UpdateByte(n.standalone ? 1 : 0);
            Str(h, n.ns);
            Str(h, n.name);
            if (!n.expr_src.empty()) {
                h.UpdateByte(1);
                HashNoteTokens(h, n.expr_src);
            } else {
                h.UpdateByte(0);
                HashNoteTokens(h, n.args);
            }
        }
    }

    const Node *Unwrap(const Node *n) const {
        while (n) {
            if (auto a = Is<AsCast>(n); a && a->implicit) { n = a->child; continue; }
            if (auto u = Is<Unary>(n); u && u->synth) { n = u->child; continue; }
            break;
        }
        return n;
    }

    void HashType(Blake3 &h, const TypeExpr *t, const Scope &sc, int depth = 0, bool concrete_mode = false) {
        if (!t || depth > 512) { Tag(h, "T?"); return; }
        Tag(h, "T");
        h.UpdateByte((uint8_t)t->kind);
        h.UpdateByte((t->cq ? 1 : 0) | (t->lq ? 2 : 0));
        switch (t->kind) {
            case TY_INT:
                h.UpdateByte((uint8_t)t->intstorage);
                if (t->ix) {
                    h.UpdateByte((uint8_t)(1 | (t->ix->upto ? 2 : 0) | (t->ix->opt ? 4 : 0)));
                    int vid = sc.LookupVar(t->ix->name);
                    if (vid >= 0) { Tag(h, "$ix"); U64(h, (uint64_t)vid); }
                    else Str(h, t->ix->name);
                } else {
                    h.UpdateByte(0);
                }
                break;
            case TY_FLT:
                h.UpdateByte((uint8_t)t->fltstorage);
                break;
            case TY_BOOL:
            case TY_VOID:
                break;
            case TY_GENERIC: {
                if (t->named) {
                    int tid = sc.LookupTy(t->named->name);
                    if (tid >= 0) { Tag(h, "$T"); U64(h, (uint64_t)tid); }
                    else Str(h, t->named->name);
                }
                break;
            }
            case TY_UNRESOLVED: {
                if (t->named) {
                    h.UpdateByte((t->named->varmode ? 1 : 0) | (t->named->barevariant ? 2 : 0));
                    int tid = sc.LookupTy(t->named->name);
                    if (tid >= 0) { Tag(h, "$T"); U64(h, (uint64_t)tid); }
                    else Str(h, t->named->name);
                    U64(h, (uint64_t)t->named->args.size());
                    for (auto a : t->named->args) HashType(h, a, sc, depth + 1, concrete_mode);
                }
                break;
            }
            case TY_STRUCT:
                if (t->struc) {
                    if (t->struc->st) {
                        Str(h, t->struc->st->qname);
                        Str(h, HashStruct(t->struc->st));
                    }
                    if (concrete_mode && t->struc->inst)
                        Str(h, HashStructInst(t->struc->inst));
                    U64(h, (uint64_t)t->struc->args.size());
                    for (auto a : t->struc->args) HashType(h, a, sc, depth + 1, concrete_mode);
                }
                break;
            case TY_ENUM:
                if (t->enu) {
                    h.UpdateByte(t->enu->varmode ? 1 : 0);
                    if (t->enu->en) {
                        Str(h, t->enu->en->qname);
                        Str(h, HashEnum(t->enu->en));
                    }
                    U64(h, (uint64_t)t->enu->args.size());
                    for (auto a : t->enu->args) HashType(h, a, sc, depth + 1, concrete_mode);
                }
                break;
            case TY_VARIANT:
                if (t->var) {
                    if (t->var->adt) HashType(h, t->var->adt, sc, depth + 1, concrete_mode);
                    Str(h, t->var->name);
                }
                break;
            case TY_ARRAY:
                if (t->arr) {
                    h.UpdateByte((uint8_t)t->arr->akind);
                    U64(h, (uint64_t)t->arr->lenstorage);
                    HashType(h, t->arr->sub, sc, depth + 1, concrete_mode);
                    if (concrete_mode) {
                        h.UpdateByte(2);
                        U64(h, (uint64_t)t->arr->size);
                    } else if (t->arr->sizeexpr) {
                        h.UpdateByte(1);
                        Scope sub_sc = sc;
                        HashNode(h, t->arr->sizeexpr, sub_sc, depth + 1, false);
                    } else {
                        h.UpdateByte(0);
                        U64(h, (uint64_t)t->arr->size);
                    }
                }
                break;
            case TY_SLICE:
                HashType(h, t->sub, sc, depth + 1, concrete_mode);
                break;
            case TY_REF:
                if (t->ref) {
                    h.UpdateByte(t->ref->optional ? 1 : 0);
                    U64(h, (uint64_t)t->ref->lenstorage);
                    Str(h, t->ref->poolname);
                    HashType(h, t->ref->sub, sc, depth + 1, concrete_mode);
                }
                break;
            case TY_FN:
                if (t->fn) {
                    h.UpdateByte(t->fn->has_sig ? 1 : 0);
                    U64(h, (uint64_t)t->fn->args.size());
                    for (auto p : t->fn->args) HashType(h, p, sc, depth + 1, concrete_mode);
                    U64(h, (uint64_t)t->fn->rets.size());
                    for (auto r : t->fn->rets) HashType(h, r, sc, depth + 1, concrete_mode);
                }
                break;
            case TY_CONSTVAL:
                if (t->cval && t->cval->val) {
                    Scope sub_sc = sc;
                    HashNode(h, t->cval->val, sub_sc, depth + 1, concrete_mode);
                }
                break;
            case TY_CONSTARG:
                U64(h, (uint64_t)t->constarg);
                break;
        }
    }

    void HashRPat(Blake3 &h, const RPat *p, Scope &sc, int depth, bool concrete_mode) {
        if (!p || depth > 512) { Tag(h, "RP?"); return; }
        Tag(h, "RP");
        h.UpdateByte((uint8_t)p->kind);
        h.UpdateByte((p->byref ? 1 : 0) | (p->inclusive ? 2 : 0) |
                     (p->has_rest ? 4 : 0) | (p->explicit_dot ? 8 : 0));
        if (p->variantowner) { h.UpdateByte(1); HashType(h, p->variantowner, sc, depth + 1, concrete_mode); }
        else h.UpdateByte(0);
        switch (p->kind) {
            case RP_WILD: break;
            case RP_BIND:
                U64(h, (uint64_t)sc.BindVar(p->name));
                break;
            case RP_BOOL:
                h.UpdateByte(p->bool_val ? 1 : 0);
                break;
            case RP_INT:
                if (p->lo) { h.UpdateByte(1); HashNode(h, p->lo, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                if (p->hi) { h.UpdateByte(1); HashNode(h, p->hi, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                break;
            case RP_STR:
                if (p->lo) { h.UpdateByte(1); HashNode(h, p->lo, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                U64(h, (uint64_t)p->strlits.size());
                for (auto &sl : p->strlits) Str(h, sl);
                U64(h, (uint64_t)p->strholes.size());
                for (auto &sh : p->strholes) {
                    Str(h, sh.builtin_type);
                    if (sh.sub) { h.UpdateByte(1); HashRPat(h, sh.sub, sc, depth + 1, concrete_mode); }
                    else h.UpdateByte(0);
                    if (sh.ext) { h.UpdateByte(1); HashNode(h, sh.ext, sc, depth + 1, concrete_mode); }
                    else h.UpdateByte(0);
                    if (sh.range_pat) { h.UpdateByte(1); HashRPat(h, sh.range_pat, sc, depth + 1, concrete_mode); }
                    else h.UpdateByte(0);
                }
                break;
            case RP_VARIANT:
                Str(h, p->type_name);
                Str(h, p->name);
                U64(h, (uint64_t)p->subs.size());
                for (auto s : p->subs) HashRPat(h, s, sc, depth + 1, concrete_mode);
                break;
            case RP_STRUCT:
                Str(h, p->type_name);
                U64(h, (uint64_t)p->fields.size());
                for (auto &f : p->fields) {
                    Str(h, f.name);
                    if (f.pat) { h.UpdateByte(1); HashRPat(h, f.pat, sc, depth + 1, concrete_mode); }
                    else { h.UpdateByte(0); U64(h, (uint64_t)sc.BindVar(f.name)); }
                }
                break;
            case RP_NEWTYP:
                Str(h, p->name);
                U64(h, (uint64_t)p->subs.size());
                for (auto s : p->subs) HashRPat(h, s, sc, depth + 1, concrete_mode);
                break;
            case RP_SLICE:
                U64(h, (uint64_t)p->rest_pos);
                if (!p->name.empty()) { h.UpdateByte(1); U64(h, (uint64_t)sc.BindVar(p->name)); }
                else h.UpdateByte(0);
                U64(h, (uint64_t)p->subs.size());
                for (auto s : p->subs) HashRPat(h, s, sc, depth + 1, concrete_mode);
                break;
            case RP_BITS:
                U64(h, (uint64_t)p->bitfields.size());
                for (auto &bf : p->bitfields) {
                    h.UpdateByte(bf.is_rest ? 1 : 0);
                    Str(h, bf.spec);
                    if (bf.len_expr) { h.UpdateByte(1); HashNode(h, bf.len_expr, sc, depth + 1, concrete_mode); }
                    else h.UpdateByte(0);
                    U64(h, (uint64_t)sc.BindVar(bf.name));
                    if (bf.sub) { h.UpdateByte(1); HashRPat(h, bf.sub, sc, depth + 1, concrete_mode); }
                    else h.UpdateByte(0);
                }
                break;
            case RP_OR:
            case RP_TUPLE:
                U64(h, (uint64_t)p->subs.size());
                for (auto s : p->subs) HashRPat(h, s, sc, depth + 1, concrete_mode);
                break;
        }
    }

    void HashPattern(Blake3 &h, const Pattern &pat, Scope &sc, int depth, bool concrete_mode) {
        if (pat.rpat) {
            h.UpdateByte(1);
            HashRPat(h, pat.rpat, sc, depth + 1, concrete_mode);
            return;
        }
        h.UpdateByte(0);
        h.UpdateByte((uint8_t)pat.kind);
        h.UpdateByte(pat.byref ? 1 : 0);
        U64(h, (uint64_t)pat.items.size());
        for (auto &pi : pat.items) {
            h.UpdateByte(pi.inclusive ? 1 : 0);
            if (pi.variantowner) { h.UpdateByte(1); HashType(h, pi.variantowner, sc, depth + 1, concrete_mode); }
            else h.UpdateByte(0);
            if (pi.lo) { h.UpdateByte(1); HashNode(h, pi.lo, sc, depth + 1, concrete_mode); }
            else h.UpdateByte(0);
            if (pi.hi) { h.UpdateByte(1); HashNode(h, pi.hi, sc, depth + 1, concrete_mode); }
            else h.UpdateByte(0);
        }
        if (!pat.binder.empty()) { h.UpdateByte(1); U64(h, (uint64_t)sc.BindVar(pat.binder)); }
        else h.UpdateByte(0);
    }

    void HashArms(Blake3 &h, const vector<MatchArm> &arms, const Scope &sc, int depth, bool concrete_mode) {
        U64(h, (uint64_t)arms.size());
        for (auto &arm : arms) {
            Scope asc = sc;
            if (arm.expansion) {
                h.UpdateByte(1);
                HashNode(h, arm.expansion, asc, depth + 1, concrete_mode);
            } else {
                h.UpdateByte(0);
                HashPattern(h, arm.pat, asc, depth + 1, concrete_mode);
                if (arm.guard) { h.UpdateByte(1); HashNode(h, arm.guard, asc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                if (arm.body) { h.UpdateByte(1); HashNode(h, arm.body, asc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
            }
        }
    }

    void HashFieldInits(Blake3 &h, const vector<FieldInit> &inits, Scope &sc, int depth, bool concrete_mode) {
        size_t n = 0;
        for (auto &fi : inits) if (concrete_mode || !fi.fromdefault) n++;
        U64(h, (uint64_t)n);
        for (auto &fi : inits) {
            if (!concrete_mode && fi.fromdefault) continue;
            Str(h, fi.name);
            HashNode(h, fi.val, sc, depth + 1, concrete_mode);
        }
    }

    void HashField(Blake3 &h, const Field &f, Scope &sc, int depth = 0) {
        HashNotes(h, f.notes);
        h.UpdateByte((f.ispad ? 1 : 0) | (f.isconst ? 2 : 0) | (f.sealed ? 4 : 0));
        if (f.ispad) {
            U64(h, (uint64_t)f.padsize);
        } else {
            Str(h, f.name);
            HashType(h, f.type, sc, depth + 1, false);
            if (f.defaultval) { h.UpdateByte(1); HashNode(h, f.defaultval, sc, depth + 1, false); }
            else h.UpdateByte(0);
        }
    }

    void HashNode(Blake3 &h, const Node *raw, Scope &sc, int depth = 0, bool concrete_mode = false) {
        auto n = concrete_mode ? raw : Unwrap(raw);
        if (!n || depth > 512) { Tag(h, "N?"); return; }
        h.UpdateByte((uint8_t)n->nkind);
        if (concrete_mode) {
            if (n->exprtype) { h.UpdateByte(1); HashType(h, n->exprtype, sc, depth + 1, true); }
            else h.UpdateByte(0);
        }
        switch (n->nkind) {
            case NK_IntLit: {
                auto x = static_cast<const IntLit *>(n);
                h.UpdateByte(x->uns ? 1 : 0);
                U64(h, (uint64_t)x->val);
                break;
            }
            case NK_FltLit: {
                auto x = static_cast<const FltLit *>(n);
                uint64_t bits = 0;
                memcpy(&bits, &x->val, sizeof bits);
                U64(h, bits);
                break;
            }
            case NK_BoolLit:
                h.UpdateByte(static_cast<const BoolLit *>(n)->val ? 1 : 0);
                break;
            case NK_StrLit:
                Str(h, static_cast<const StrLit *>(n)->val);
                break;
            case NK_NullLit:
            case NK_SelfRef:
            case NK_Continue:
                break;
            case NK_Ident: {
                auto x = static_cast<const Ident *>(n);
                if (x->barevariant) {
                    Tag(h, "BV");
                    Str(h, x->name);
                    break;
                }
                int vid = sc.LookupVar(x->name);
                if (vid >= 0) {
                    Tag(h, "$v");
                    U64(h, (uint64_t)vid);
                } else {
                    Tag(h, "ID");
                    Str(h, x->ns);
                    Str(h, x->name);
                    if (concrete_mode && x->vdef && x->vdef->isglobal && x->vdef->constknown) {
                        h.UpdateByte(x->vdef->constflt ? 2 : 1);
                        if (x->vdef->type) { h.UpdateByte(1); HashType(h, x->vdef->type, sc, depth + 1, true); }
                        else h.UpdateByte(0);
                        if (x->vdef->constflt) {
                            uint64_t bits = 0;
                            memcpy(&bits, &x->vdef->constfval, sizeof bits);
                            U64(h, bits);
                        } else {
                            h.UpdateByte(x->vdef->constuns ? 1 : 0);
                            U64(h, (uint64_t)x->vdef->constval);
                        }
                    } else if (concrete_mode && x->fnref) {
                        h.UpdateByte(3);
                        Str(h, x->fnref->qname);
                    } else if (concrete_mode && x->genericint) {
                        h.UpdateByte(4);
                        U64(h, (uint64_t)*x->genericint);
                    } else if (concrete_mode && x->constresolved) {
                        h.UpdateByte(5);
                        HashNode(h, x->constresolved, sc, depth + 1, true);
                    } else {
                        h.UpdateByte(0);
                    }
                }
                break;
            }
            case NK_ArrayLit: {
                auto x = static_cast<const ArrayLit *>(n);
                if (x->capexpr) { h.UpdateByte(1); HashNode(h, x->capexpr, sc, depth + 1, concrete_mode); }
                else if (x->fillval) {
                    h.UpdateByte(2);
                    HashNode(h, x->fillval, sc, depth + 1, concrete_mode);
                    HashNode(h, x->fillcount, sc, depth + 1, concrete_mode);
                } else {
                    h.UpdateByte(0);
                    U64(h, (uint64_t)x->elems.size());
                    for (auto e : x->elems) HashNode(h, e, sc, depth + 1, concrete_mode);
                }
                break;
            }
            case NK_StructLit: {
                auto x = static_cast<const StructLit *>(n);
                h.UpdateByte(x->defaultall ? 1 : 0);
                if (x->type) { h.UpdateByte(1); HashType(h, x->type, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                // In pre/post-TC invariant mode, hash written inits in canonical field-name order
                // (skipping checker-inserted `fromdefault` entries so pre-TC & post-TC match).
                if (!concrete_mode && !x->sourcefieldindices.empty() &&
                    x->fieldindices.size() == x->inits.size()) {
                    vector<size_t> order;
                    order.reserve(x->inits.size());
                    for (int sfi : x->sourcefieldindices) {
                        for (size_t k = 0; k < x->inits.size(); k++) {
                            if (!x->inits[k].fromdefault && x->fieldindices[k] == sfi) {
                                order.push_back(k);
                                break;
                            }
                        }
                    }
                    U64(h, (uint64_t)order.size());
                    for (size_t k : order) {
                        Str(h, x->inits[k].name);
                        HashNode(h, x->inits[k].val, sc, depth + 1, false);
                    }
                } else {
                    HashFieldInits(h, x->inits, sc, depth + 1, concrete_mode);
                }
                break;
            }
            case NK_StructUpdate: {
                auto x = static_cast<const StructUpdate *>(n);
                if (x->type) { h.UpdateByte(1); HashType(h, x->type, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                HashNode(h, x->base, sc, depth + 1, concrete_mode);
                HashFieldInits(h, x->inits, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_IsExpr: {
                auto x = static_cast<const IsExpr *>(n);
                HashNode(h, x->expr, sc, depth + 1, concrete_mode);
                Scope psc = sc;
                HashPattern(h, x->pat, psc, depth + 1, concrete_mode);
                break;
            }
            case NK_Unary: {
                auto x = static_cast<const Unary *>(n);
                h.UpdateByte((uint8_t)x->op);
                HashNode(h, x->child, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_Binary: {
                auto x = static_cast<const Binary *>(n);
                h.UpdateByte((uint8_t)x->op);
                HashNode(h, x->left, sc, depth + 1, concrete_mode);
                HashNode(h, x->right, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_Dot: {
                auto x = static_cast<const Dot *>(n);
                if (x->enumtype) { h.UpdateByte(1); HashType(h, x->enumtype, sc, depth + 1, concrete_mode); }
                else { h.UpdateByte(0); HashNode(h, x->obj, sc, depth + 1, concrete_mode); }
                Str(h, x->name);
                if (concrete_mode && x->einst && x->einst->en) {
                    h.UpdateByte(1);
                    Str(h, HashEnum(x->einst->en));
                } else h.UpdateByte(0);
                break;
            }
            case NK_Call: {
                auto x = static_cast<const Call *>(n);
                HashNode(h, x->callee, sc, depth + 1, concrete_mode);
                U64(h, (uint64_t)x->tyargs.size());
                for (auto t : x->tyargs) HashType(h, t, sc, depth + 1, concrete_mode);
                size_t nargs = (!concrete_mode && x->ndefaults > 0 && x->firstdefault >= 0 &&
                                (size_t)x->firstdefault <= x->args.size())
                                   ? (size_t)x->firstdefault
                                   : x->args.size();
                U64(h, (uint64_t)nargs);
                for (size_t i = 0; i < nargs; i++) HashNode(h, x->args[i], sc, depth + 1, concrete_mode);
                if (x->trailing) { h.UpdateByte(1); HashNode(h, x->trailing, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                if (concrete_mode) {
                    U64(h, (uint64_t)x->builtin);
                    U64(h, (uint64_t)x->dispatch.size());
                    for (auto d : x->dispatch) if (d && d->sf) Str(h, d->sf->qname);
                }
                // 53C-COMPTIME-RUN-STRUCT-SOUNDNESS: hash baked/embedded byte blobs in BOTH pre-TC (`__baked<T>(id)`)
                // and post-TC (`x->shaderblob`) so editing a `#run` helper invalidates `test_fn1` & concrete CAS keys.
                const string *blob = x->shaderblob;
                if (!blob && !ast.shaders.empty() && x->args.size() == 1 && x->tyargs.size() == 1) {
                    auto cid = Is<Ident>(x->callee);
                    if (x->builtin == B_BAKED || (x->builtin < 0 && cid && GlobalLeaf(cid->name) == "__baked")) {
                        if (auto id = Is<IntLit>(x->args[0])) {
                            auto it = ast.shaders.find(cat("bake\n", id->val));
                            if (it != ast.shaders.end()) blob = &it->second;
                        }
                    }
                }
                if (blob) {
                    h.UpdateByte(1);
                    Tag(h, "BLOB");
                    Str(h, *blob);
                } else {
                    h.UpdateByte(0);
                }
                // Stage 38B: CAS soundness for `src_file()` / `src_line()` / `src_func()` (both pre-TC & post-TC).
                // Note: `Ident::ns` is the enclosing module's namespace, so check `GlobalLeaf(cid->name)`!
                if (x->args.empty() && x->tyargs.empty() && !x->trailing) {
                    auto cid = Is<Ident>(x->callee);
                    auto leaf = cid ? GlobalLeaf(cid->name) : string_view();
                    bool is_sfile = x->builtin == B_FILE || (x->builtin < 0 && leaf == "src_file");
                    bool is_sline = x->builtin == B_LINE || (x->builtin < 0 && leaf == "src_line");
                    bool is_sfunc = x->builtin == B_FUNC || (x->builtin < 0 && leaf == "src_func");
                    if (is_sfile || is_sline) {
                        auto [pf, pl] = ast.PlaceOf(x->line.fileidx, x->line.line);
                        if (is_sfile) {
                            auto slash = pf.find_last_of("/\\");
                            auto base = slash == string_view::npos ? pf : pf.substr(slash + 1);
                            Tag(h, "SFILE");
                            Str(h, base);
                        } else {
                            Tag(h, "SLINE");
                            U64(h, (uint64_t)pl);
                        }
                    } else if (is_sfunc) {
                        Tag(h, "SFUNC");
                        Str(h, x->srcfunc.empty() ? cur_fn_qname : x->srcfunc);
                    }
                }
                break;
            }
            case NK_Index: {
                auto x = static_cast<const Index *>(n);
                HashNode(h, x->obj, sc, depth + 1, concrete_mode);
                HashNode(h, x->idx, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_SliceExpr: {
                auto x = static_cast<const SliceExpr *>(n);
                h.UpdateByte((x->lo_from_end ? 1 : 0) | (x->hi_from_end ? 2 : 0) |
                             (x->lo ? 4 : 0) | (x->hi ? 8 : 0));
                HashNode(h, x->obj, sc, depth + 1, concrete_mode);
                if (x->lo) HashNode(h, x->lo, sc, depth + 1, concrete_mode);
                if (x->hi) HashNode(h, x->hi, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_AsCast: {
                auto x = static_cast<const AsCast *>(n);
                h.UpdateByte((x->unchecked ? 1 : 0) | (x->implicit ? 2 : 0));
                HashNode(h, x->child, sc, depth + 1, concrete_mode);
                HashType(h, (concrete_mode && x->totype) ? x->totype : x->type, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_RangeExpr: {
                auto x = static_cast<const RangeExpr *>(n);
                HashNode(h, x->lo, sc, depth + 1, concrete_mode);
                HashNode(h, x->hi, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_Block: {
                auto x = static_cast<const Block *>(n);
                Scope bsc = sc;
                U64(h, (uint64_t)x->stmts.size());
                for (auto st : x->stmts) HashNode(h, st, bsc, depth + 1, concrete_mode);
                if (x->tail) { h.UpdateByte(1); HashNode(h, x->tail, bsc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                break;
            }
            case NK_IfExpr: {
                auto x = static_cast<const IfExpr *>(n);
                if (concrete_mode && x->lowered) {
                    h.UpdateByte(2);
                    HashNode(h, x->lowered, sc, depth + 1, true);
                    break;
                }
                if (!concrete_mode && x->contract != 0) {
                    // Synthetic contract check (`if Q {} else { abort("requires/ensures failed: <raw>") }`):
                    // hash contract kind + alpha-renamed condition/thenb, omitting raw-source abort text.
                    h.UpdateByte((uint8_t)(0x80u | (x->contract & 0x0Fu)));
                    HashNode(h, x->cond, sc, depth + 1, false);
                    HashNode(h, x->thenb, sc, depth + 1, false);
                    break;
                }
                h.UpdateByte(x->elseb ? 1 : 0);
                HashNode(h, x->cond, sc, depth + 1, concrete_mode);
                HashNode(h, x->thenb, sc, depth + 1, concrete_mode);
                if (x->elseb) HashNode(h, x->elseb, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_TryExpr: {
                auto x = static_cast<const TryExpr *>(n);
                h.UpdateByte((uint8_t)x->kind);
                HashNode(h, x->expr, sc, depth + 1, concrete_mode);
                if (x->dflt) { h.UpdateByte(1); HashNode(h, x->dflt, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                break;
            }
            case NK_MatchExpr: {
                auto x = static_cast<const MatchExpr *>(n);
                if (concrete_mode && x->lowered) {
                    h.UpdateByte(1);
                    HashNode(h, x->lowered, sc, depth + 1, true);
                    break;
                }
                h.UpdateByte(0);
                Str(h, x->expansion_name);
                HashNode(h, x->scrutinee, sc, depth + 1, concrete_mode);
                U64(h, (uint64_t)x->extra_scrutinees.size());
                for (auto s : x->extra_scrutinees) HashNode(h, s, sc, depth + 1, concrete_mode);
                U64(h, (uint64_t)x->expansion_args.size());
                for (auto a : x->expansion_args) HashNode(h, a, sc, depth + 1, concrete_mode);
                HashArms(h, x->arms, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_EarlyBlock:
                HashNode(h, static_cast<const EarlyBlock *>(n)->body, sc, depth + 1, concrete_mode);
                break;
            case NK_While: {
                auto x = static_cast<const While *>(n);
                HashNode(h, x->cond, sc, depth + 1, concrete_mode);
                HashNode(h, x->body, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_LoopExpr:
                HashNode(h, static_cast<const LoopExpr *>(n)->body, sc, depth + 1, concrete_mode);
                break;
            case NK_ForLoop: {
                auto x = static_cast<const ForLoop *>(n);
                h.UpdateByte((x->byref ? 2 : 0) |
                             (x->vartype ? 4 : 0) | (!x->idxvar.empty() ? 8 : 0) |
                             (x->idxtype ? 16 : 0));
                h.UpdateByte((uint8_t)x->par);
                if (concrete_mode) U64(h, (uint64_t)x->reductions.size());
                HashNode(h, x->iter, sc, depth + 1, concrete_mode);
                Scope lsc = sc;
                if (x->pat) { h.UpdateByte(1); HashRPat(h, x->pat, lsc, depth + 1, concrete_mode); }
                else { h.UpdateByte(0); U64(h, (uint64_t)lsc.BindVar(x->var)); }
                if (x->vartype) HashType(h, x->vartype, lsc, depth + 1, concrete_mode);
                if (!x->idxvar.empty()) U64(h, (uint64_t)lsc.BindVar(x->idxvar));
                if (x->idxtype) HashType(h, x->idxtype, lsc, depth + 1, concrete_mode);
                if (concrete_mode) {
                    if (x->vdef && x->vdef->type) { h.UpdateByte(1); HashType(h, x->vdef->type, lsc, depth + 1, true); }
                    else h.UpdateByte(0);
                    if (x->idxdef && x->idxdef->type) { h.UpdateByte(1); HashType(h, x->idxdef->type, lsc, depth + 1, true); }
                    else h.UpdateByte(0);
                }
                HashNode(h, x->body, lsc, depth + 1, concrete_mode);
                break;
            }
            case NK_ConstFor: {
                auto x = static_cast<const ConstFor *>(n);
                h.UpdateByte((uint8_t)x->source);
                h.UpdateByte(x->range_inclusive ? 1 : 0);
                U64(h, (uint64_t)x->types.size());
                for (auto t : x->types) HashType(h, t, sc, depth + 1, concrete_mode);
                U64(h, (uint64_t)x->constants.size());
                for (auto c : x->constants) HashNode(h, c, sc, depth + 1, concrete_mode);
                Scope csc = sc;
                for (auto &nm : x->names) {
                    U64(h, (uint64_t)csc.BindVar(nm));
                    U64(h, (uint64_t)csc.BindTy(nm));
                }
                if (x->body) { h.UpdateByte(1); HashNode(h, x->body, csc, depth + 1, concrete_mode); }
                else if (x->armfragments) { h.UpdateByte(2); HashArms(h, x->arms, csc, depth + 1, concrete_mode); }
                else { h.UpdateByte(3); HashFieldInits(h, x->inits, csc, depth + 1, concrete_mode); }
                break;
            }
            case NK_ConstIf: {
                auto x = static_cast<const ConstIf *>(n);
                if (concrete_mode && x->lowered) {
                    HashNode(h, x->lowered, sc, depth + 1, true);
                    break;
                }
                U64(h, (uint64_t)x->branches.size());
                for (auto &br : x->branches) {
                    if (br.cond) { h.UpdateByte(1); HashNode(h, br.cond, sc, depth + 1, concrete_mode); }
                    else h.UpdateByte(0);
                    Scope bsc = sc;
                    if (br.body) { h.UpdateByte(1); HashNode(h, br.body, bsc, depth + 1, concrete_mode); }
                    else if (x->armfragments) { h.UpdateByte(2); HashArms(h, br.arms, bsc, depth + 1, concrete_mode); }
                    else { h.UpdateByte(3); HashFieldInits(h, br.inits, bsc, depth + 1, concrete_mode); }
                }
                break;
            }
            case NK_ConstQuery: {
                auto x = static_cast<const ConstQuery *>(n);
                h.UpdateByte((uint8_t)x->query);
                Str(h, x->fn_ns);
                if (x->query == Q_EFFECTS_HAS || x->query == Q_EFFECTS_MASK || x->query == Q_EFFECTS_SUBSET) {
                    int tid = x->explicit_ns ? -1 : sc.LookupTy(x->name);
                    if (tid >= 0) { Tag(h, "$t"); U64(h, (uint64_t)tid); }
                    else Str(h, x->name);
                } else {
                    Str(h, x->name);
                }
                Str(h, x->arg);
                U64(h, (uint64_t)x->types.size());
                for (auto t : x->types) HashType(h, t, sc, depth + 1, concrete_mode);
                if (x->query == Q_EFFECTS_SUBSET && x->resolved) HashNode(h, x->resolved, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_ConstAssert: {
                auto x = static_cast<const ConstAssert *>(n);
                HashNode(h, x->cond, sc, depth + 1, concrete_mode);
                HashNode(h, x->msg, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_StrInterp: {
                auto x = static_cast<const StrInterp *>(n);
                U64(h, (uint64_t)x->segs.size());
                for (auto &sg : x->segs) Str(h, sg);
                U64(h, (uint64_t)x->holes.size());
                for (auto ho : x->holes) HashNode(h, ho, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_Return: {
                auto x = static_cast<const Return *>(n);
                Str(h, x->from);
                U64(h, (uint64_t)x->vals.size());
                for (auto v : x->vals) HashNode(h, v, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_Break: {
                auto x = static_cast<const Break *>(n);
                if (x->val) { h.UpdateByte(1); HashNode(h, x->val, sc, depth + 1, concrete_mode); }
                else h.UpdateByte(0);
                break;
            }
            case NK_Defer:
                HashNode(h, static_cast<const Defer *>(n)->body, sc, depth + 1, concrete_mode);
                break;
            case NK_Yield: {
                auto x = static_cast<const Yield *>(n);
                h.UpdateByte((x->hasas ? 1 : 0) | (x->val ? 2 : 0));
                if (x->val) HashNode(h, x->val, sc, depth + 1, concrete_mode);
                // `yield e as (V1, V2)` names ADT variants (semantically visible, NOT alpha-renamed).
                U64(h, (uint64_t)x->as.size());
                for (auto &a : x->as) Str(h, a.first);
                break;
            }
            case NK_FunVal: {
                auto x = static_cast<const FunVal *>(n);
                Scope fsc = sc;
                U64(h, (uint64_t)x->params.size());
                for (auto &pm : x->params) {
                    h.UpdateByte((pm.isvar ? 1 : 0) | (pm.pat_byref ? 2 : 0) | (pm.type ? 4 : 0));
                    if (pm.type) HashType(h, pm.type, fsc, depth + 1, concrete_mode);
                    if (pm.pat) { h.UpdateByte(1); HashRPat(h, pm.pat, fsc, depth + 1, concrete_mode); }
                    else { h.UpdateByte(0); U64(h, (uint64_t)fsc.BindVar(pm.name)); }
                }
                HashNode(h, x->body, fsc, depth + 1, concrete_mode);
                break;
            }
            case NK_VarDecl: {
                auto x = static_cast<const VarDecl *>(n);
                HashNotes(h, x->notes);
                h.UpdateByte((x->isconst ? 1 : 0) | (x->isvar ? 2 : 0) |
                             (x->byref ? 4 : 0) | (x->type ? 8 : 0) | (x->pat ? 16 : 0));
                h.UpdateByte((uint8_t)x->reusable);
                if (x->type) HashType(h, x->type, sc, depth + 1, concrete_mode);
                U64(h, (uint64_t)x->inits.size());
                for (auto ini : x->inits) HashNode(h, ini, sc, depth + 1, concrete_mode);
                if (x->pat) HashRPat(h, x->pat, sc, depth + 1, concrete_mode);
                else {
                    U64(h, (uint64_t)x->names.size());
                    for (auto &nm : x->names) U64(h, (uint64_t)sc.BindVar(nm));
                }
                if (concrete_mode) {
                    U64(h, (uint64_t)x->defs.size());
                    for (auto d : x->defs) {
                        if (d && d->type) { h.UpdateByte(1); HashType(h, d->type, sc, depth + 1, true); }
                        else h.UpdateByte(0);
                    }
                }
                break;
            }
            case NK_Assign: {
                auto x = static_cast<const Assign *>(n);
                h.UpdateByte((uint8_t)x->op);
                HashNode(h, x->lval, sc, depth + 1, concrete_mode);
                HashNode(h, x->rhs, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_IncDec: {
                auto x = static_cast<const IncDec *>(n);
                h.UpdateByte((uint8_t)x->op);
                HashNode(h, x->lval, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_InlineBlock: {
                auto ib = static_cast<const InlineBlock *>(n);
                // G1: For pure `@z3::opaque` inlined callees without mutable-ref params, hash only
                // the call header (`inline_arg`/`synthetic_header`/`__old*`/`requires`) + callee
                // signature & contracts so editing the opaque body keeps callers on `z3fn8` CAS!
                if (modular_opaque && IsPureImmutableOpaqueInline(ib)) {
                    Tag(h, "IB_OPQ");
                    ForEachOpaqueHeaderStmt(ib, [&](const Node *s0) {
                        HashNode(h, s0, sc, depth + 1, concrete_mode);
                    });
                    HashOpaqueSpecSig(h, ib->spec);
                    break;
                }
                HashNode(h, ib->body, sc, depth + 1, concrete_mode);
                break;
            }
            case NK_FnDecl: {
                auto x = static_cast<const FnDecl *>(n);
                if (x->sf) HashFunctionInto(h, x->sf, sc, depth + 1);
                break;
            }
            case NK_StructDecl: {
                auto x = static_cast<const StructDecl *>(n);
                if (x->st) Str(h, HashStruct(x->st));
                break;
            }
            case NK_EnumDecl: {
                auto x = static_cast<const EnumDecl *>(n);
                if (x->en) Str(h, HashEnum(x->en));
                break;
            }
            case NK_AliasDecl: {
                auto x = static_cast<const AliasDecl *>(n);
                if (x->al) Str(h, HashAlias(x->al));
                break;
            }
        }
    }

    string HashStruct(const SStruct *st) {
        if (!st) return "";
        if (auto it = st_memo.find(st); it != st_memo.end()) return it->second;
        if (auto it = active.find(st); it != active.end()) {
            cur_min_rec = std::min(cur_min_rec, it->second);
            return cat("$recS", (int)active.size() - it->second);
        }
        int aid = (int)active.size();
        active[st] = aid;
        int prev_min = cur_min_rec;
        cur_min_rec = INT32_MAX;
        Blake3 h;
        Tag(h, "STRUCT");
        HashNotes(h, st->notes);
        h.UpdateByte((st->issealed ? 1 : 0) | (st->isroot ? 2 : 0) |
                     (st->issoa ? 4 : 0) | (st->istuple ? 8 : 0) | (st->isanon ? 16 : 0));
        Scope sc;
        U64(h, (uint64_t)st->generics.size());
        for (auto &g : st->generics) {
            h.UpdateByte((g.isconst ? 1 : 0) | (g.integer ? 2 : 0));
            U64(h, (uint64_t)sc.BindTy(g.name));
            if (g.isconst || g.integer) U64(h, (uint64_t)sc.BindVar(g.name));
            if (g.bound) { h.UpdateByte(1); HashType(h, g.bound, sc); }
            else h.UpdateByte(0);
        }
        U64(h, (uint64_t)st->const_requires.size());
        for (auto ca : st->const_requires) { Scope csc = sc; HashNode(h, ca, csc); }
        U64(h, (uint64_t)st->fields.size());
        for (auto &f : st->fields) HashField(h, f, sc);
        U64(h, (uint64_t)st->invariants.size());
        for (auto inv : st->invariants) { Scope isc = sc; HashNode(h, inv, isc); }
        active.erase(st);
        auto hex = h.Hex();
        if (cur_min_rec >= aid) st_memo[st] = hex;
        cur_min_rec = std::min(prev_min, cur_min_rec);
        return hex;
    }

    string HashStructInst(const StructInst *si) {
        if (!si) return "";
        if (auto it = si_memo.find(si); it != si_memo.end()) return it->second;
        if (auto it = active.find(si); it != active.end()) {
            cur_min_rec = std::min(cur_min_rec, it->second);
            return cat("$recSI", (int)active.size() - it->second);
        }
        int aid = (int)active.size();
        active[si] = aid;
        int prev_min = cur_min_rec;
        cur_min_rec = INT32_MAX;
        Blake3 h;
        Tag(h, "SINST");
        Scope sc;
        U64(h, (uint64_t)si->ftypes.size());
        for (auto ft : si->ftypes) HashType(h, ft, sc, 0, true);
        active.erase(si);
        auto hex = h.Hex();
        if (cur_min_rec >= aid) si_memo[si] = hex;
        cur_min_rec = std::min(prev_min, cur_min_rec);
        return hex;
    }

    string HashEnum(const SEnum *en) {
        if (!en) return "";
        if (auto it = en_memo.find(en); it != en_memo.end()) return it->second;
        if (auto it = active.find(en); it != active.end()) {
            cur_min_rec = std::min(cur_min_rec, it->second);
            return cat("$recE", (int)active.size() - it->second);
        }
        int aid = (int)active.size();
        active[en] = aid;
        int prev_min = cur_min_rec;
        cur_min_rec = INT32_MAX;
        Blake3 h;
        Tag(h, "ENUM");
        HashNotes(h, en->notes);
        Scope sc;
        U64(h, (uint64_t)en->generics.size());
        for (auto &g : en->generics) {
            h.UpdateByte((g.isconst ? 1 : 0) | (g.integer ? 2 : 0));
            U64(h, (uint64_t)sc.BindTy(g.name));
            if (g.isconst || g.integer) U64(h, (uint64_t)sc.BindVar(g.name));
            if (g.bound) { h.UpdateByte(1); HashType(h, g.bound, sc); }
            else h.UpdateByte(0);
        }
        U64(h, (uint64_t)en->const_requires.size());
        for (auto cr : en->const_requires) HashNode(h, cr, sc);
        U64(h, (uint64_t)en->variants.size());
        for (auto &v : en->variants) {
            Str(h, v.name);
            HashNotes(h, v.notes);
            h.UpdateByte(v.has_payload ? 1 : 0);
            U64(h, (uint64_t)v.fields.size());
            for (auto &f : v.fields) HashField(h, f, sc);
        }
        active.erase(en);
        auto hex = h.Hex();
        if (cur_min_rec >= aid) en_memo[en] = hex;
        cur_min_rec = std::min(prev_min, cur_min_rec);
        return hex;
    }

    string HashAlias(const SAlias *al) {
        if (!al) return "";
        if (auto it = al_memo.find(al); it != al_memo.end()) return it->second;
        if (auto it = active.find(al); it != active.end()) {
            cur_min_rec = std::min(cur_min_rec, it->second);
            return cat("$recA", (int)active.size() - it->second);
        }
        int aid = (int)active.size();
        active[al] = aid;
        int prev_min = cur_min_rec;
        cur_min_rec = INT32_MAX;
        Blake3 h;
        Tag(h, "ALIAS");
        HashNotes(h, al->notes);
        Scope sc;
        HashType(h, al->type, sc);
        active.erase(al);
        auto hex = h.Hex();
        if (cur_min_rec >= aid) al_memo[al] = hex;
        cur_min_rec = std::min(prev_min, cur_min_rec);
        return hex;
    }

    string HashGlobal(const VarDecl *g) {
        if (!g) return "";
        if (auto it = gl_memo.find(g); it != gl_memo.end()) return it->second;
        if (auto it = active.find(g); it != active.end()) {
            cur_min_rec = std::min(cur_min_rec, it->second);
            return cat("$recG", (int)active.size() - it->second);
        }
        int aid = (int)active.size();
        active[g] = aid;
        int prev_min = cur_min_rec;
        cur_min_rec = INT32_MAX;
        Blake3 h;
        Tag(h, "GLOBAL");
        Str(h, g->ns);
        U64(h, (uint64_t)g->names.size());
        for (auto nm : g->names) Str(h, nm);
        Scope sc;
        HashNode(h, g, sc, 0, false);
        active.erase(g);
        auto hex = h.Hex();
        if (cur_min_rec >= aid) gl_memo[g] = hex;
        cur_min_rec = std::min(prev_min, cur_min_rec);
        return hex;
    }

    void HashFunctionInto(Blake3 &h, const SFunction *sf, Scope sc, int depth = 0) {
        Tag(h, "FN");
        HashNotes(h, sf->notes);
        uint64_t flags = (sf->isextern ? 1ULL : 0) | (sf->isexport ? 2ULL : 0) |
                         (sf->trusted ? 4ULL : 0) | (sf->ispure ? 8ULL : 0) |
                         (sf->checkfree ? 16ULL : 0) | (sf->issimd ? 32ULL : 0) |
                         (sf->isinline ? 64ULL : 0) | (sf->isrec ? 128ULL : 0) |
                         (sf->iscoro ? 256ULL : 0) | (sf->isthread ? 512ULL : 0) |
                         (sf->has_rets ? 1024ULL : 0);
        U64(h, flags);
        if (sf->isextern || sf->isexport) {
            Str(h, sf->cname);
            Str(h, sf->dylib);
        }
        U64(h, (uint64_t)sf->generics.size());
        for (auto &g : sf->generics) {
            h.UpdateByte((g.isconst ? 1 : 0) | (g.integer ? 2 : 0));
            U64(h, (uint64_t)sc.BindTy(g.name));
            if (g.isconst || g.integer) U64(h, (uint64_t)sc.BindVar(g.name));
            if (g.bound) { h.UpdateByte(1); HashType(h, g.bound, sc, depth + 1, false); }
            else h.UpdateByte(0);
        }
        U64(h, (uint64_t)sf->params.size());
        for (auto &pm : sf->params) {
            HashNotes(h, pm.notes);
            h.UpdateByte((pm.isvar ? 1 : 0) | (pm.pat_byref ? 2 : 0) |
                         (pm.anon_unit_param ? 4 : 0) | (pm.type ? 8 : 0) |
                         (pm.defaultval ? 16 : 0));
            if (pm.type) HashType(h, pm.type, sc, depth + 1, false);
            if (pm.pat) { h.UpdateByte(1); HashRPat(h, pm.pat, sc, depth + 1, false); }
            else { h.UpdateByte(0); U64(h, (uint64_t)sc.BindVar(pm.name)); }
            if (pm.defaultval) HashNode(h, pm.defaultval, sc, depth + 1, false);
        }
        U64(h, (uint64_t)sf->rets.size());
        for (auto r : sf->rets) HashType(h, r, sc, depth + 1, false);
        if (sf->yieldtype) { h.UpdateByte(1); HashType(h, sf->yieldtype, sc, depth + 1, false); }
        else h.UpdateByte(0);
        if (sf->resumetype) { h.UpdateByte(1); HashType(h, sf->resumetype, sc, depth + 1, false); }
        else h.UpdateByte(0);
        U64(h, (uint64_t)sf->const_requires.size());
        for (auto ca : sf->const_requires) HashNode(h, ca, sc, depth + 1, false);
        U64(h, (uint64_t)sf->requires_.size());
        for (auto rq : sf->requires_) HashNode(h, rq, sc, depth + 1, false);
        if (sf->clause) { h.UpdateByte(1); HashNode(h, sf->clause, sc, depth + 1, false); }
        else h.UpdateByte(0);
        U64(h, (uint64_t)sf->olds.size());
        for (auto ol : sf->olds) HashNode(h, ol, sc, depth + 1, false);
        U64(h, (uint64_t)sf->ensures_.size());
        for (auto en : sf->ensures_) HashNode(h, en, sc, depth + 1, false);
        if (sf->promise) { h.UpdateByte(1); HashNode(h, sf->promise, sc, depth + 1, false); }
        else h.UpdateByte(0);
        auto prev_fn = cur_fn_qname;
        cur_fn_qname = sf->qname;
        if (sf->body) { h.UpdateByte(1); HashNode(h, sf->body, sc, depth + 1, false); }
        else h.UpdateByte(0);
        cur_fn_qname = prev_fn;
    }

    string HashFunction(const SFunction *sf) {
        if (!sf) return "";
        if (auto it = fn_memo.find(sf); it != fn_memo.end()) return it->second;
        if (auto it = active.find(sf); it != active.end()) {
            cur_min_rec = std::min(cur_min_rec, it->second);
            return cat("$recF", (int)active.size() - it->second);
        }
        int aid = (int)active.size();
        active[sf] = aid;
        int prev_min = cur_min_rec;
        cur_min_rec = INT32_MAX;
        Blake3 h;
        Scope sc;
        HashFunctionInto(h, sf, sc, 0);
        active.erase(sf);
        auto hex = h.Hex();
        if (cur_min_rec >= aid) fn_memo[sf] = hex;
        cur_min_rec = std::min(prev_min, cur_min_rec);
        return hex;
    }

    // Hashes a concrete monomorphized FnSpec for GPU PTX/GLSL/SPIR-V CAS:
    // Includes entry-point & param names (used verbatim in `.entry` and GLSL `Buf_<p>`),
    // `sp->bindings` (const generics like `SharedTile<f32, N>`), concrete `argtypes`/`rets`,
    // concrete `sp->body`, and transitive worklist of EVERY reachable specialized callee!
    string HashFnSpec(const FnSpec *root) {
        if (!root || !root->sf) return "";
        Blake3 h;
        Tag(h, "GPU_SPEC");
        set<const FnSpec *> visited;
        vector<const FnSpec *> work = { root };
        visited.insert(root);
        for (size_t wi = 0; wi < work.size(); wi++) {
            auto sp = work[wi];
            if (!sp || !sp->sf) continue;
            Tag(h, "SP");
            Str(h, sp->sf->qname);
            Str(h, sp->sf->name);
            h.UpdateByte((sp->sf->isextern ? 1 : 0) | (sp->sf->trusted ? 2 : 0) | (sp->sf->ispure ? 4 : 0));
            HashNotes(h, sp->sf->notes);
            Scope sc;
            U64(h, (uint64_t)sp->bindings.size());
            for (auto &[bn, bt] : sp->bindings) {
                Str(h, bn);
                HashType(h, bt, sc, 0, true);
            }
            U64(h, (uint64_t)sp->sf->params.size());
            for (auto &pm : sp->sf->params) {
                h.UpdateByte(pm.isvar ? 1 : 0);
                HashNotes(h, pm.notes);
                Str(h, pm.name);  // Preserved verbatim for PTX/GLSL buffer bindings!
                sc.BindVar(pm.name);
            }
            U64(h, (uint64_t)sp->argtypes.size());
            for (auto t : sp->argtypes) HashType(h, t, sc, 0, true);
            U64(h, (uint64_t)sp->rets.size());
            for (auto r : sp->rets) HashType(h, r, sc, 0, true);
            // Hash function-level contracts (`extern fn` has `sp->body == nullptr`!).
            U64(h, (uint64_t)sp->sf->requires_.size());
            for (auto rq : sp->sf->requires_) HashNode(h, rq, sc, 0, false);
            if (sp->sf->clause) { h.UpdateByte(1); HashNode(h, sp->sf->clause, sc, 0, false); }
            else h.UpdateByte(0);
            U64(h, (uint64_t)sp->sf->olds.size());
            for (auto ol : sp->sf->olds) HashNode(h, ol, sc, 0, false);
            U64(h, (uint64_t)sp->sf->ensures_.size());
            for (auto en : sp->sf->ensures_) HashNode(h, en, sc, 0, false);
            if (sp->sf->promise) { h.UpdateByte(1); HashNode(h, sp->sf->promise, sc, 0, false); }
            else h.UpdateByte(0);
            if (sp->body) {
                h.UpdateByte(1);
                auto prev_fn = cur_fn_qname;
                cur_fn_qname = sp->sf->qname;
                HashNode(h, sp->body, sc, 0, true);
                cur_fn_qname = prev_fn;
                function<void(const Node *)> walk = [&](const Node *n) {
                    if (!n) return;
                    if (auto c = Is<Call>(n)) {
                        if (c->spec && visited.insert(c->spec).second) work.push_back(c->spec);
                        for (auto d : c->dispatch)
                            if (d && visited.insert(d).second) work.push_back(d);
                    }
                    RunChildren(const_cast<Node *>(n), [&](Node *ch) { walk(ch); });
                };
                walk(sp->body);
            } else {
                h.UpdateByte(0);
            }
        }
        return h.Hex();
    }

    static bool HasNoteName(const vector<Note> &notes, string_view name) {
        for (auto &n : notes) if (n.name == name) return true;
        return false;
    }

    bool modular_opaque = false;

    static bool IsPureImmutableOpaqueInline(const InlineBlock *ib) {
        if (!ib || !ib->spec || !ib->spec->sf || !ib->spec->sf->ispure ||
            !HasNoteName(ib->spec->sf->notes, "z3::opaque"))
            return false;
        for (auto &pm : ib->spec->sf->params) if (pm.isvar) return false;
        return true;
    }

    template<typename Fn>
    static void ForEachOpaqueHeaderStmt(const InlineBlock *ib, Fn &&fn) {
        if (!ib || !ib->body) return;
        for (auto s0 : ib->body->stmts) {
            if (auto d = Is<VarDecl>(s0); d && (d->inline_arg || d->synthetic_header ||
                    (d->defs.size() == 1 && d->defs[0] && d->defs[0]->name.substr(0, 5) == "__old"))) {
                fn(s0);
                continue;
            }
            if (auto ie = Is<IfExpr>(s0); ie && ie->contract == 1) {
                fn(s0);
                continue;
            }
            break;
        }
    }

    void HashSpecHeader(Blake3 &h, const char *tag, const FnSpec *sp, Scope &sc) {
        Tag(h, tag);
        Str(h, sp->sf->qname);
        h.UpdateByte((sp->sf->isextern ? 1 : 0) | (sp->sf->trusted ? 2 : 0) |
                     (sp->sf->ispure ? 4 : 0) | (sp->sf->checkfree ? 8 : 0));
        HashNotes(h, sp->sf->notes);
        U64(h, (uint64_t)sp->bindings.size());
        for (auto &[bn, bt] : sp->bindings) {
            Str(h, bn);
            HashType(h, bt, sc, 0, true);
        }
        U64(h, (uint64_t)sp->sf->params.size());
        for (auto &pm : sp->sf->params) {
            h.UpdateByte(pm.isvar ? 1 : 0);
            HashNotes(h, pm.notes);
            U64(h, (uint64_t)sc.BindVar(pm.name));
        }
        U64(h, (uint64_t)sp->argtypes.size());
        for (auto t : sp->argtypes) HashType(h, t, sc, 0, true);
        U64(h, (uint64_t)sp->rets.size());
        for (auto r : sp->rets) HashType(h, r, sc, 0, true);
        U64(h, (uint64_t)sp->sf->requires_.size());
        for (auto rq : sp->sf->requires_) HashNode(h, rq, sc, 0, false);
        if (sp->sf->clause) { h.UpdateByte(1); HashNode(h, sp->sf->clause, sc, 0, false); }
        else h.UpdateByte(0);
        U64(h, (uint64_t)sp->sf->olds.size());
        for (auto ol : sp->sf->olds) HashNode(h, ol, sc, 0, false);
        U64(h, (uint64_t)sp->sf->ensures_.size());
        for (auto en : sp->sf->ensures_) HashNode(h, en, sc, 0, false);
        if (sp->sf->promise) { h.UpdateByte(1); HashNode(h, sp->sf->promise, sc, 0, false); }
        else h.UpdateByte(0);
    }

    void HashOpaqueSpecSig(Blake3 &h, const FnSpec *sp) {
        if (!sp || !sp->sf) return;
        Scope sc;
        HashSpecHeader(h, "OPQ", sp, sc);
        // Hash any globals (including imported-namespace & transitive global initializers)
        // referenced inside the opaque callee's contract clauses so editing `const A = 10`
        // referenced via `const B = A + 1` in `ensures result == B` invalidates callers' `z3fn8`!
        if (!globals_idx_built) {
            globals_idx_built = true;
            for (auto cand : ast.globals) {
                if (!cand) continue;
                for (auto d : cand->defs)
                    if (d && !d->name.empty()) {
                        auto &vec = globals_by_name[d->name];
                        if (vec.empty() || vec.back() != cand) vec.push_back(cand);
                    }
            }
        }
        set<const VarDecl *> seen_g;
        vector<string> ghashes;
        function<void(const Node *, string_view)> scan_cg = [&](const Node *n, string_view cur_ns) {
            if (!n) return;
            if (auto id = Is<Ident>(n)) {
                string_view ns = cur_ns, nm = id->name;
                bool qualified = false;
                if (auto sep = nm.rfind("::"); sep != string_view::npos) {
                    ns = nm.substr(0, sep);
                    nm = nm.substr(sep + 2);
                    qualified = true;
                }
                if (auto it = globals_by_name.find(nm); it != globals_by_name.end()) {
                    const VarDecl *g = nullptr;
                    for (auto cand : it->second) {
                        bool ns_match = (cand->ns == ns) || (!qualified && cand->ns.empty());
                        if (!ns_match) continue;
                        g = cand;
                        if (cand->ns == ns) break;
                    }
                    if (!g && !qualified) {
                        // Fallback for unqualified globals imported via `use mod::K` / `use mod::*`.
                        for (auto cand : it->second) {
                            if (seen_g.insert(cand).second) {
                                ghashes.push_back(HashGlobal(cand));
                                for (auto in : cand->inits) scan_cg(in, cand->ns);
                            }
                        }
                    } else if (g && seen_g.insert(g).second) {
                        ghashes.push_back(HashGlobal(g));
                        for (auto in : g->inits) scan_cg(in, g->ns);
                    }
                }
            }
            RunChildren(const_cast<Node *>(n), [&](Node *ch) { scan_cg(ch, cur_ns); });
        };
        for (auto rq : sp->sf->requires_) scan_cg(rq, sp->sf->ns);
        if (sp->sf->clause) scan_cg(sp->sf->clause, sp->sf->ns);
        for (auto ol : sp->sf->olds) scan_cg(ol, sp->sf->ns);
        for (auto en : sp->sf->ensures_) scan_cg(en, sp->sf->ns);
        if (sp->sf->promise) scan_cg(sp->sf->promise, sp->sf->ns);
        std::sort(ghashes.begin(), ghashes.end());
        U64(h, (uint64_t)ghashes.size());
        for (auto &gh : ghashes) Str(h, gh);
    }

    // Step 42-0 (G1) + `53C-FAST-DEV-BUILD-CAS`: Memoized modular Z3 FnSpec hasher (`O(|V|+|E|)`).
    // Caches each `FnSpec`'s self header+body hash and direct/opaque callees in `spec_self_memo`
    // so shared stdlib callees are hashed ONCE per `AstSemanticHasher` instead of once per root!
    const ModularSpecSelf &GetModularSpecSelf(const FnSpec *sp) {
        if (auto it = spec_self_memo.find(sp); it != spec_self_memo.end()) return it->second;
        ModularSpecSelf entry;
        Blake3 sh;
        Scope sc;
        bool prev_mod = modular_opaque;
        modular_opaque = true;
        HashSpecHeader(sh, "SP", sp, sc);
        if (sp->body) {
            sh.UpdateByte(1);
            auto prev_fn = cur_fn_qname;
            cur_fn_qname = sp->sf->qname;
            HashNode(sh, sp->body, sc, 0, true);
            cur_fn_qname = prev_fn;
            set<const FnSpec *> seen_dir, seen_opq;
            auto record_callee = [&](const FnSpec *csp) {
                if (!csp || !csp->sf) return;
                if (HasNoteName(csp->sf->notes, "z3::opaque")) {
                    if (seen_opq.insert(csp).second) entry.opaque_callees.push_back(csp);
                } else if (seen_dir.insert(csp).second) {
                    entry.direct_callees.push_back(csp);
                }
            };
            function<void(const Node *)> walk = [&](const Node *n) {
                if (!n) return;
                if (auto ib = Is<InlineBlock>(n); ib && IsPureImmutableOpaqueInline(ib)) {
                    ForEachOpaqueHeaderStmt(ib, [&](const Node *s0) { walk(s0); });
                    return;
                }
                if (auto c = Is<Call>(n)) {
                    record_callee(c->spec);
                    for (auto d : c->dispatch) record_callee(d);
                }
                RunChildren(const_cast<Node *>(n), [&](Node *ch) { walk(ch); });
            };
            walk(sp->body);
        } else {
            sh.UpdateByte(0);
        }
        modular_opaque = prev_mod;
        entry.self_hex = sh.Hex();
        return spec_self_memo.emplace(sp, std::move(entry)).first->second;
    }

    const string &GetOpaqueSigHex(const FnSpec *csp) {
        if (auto it = opq_sig_memo.find(csp); it != opq_sig_memo.end()) return it->second;
        Blake3 oh;
        HashOpaqueSpecSig(oh, csp);
        return opq_sig_memo.emplace(csp, oh.Hex()).first->second;
    }

    string HashFnSpecModular(const FnSpec *root) {
        if (!root || !root->sf) return "";
        Blake3 h;
        Tag(h, "Z3_SPEC_M2");
        set<const FnSpec *> visited;
        set<const FnSpec *> opq_hashed;
        vector<const FnSpec *> work = { root };
        visited.insert(root);
        for (size_t wi = 0; wi < work.size(); wi++) {
            auto sp = work[wi];
            if (!sp || !sp->sf) continue;
            const auto &ms = GetModularSpecSelf(sp);
            h.Update(ms.self_hex);
            h.UpdateByte('\n');
            for (auto osp : ms.opaque_callees) {
                if (opq_hashed.insert(osp).second) {
                    h.Update("OPQ:");
                    h.Update(GetOpaqueSigHex(osp));
                    h.UpdateByte('\n');
                }
            }
            for (auto csp : ms.direct_callees) {
                if (visited.insert(csp).second) work.push_back(csp);
            }
        }
        return h.Hex();
    }
};

// Alpha-normalizes Z3 SMT-LIB2 solver output for CAS keying:
// - Skips `;...\n` comments verbatim.
// - Handles SMT-LIB2 `""` string escaping (NOT `\"`).
// - Lexes full SMT-LIB2 simple-symbol charset (`~!@$%^&*_-+=<>.?/` + alnum) AND
//   `|quoted|` symbols.
// - Renames every Z3 fresh symbol (`<name>!<digits>`) to collision-proof
//   non-printable `\x01<idx>\x02` in order of first appearance.
inline string CanonicalizeSmtForCas(string_view smt) {
    string out;
    out.reserve(smt.size());
    unordered_map<string_view, string> sym_map;
    size_t i = 0, n = smt.size();
    auto is_smt_sym = [](unsigned char c) {
        if (isalnum(c)) return true;
        switch (c) {
            case '~': case '!': case '@': case '$': case '%': case '^': case '&':
            case '*': case '_': case '-': case '+': case '=': case '<': case '>':
            case '.': case '?': case '/': return true;
            default: return false;
        }
    };
    auto is_fresh_tok = [](string_view tok) -> bool {
        if (tok.size() >= 2 && tok.front() == '|' && tok.back() == '|')
            tok = tok.substr(1, tok.size() - 2);
        auto bang = tok.rfind('!');
        if (bang == string_view::npos || bang == 0 || bang + 1 >= tok.size()) return false;
        for (size_t k = bang + 1; k < tok.size(); k++)
            if (!isdigit((unsigned char)tok[k])) return false;
        return true;
    };
    while (i < n) {
        unsigned char c = (unsigned char)smt[i];
        if (c == ';') {
            while (i < n && smt[i] != '\n') out.push_back(smt[i++]);
        } else if (c == '"') {
            out.push_back(smt[i++]);
            while (i < n) {
                char ch = smt[i++];
                out.push_back(ch);
                if (ch == '"') {
                    if (i < n && smt[i] == '"') out.push_back(smt[i++]);  // SMT-LIB2 "" escape
                    else break;
                }
            }
        } else if (c == '|') {
            size_t start = i++;
            while (i < n && smt[i] != '|') i++;
            if (i < n) i++;
            string_view tok = smt.substr(start, i - start);
            if (is_fresh_tok(tok)) {
                auto it = sym_map.find(tok);
                if (it == sym_map.end())
                    it = sym_map.emplace(tok, cat("\x01", sym_map.size(), "\x02")).first;
                out += it->second;
            } else {
                out.append(tok.data(), tok.size());
            }
        } else if (c == '#' && i + 1 < n && (smt[i + 1] == 'x' || smt[i + 1] == 'b')) {
            out.push_back(smt[i++]);
            out.push_back(smt[i++]);
            while (i < n && isxdigit((unsigned char)smt[i])) out.push_back(smt[i++]);
        } else if (is_smt_sym(c) && !isdigit(c)) {
            size_t start = i;
            while (i < n && is_smt_sym((unsigned char)smt[i])) i++;
            string_view tok = smt.substr(start, i - start);
            if (is_fresh_tok(tok)) {
                auto it = sym_map.find(tok);
                if (it == sym_map.end())
                    it = sym_map.emplace(tok, cat("\x01", sym_map.size(), "\x02")).first;
                out += it->second;
            } else {
                out.append(tok.data(), tok.size());
            }
        } else {
            out.push_back(smt[i++]);
        }
    }
    return out;
}

inline int FnEndLine(const SFunction *sf) {
    int start_ln = sf->line.line;
    int end_ln = std::max(start_ln, sf->end.line);
    if (sf->body && sf->body->end.line > end_ln) end_ln = sf->body->end.line;
    return end_ln;
}

// Persists BOTH file-exact CAS verdict badges (`verdict`) AND per-function/per-struct
// alpha-renamed semantic CAS badges (`fn_badge`, `st_badge`) using `ast.pre_opt_fn_hashes`
// when available (immune to `sf->body_borrowed` + Z3/Optimizer in-place mutations!).
inline void SaveCasVerdictBadges(const Ast &ast, int fileidx,
                                 const map<int, string> &lines) {
    if (!cas::Z3CacheEnabled() || fileidx < 0 || fileidx >= (int)ast.sources.size() ||
        !ast.sources[(size_t)fileidx].second)
        return;
    const string &src_text = *ast.sources[(size_t)fileidx].second;
    auto file_key = cas::KeyHex("verdict", Blake3::HashHex(src_text));
    if (lines.empty()) {
        auto dst = cas::ObjectPath(file_key, "badges");
        if (!dst.empty()) {
            std::error_code ec;
            filesystem::remove(filesystem::path(dst), ec);
        }
        return;
    }
    auto put_if_changed = [](string_view key, const string &payload) {
        string existing;
        if (cas::Get(key, existing, "badges") && existing == payload) return;
        cas::PutMutable(key, payload, "badges");
    };
    string file_payload = cas::SerializeBadgeMap(lines);
    if (string existing; cas::Get(file_key, existing, "badges") && existing == file_payload) return;
    cas::PutMutable(file_key, file_payload, "badges");

    AstSemanticHasher hasher(ast);
    for (auto sf : ast.functions) {
        if (!sf || sf->line.fileidx != fileidx || sf->line.line <= 0) continue;
        int start_ln = sf->line.line;
        int end_ln = FnEndLine(sf);
        map<int, string> rel_badges;
        for (auto it = lines.lower_bound(start_ln); it != lines.end() && it->first <= end_ln; ++it)
            rel_badges[it->first - start_ln] = it->second;
        if (rel_badges.empty()) continue;
        string fn_hex;
        if (auto it = ast.pre_opt_fn_hashes.find(sf); it != ast.pre_opt_fn_hashes.end()) fn_hex = it->second;
        if (fn_hex.empty()) fn_hex = hasher.HashFunction(sf);
        auto fn_key = cas::KeyHex("fn_badge", fn_hex);
        put_if_changed(fn_key, cas::SerializeBadgeMap(rel_badges, end_ln - start_ln));
    }
    for (auto st : ast.structs) {
        if (!st || st->line.fileidx != fileidx || st->line.line <= 0) continue;
        int start_ln = st->line.line;
        int end_ln = std::max(start_ln, st->end.line);
        map<int, string> rel_badges;
        for (auto it = lines.lower_bound(start_ln); it != lines.end() && it->first <= end_ln; ++it)
            rel_badges[it->first - start_ln] = it->second;
        if (rel_badges.empty()) continue;
        auto st_key = cas::KeyHex("st_badge", hasher.HashStruct(st));
        put_if_changed(st_key, cas::SerializeBadgeMap(rel_badges, end_ln - start_ln));
    }
}

// Loads <1 ms CAS verdict badges for `fileidx` (LSP InlayHints).
// 1. Exact file-text BLAKE3 CAS hit (survives file rename / directory move).
// 2. Fallback: per-function & per-struct alpha-renamed semantic AST hash hit (survives
//    whitespace/comment reformatting, local/param renaming, and moving declarations!),
//    clamped strictly within `[start_ln, end_ln]` with `#span` guard against line spillover.
inline bool LoadCasVerdictBadges(const Ast &ast, int fileidx, string_view src_text,
                                 map<int, string> &out_lines) {
    out_lines.clear();
    if (!cas::Z3CacheEnabled()) return false;
    auto file_key = cas::KeyHex("verdict", Blake3::HashHex(src_text));
    string raw;
    if (cas::Get(file_key, raw, "badges"))
        return cas::ParseBadgeMap(raw, out_lines);

    AstSemanticHasher hasher(ast);
    auto apply_rel = [&](int start_ln, int end_ln, const map<int, string> &rel, int saved_span) {
        int cur_span = end_ln - start_ln;
        for (auto &[off, badge] : rel) {
            if (off > 0 && saved_span >= 0 && cur_span != saved_span) continue;
            int target_ln = start_ln + off;
            if (target_ln >= start_ln && target_ln <= end_ln)
                MergeVerdictBadge(out_lines, target_ln, badge);
        }
    };
    for (auto sf : ast.functions) {
        if (!sf || sf->line.fileidx != fileidx || sf->line.line <= 0) continue;
        string fn_hex;
        if (auto it = ast.pre_opt_fn_hashes.find(sf); it != ast.pre_opt_fn_hashes.end()) fn_hex = it->second;
        if (fn_hex.empty()) fn_hex = hasher.HashFunction(sf);
        auto fn_key = cas::KeyHex("fn_badge", fn_hex);
        string fraw;
        if (!cas::Get(fn_key, fraw, "badges")) continue;
        map<int, string> rel;
        int saved_span = -1;
        if (cas::ParseBadgeMap(fraw, rel, &saved_span))
            apply_rel(sf->line.line, FnEndLine(sf), rel, saved_span);
    }
    for (auto st : ast.structs) {
        if (!st || st->line.fileidx != fileidx || st->line.line <= 0) continue;
        auto st_key = cas::KeyHex("st_badge", hasher.HashStruct(st));
        string sraw;
        if (!cas::Get(st_key, sraw, "badges")) continue;
        map<int, string> rel;
        int saved_span = -1;
        if (cas::ParseBadgeMap(sraw, rel, &saved_span))
            apply_rel(st->line.line, std::max(st->line.line, st->end.line), rel, saved_span);
    }
    return !out_lines.empty();
}

}  // namespace goose::ast_hash

namespace goose {

inline void Ast::SnapshotPreOptFnHashes(bool force) {
    if ((!force && !cas::Z3CacheEnabled()) || !pre_opt_fn_hashes.empty()) return;
    ast_hash::AstSemanticHasher hasher(*this);
    for (auto sf : functions) {
        if (sf && sf->line.fileidx >= 0 && !StdlibFile(sf->line.fileidx))
            pre_opt_fn_hashes[sf] = hasher.HashFunction(sf);
    }
}

inline void Ast::SaveSpecBadges() const {
    for (auto &[fi, lines] : spec_badges) {
        if (fi < 0 || fi >= (int)sources.size() || StdlibFile(fi) || !sources[fi].second || lines.empty())
            continue;
        ast_hash::SaveCasVerdictBadges(*this, fi, lines);
    }
}

}  // namespace goose
