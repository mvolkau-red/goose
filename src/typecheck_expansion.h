// Specialization-time structural expansion. The generated trees use the
// ordinary checker, optimizer and code generator; no runtime iterator exists.
#pragma once

namespace goose {

// A body's trailing construct is a statement if any of its branches cannot
// supply a value. Arm fragments count only when their source is nonempty.
// This reads source shapes without checking or expanding expressions: a
// nested block's locals are not in scope yet, and its tail may be unreachable.
GOOSE_IMPL bool TypeCheck::IsValuelessTail(const Node *n) {
    size_t visited = 0;
    // A field's type can name a generic of its enclosing declaration.
    // Follow only the names needed to see the nested source's shape, not
    // an instantiation (which could report errors in an unreachable tail).
    struct Shape {
        TypeExpr *type;
        const Shape *owner = nullptr;
    };
    vector<pair<int, Shape>> bindings;
    function<Shape(Shape)> shape = [&](Shape s) -> Shape {
        set<TypeExpr *> seen;
        while (s.type && s.type->kind == TY_GENERIC) {
            if (!seen.insert(s.type).second) return {};
            auto name = s.type->named->name;
            if (auto id = s.type->named->expansionbinding) {
                auto found = find_if(bindings.rbegin(), bindings.rend(),
                                     [&](auto &b) { return b.first == id; });
                if (found == bindings.rend()) return {};
                s = found->second;
            } else if (s.owner) {
                auto o = s.owner->type;
                if (o->kind == TY_VARIANT) o = o->var->adt;
                auto &params = o->kind == TY_STRUCT ? o->struc->st->generics : o->enu->en->generics;
                auto &args = o->kind == TY_STRUCT ? o->struc->args : o->enu->args;
                auto p = find_if(params.begin(), params.end(), [&](auto &g) { return g.name == name; });
                if (p == params.end() || args.size() != params.size()) return {};
                s = { args[p - params.begin()], s.owner->owner };
            } else {
                s.type = LookupBindingOuter(name);
            }
        }
        auto t = s.type;
        if (t && t->kind == TY_VARIANT && !t->var->variant) {
            auto owner = shape({ t->var->adt, s.owner });
            auto e = owner.type;
            auto v = e && e->kind == TY_ENUM ? e->enu->en->FindVariant(t->var->name) : nullptr;
            return { v ? ast.VariantTypeOf(e, v, t->line) : nullptr, owner.owner };
        }
        return s;
    };
    function<bool(const Node *)> walk;
    auto arms = [&](const vector<MatchArm> &as) {
        return any_of(as.begin(), as.end(), [&](const MatchArm &a) {
            return walk(a.expansion ? a.expansion : a.body);
        });
    };
    walk = [&](const Node *x) {
        if (!x) return false;
        // Normal expansion diagnoses an oversized reachable source. The
        // shape walk must stay bounded even for a tail never reached.
        if (++visited > ExpansionClone::MAXNODES) return false;
        if (Is<While>(x)) return true;
        if (auto fl = Is<ForLoop>(x)) { (void)fl; return true; }
        if (auto fi = Is<IfExpr>(x))
            return !fi->elseb || walk(fi->thenb) || walk(fi->elseb);
        if (auto m = Is<MatchExpr>(x)) return arms(m->arms);
        if (auto cf = Is<ConstFor>(x)) {
            auto entry = [&](Shape s = {}) {
                if (s.type) bindings.push_back({ cf->bindings.back(), s });
                auto result = arms(cf->arms);
                if (s.type) bindings.pop_back();
                return result;
            };
            if (cf->source == ES_CONSTANTS) return !cf->constants.empty() && entry();
            if (cf->source == ES_RANGE) return entry();
            if (cf->source == ES_TYPES) {
                for (auto t : cf->types) if (entry(shape({ t }))) return true;
                return false;
            }
            auto source = shape({ cf->types[0] });
            auto t = source.type;
            if (!t) return false;
            if (cf->source == ES_FIELDS) {
                auto fields = t->kind == TY_STRUCT ? &t->struc->st->fields
                            : t->kind == TY_VARIANT ? &t->var->variant->fields : nullptr;
                if (!fields) return false;
                for (auto &f : *fields) {
                    if (f.ispad || f.hidden) continue;
                    if (cf->bindings.size() == 2) return entry();
                    if (entry({ f.type, &source })) return true;
                }
                return false;
            }
            if (t->kind == TY_ENUM) {
                for (auto &v : t->enu->en->variants)
                    if (entry({ ast.VariantTypeOf(t, &v, cf->line), source.owner })) return true;
            }
            return false;
        }
        // Conditions are not evaluated here: every branch's arms count, as
        // a runtime if's branches do.
        if (auto ci = Is<ConstIf>(x)) {
            if (ci->armfragments) {
                for (auto &br : ci->branches) if (arms(br.arms)) return true;
                return false;
            }
            bool has_else = !ci->branches.empty() && !ci->branches.back().cond;
            if (!has_else) return true;
            for (auto &br : ci->branches) if (walk(br.body)) return true;
            return false;
        }
        if (auto l = Is<LoopExpr>(x)) return !BreaksWithValue(l->body);
        if (auto b = Is<Block>(x)) return walk(b->tail);
        if (auto e = Is<EarlyBlock>(x)) return walk(e->body);
        return false;
    };
    return walk(n);
}

// The constant a `const for` source entry or a `const if` operand (`what`)
// is, as a literal node: a typed or adaptable integer, a float, a bool or a
// string (spec §6.5).
GOOSE_IMPL Node *TypeCheck::LookupTargetConst(string_view name, Line l) {
    if (name == "TARGET_OS") return ast.New<StrLit>(l, ast.target.os);
    if (name == "TARGET_ARCH") return ast.New<StrLit>(l, ast.target.arch);
    if (name == "TARGET_PTR_BITS") return ast.New<IntLit>(l, ast.target.ptr_bits);
    if (name == "HOST_OS") return ast.New<StrLit>(l, ast.target.host_os);
    if (name == "HOST_ARCH") return ast.New<StrLit>(l, ast.target.host_arch);
    if (name == "BUILD_DEBUG") return ast.New<BoolLit>(l, ast.target.debug);
    if (name == "BUILD_RELEASE") return ast.New<BoolLit>(l, ast.target.release);
    if (name == "BUILD_MODE") return ast.New<StrLit>(l, ast.target.mode);
    return nullptr;
}

GOOSE_IMPL Node *TypeCheck::LookupConstParam(string_view name, Line l) {
    auto b = LookupBindingOuter(name);
    if (b && b->kind == TY_CONSTVAL && b->cval && b->cval->val) {
        auto c = b->cval->val->Clone(ast);
        c->line = l;
        if (auto i = Is<IntLit>(c); i && b->cval->valtype && b->cval->valtype->kind == TY_INT)
            i->fixedtype = ast.PlainOf(b->cval->valtype);
        return c;
    }
    return nullptr;
}

GOOSE_IMPL TypeExpr *TypeCheck::EvalConstArg(TypeExpr *arg, TypeExpr *expected_ty, Line l) {
    Node *expr = nullptr;
    if (arg->kind == TY_CONSTVAL && arg->cval) {
        expr = arg->cval->val;
    } else if (arg->kind == TY_GENERIC && arg->named) {
        if (auto bound = LookupBindingOuter(arg->named->name); bound && bound->kind == TY_CONSTVAL && bound->cval)
            expr = bound->cval->val;
        else
            expr = ast.New<Ident>(l, arg->named->name, arg->named->ns);
    } else {
        Error(l, cat("const generic parameter requires a constant value, got type ", TypeStr(arg)));
    }
    set<VarDecl *> visiting;
    auto c = ExpansionConstant(expr, visiting, "const generic argument");
    auto vt = expected_ty ? Subst(expected_ty) : nullptr;
    if (vt && vt->kind == TY_INT) {
        auto il = Is<IntLit>(c);
        if (!il) Error(l, cat("const generic argument must be an integer for type ", TypeStr(vt)));
        if (!FitsIntStorage(il->val, il->uns, vt->intstorage))
            Error(l, cat("const generic argument does not fit ", TypeStr(vt)));
        il->fixedtype = ast.PlainOf(vt);
        il->uns = vt->intstorage == IS_U64 && il->val < 0;
    } else if (vt && vt->kind == TY_BOOL) {
        if (!Is<BoolLit>(c)) Error(l, "const generic argument must be a bool");
    } else if (vt && vt->kind == TY_SLICE && IsU8(vt->sub)) {
        if (!Is<StrLit>(c)) Error(l, "const generic argument must be a string literal");
    } else if (vt) {
        Error(l, cat("unsupported const generic parameter type ", TypeStr(vt),
                     " (expected integer, bool, or u8[:])"));
    }
    return ast.NewConstValType(c, vt, l);
}

GOOSE_IMPL void TypeCheck::ResolveEffectsQuery(ConstQuery *q) {
    // Resolve target: 1) current specialization's generic fnval binding `F` (only if unqualified);
    //                 2) named function lookup + explicit generic args (`CP-028`).
    FnSpec *cur_sp = frames.empty() ? nullptr : frames.back().spec;
    if (cur_sp && !q->explicit_ns) {
        for (auto &[gn, bind] : cur_sp->fnvals) {
            if (gn == q->name) {
                if (bind.named) q->resolved_sf = bind.named;
                else if (bind.fv && bind.fv->body) q->resolved_fv_body = bind.fv->body->Origin();
                break;
            }
        }
    }
    if (!q->resolved_sf && !q->resolved_fv_body) {
        auto fns = ast.LookupFunctions(q->name, q->fn_ns);
        if (fns.size() == 1) {
            q->resolved_sf = fns[0];
        } else if (fns.size() > 1) {
            Error(q, cat("effects<", q->name, ">(): ambiguous overloaded function `", q->name, "`"));
        } else {
            Error(q, cat("effects<", q->name, ">(): unknown function `", q->name, "`"));
        }
    }
    // Substitute generic type/fnval args in `q->types` (`CP-028`) so Purity can bind exact `FnSpec*`.
    for (auto &ta : q->types) {
        if (!ta) continue;
        if (cur_sp && ta->kind == TY_UNRESOLVED && ta->named && ta->named->args.empty()) {
            bool bound_fv = false;
            for (auto &[gn, bind] : cur_sp->fnvals) {
                if (gn == ta->named->name && bind.named) {
                    auto nt = ast.NewType(TY_UNRESOLVED, ta->line);
                    nt->named = ast.NewDetail<TypeName>();
                    nt->named->name = bind.named->qname;
                    ta = nt;
                    bound_fv = true;
                    break;
                }
            }
            if (bound_fv) continue;
            for (auto &[gn, bt] : cur_sp->bindings) {
                if (gn == ta->named->name && bt) { ta = bt; bound_fv = true; break; }
            }
            if (bound_fv) continue;
        }
        if (ta->kind == TY_UNRESOLVED && ta->named) {
            auto fns = ast.LookupFunctions(ta->named->name, q->fn_ns);
            if (fns.size() == 1) {
                auto nt = ast.NewType(TY_UNRESOLVED, ta->line);
                nt->named = ast.NewDetail<TypeName>();
                nt->named->name = fns[0]->qname;
                ta = nt;
                continue;
            }
            if (fns.empty()) {
                auto sub = Subst(ta);
                if (!HasGenerics(sub)) {
                    ValidateType(sub, q->line, VT_POINTEE);
                    ta = ast.PlainOf(sub);
                }
            }
        }
    }
}

GOOSE_IMPL bool TypeCheck::TryDeferEffectAssert(ConstAssert *ca) {
    if (!ca || !ca->cond) return false;
    bool has_eff = false;
    function<void(const Node *)> scan = [&](const Node *n) {
        if (!n) return;
        if (auto q = Is<ConstQuery>(n); q && (q->query == Q_EFFECTS_HAS || q->query == Q_EFFECTS_MASK || q->query == Q_EFFECTS_SUBSET))
            has_eff = true;
        n->Children(scan);
    };
    scan(ca->cond);
    if (!has_eff) return false;

    auto cloned_ca = (ConstAssert *)ca->Clone(ast);
    bool needs_abort = false;
    function<void(Node *)> resolve = [&](Node *n) {
        if (!n) return;
        if (auto q = Is<ConstQuery>(n); q && (q->query == Q_EFFECTS_HAS || q->query == Q_EFFECTS_MASK || q->query == Q_EFFECTS_SUBSET)) {
            if (q->query == Q_EFFECTS_HAS) {
                uint32_t bit = ParseEffectBit(q->arg);
                if (!bit) Error(q, cat("unknown effect name `", q->arg,
                                       "` (expected Pure, Alloc, Blocking, OsTime, Fs, Net, Thread, Extern, Trusted, Abort, AsNarrow, Impure, Suspend)"));
                if (bit == EF_ABORT) needs_abort = true;
            } else {
                needs_abort = true;  // Full bitmask / subset_of includes EF_ABORT, so evaluate post-BCE+Z3.
            }
            if (q->query == Q_EFFECTS_SUBSET && q->resolved) resolve(q->resolved);
            ResolveEffectsQuery(q);
        }
        n->Children(resolve);
    };
    resolve(cloned_ca->cond);
    ast.deferred_effect_asserts.push_back({ cloned_ca, frames.empty() ? nullptr : frames.back().spec, needs_abort });
    return true;
}

GOOSE_IMPL void TypeCheck::CheckConstRequires(const vector<ConstAssert *> &reqs) {
    Saved<const char *> what(constcondition, "const requires condition");
    for (auto ca : reqs) {
        if (TryDeferEffectAssert(ca)) continue;
        if (!ConstCondition(ca->cond)) Error(ca, ca->msg->val);
    }
}

GOOSE_IMPL Node *TypeCheck::ExpansionConstant(Node *n, set<VarDecl *> &visiting, const char *what) {
    if (auto q = Is<ConstQuery>(n)) return EvalConstQueryNode(q);
    if (auto id = Is<Ident>(n)) {
        if (auto cp = LookupConstParam(id->name, n->line)) return cp;
        if (!ast.LookupGlobal(id->name, id->ns)) {
            if (auto tc = LookupTargetConst(id->name, n->line)) return tc;
        }
    }
    // Checking a named global may have inserted its ordinary integer-to-
    // float conversion. This is not permission for a source-level cast.
    if (auto a = Is<AsCast>(n); a && a->implicit) {
        auto c = ExpansionConstant(a->child, visiting, what);
        if (auto i = Is<IntLit>(c)) {
            auto f = ast.New<FltLit>(n->line, i->uns ? (double)(uint64_t)i->val : (double)i->val);
            f->fixedtype = a->type;
            if (a->type->fltstorage == FS_F32) f->val = (float)f->val;
            return f;
        }
        Error(n, cat("unsupported conversion in ", what));
    }
    Val v;
    bool literal;
    set<VarDecl *> integers;
    ConstUse use { n, what };
    if (ConstIntValue(n, v, literal, integers, &use)) {
        // `~c` (Val::notconst) stays one, to adapt where the entry is used.
        if (v.notconst)
            return ast.New<Unary>(n->line, T_BITNOT, ast.New<IntLit>(n->line, v.litlo));
        auto i = ast.New<IntLit>(n->line, v.ival, string_view {}, v.uns);
        // An unannotated named literal keeps its ordinary adaptability.
        // Arithmetic still follows ConstIntValue's evaluation widths.
        if (auto id = Is<Ident>(n); id && !id->genericint) {
            auto g = ast.LookupGlobal(id->name, id->ns);
            if (g && !g->type && g->defs[0]->constlit) literal = true;
        }
        if (!literal) i->fixedtype = v.type;
        return i;
    }
    if (Is<StrLit>(n) || Is<BoolLit>(n) || Is<FltLit>(n)) return n->Clone(ast);
    if (auto u = Is<Unary>(n); u && u->op == T_MINUS) {
        if (auto f = Is<FltLit>(u->child)) {
            auto neg = ast.New<FltLit>(n->line, -f->val);
            neg->fixedtype = f->fixedtype;
            return neg;
        }
    }
    if (auto id = Is<Ident>(n)) {
        auto g = ast.LookupGlobal(id->name, id->ns);
        if (g && !g->isvar && g->inits.size() == 1) {
            if (!visiting.insert(g).second) Error(n, cat("cycle in ", what, " constant initializer"));
            use.named = g->defs[0];
            RelyOnConstant(use, g->defs[0]);
            auto t = g->defs[0]->type ? g->defs[0]->type : g->type;
            auto init = g->inits[0];
            if (t && t->kind == TY_FLT) {
                // A checked global already has its implicit conversion node.
                // Convert the integer value directly to the destination width:
                // rounding to f64 first can change the nearest f32 (§6.3).
                if (auto a = Is<AsCast>(init); a && a->implicit) init = a->child;
                Val iv;
                if (ConstIntValue(init, iv, literal, integers, &use)) {
                    IntToFloat(iv, t);
                    auto f = ast.New<FltLit>(n->line, iv.fval);
                    f->fixedtype = ast.PlainOf(t);
                    visiting.erase(g);
                    return f;
                }
            }
            auto c = ExpansionConstant(init, visiting, what);
            visiting.erase(g);
            if (t && t->kind == TY_FLT) {
                auto f = Is<FltLit>(c);
                if (!f) Error(n, cat("named floating constant in ", what,
                                     " requires a numeric constant initializer"));
                if (g->type || !g->defs[0]->constlit) f->fixedtype = ast.PlainOf(t);
                if (t->fltstorage == FS_F32) f->val = (float)f->val;
                return c;
            }
            if (Is<FltLit>(c) && !t) return c;
            if (Is<BoolLit>(c) && (!t || t->kind == TY_BOOL)) return c;
            if (Is<StrLit>(c) && (!t || (t->kind == TY_SLICE && IsU8(t->sub)))) return c;
        }
    }
    Error(n, cat(what, " requires a scalar or string constant, or supported integer constant expression"));
}

// The kind of the literal ExpansionConstant gives, for diagnostics.
static const char *ConstantKind(const Node *c) {
    return Is<FltLit>(c) ? "float" : Is<BoolLit>(c) ? "bool" : Is<StrLit>(c) ? "string" : "integer";
}
static string AConstantKind(const Node *c) {
    auto k = ConstantKind(c);
    return cat(*k == 'i' ? "an " : "a ", k);
}

static bool CompareResult(TType op, int cmp) {
    switch (op) {
        case T_EQ: return cmp == 0;
        case T_NEQ: return cmp != 0;
        case T_LT: return cmp < 0;
        case T_LTEQ: return cmp <= 0;
        case T_GT: return cmp > 0;
        default: return cmp >= 0;
    }
}

// A comparison in a `const if` condition: two constant operands of one kind
// (spec §6.5). Integers unify as constant arithmetic unifies them
// (ConstIntValue's binary case); an integer beside a float converts (§6.3);
// booleans and strings take `==` and `!=` only.
GOOSE_IMPL bool TypeCheck::ConstComparison(Binary *b) {
    auto what = constcondition;
    ConstNames(b->left, what);
    ConstNames(b->right, what);
    Val l, r;
    bool llit, rlit;
    set<VarDecl *> visiting;
    ConstUse use { b, what };
    auto lint = ConstIntValue(b->left, l, llit, visiting, &use);
    auto rint = ConstIntValue(b->right, r, rlit, visiting, &use);
    if (lint && rint) {
        auto lf = l, rf = r;
        if (!llit) lf.ck = CK_NONE;
        if (!rlit) rf.ck = CK_NONE;
        auto t = UnifyNumeric(b, b->op, lf, rf, l.type, r.type, true);
        auto wrapnot = [&](Val &op) {
            if (!op.notconst) return;
            if (!FitsIntStorage(op.litlo, false, t->intstorage)) Error(b, ConstsNoFit(op, t));
            op.ival = WrapStorage(op.ival, t->intstorage);
            op.uns = t->intstorage == IS_U64 && op.ival < 0;
        };
        wrapnot(l);
        wrapnot(r);
        auto cmp = IsUnsigned(t->intstorage)
            ? ((uint64_t)l.ival > (uint64_t)r.ival) - ((uint64_t)l.ival < (uint64_t)r.ival)
            : (l.ival > r.ival) - (l.ival < r.ival);
        return CompareResult(b->op, cmp);
    }
    // A query evaluates to its constant literal (bool, int, or string).
    auto operand = [&](Node *n) -> Node * {
        if (auto q = Is<ConstQuery>(n)) return EvalConstQueryNode(q);
        return ExpansionConstant(n, visiting, what);
    };
    auto lc = operand(b->left), rc = operand(b->right);
    if (Is<FltLit>(lc) || Is<FltLit>(rc)) {
        auto lf = Is<FltLit>(lc), rf = Is<FltLit>(rc);
        auto isf32 = [](FltLit *f) { return f && IsF32(f->fixedtype); };
        auto adapts = [](FltLit *f, bool isint) { return isint || (f && !f->fixedtype); };
        auto narrow = (isf32(lf) && adapts(rf, rint)) || (isf32(rf) && adapts(lf, lint));
        auto value = [&](Node *c, bool isint, Val &v) -> double {
            if (auto f = Is<FltLit>(c)) return narrow ? (float)f->val : f->val;
            if (!isint) Error(b, cat(what, " compares a float with ", AConstantKind(c)));
            IntToFloat(v, ast.flttypes[narrow ? FS_F32 : FS_F64]);
            return v.fval;
        };
        auto lv = value(lc, lint, l), rv = value(rc, rint, r);
        return CompareResult(b->op, (lv > rv) - (lv < rv));
    }
    auto lk = ConstantKind(lc), rk = ConstantKind(rc);
    if (strcmp(lk, rk) != 0)
        Error(b, cat(what, " compares ", AConstantKind(lc), " with ", AConstantKind(rc)));
    if (b->op != T_EQ && b->op != T_NEQ)
        Error(b, cat(lk, " constants compare with == and != only in a ", what));
    auto equal = Is<StrLit>(lc) ? Is<StrLit>(lc)->val == Is<StrLit>(rc)->val
                                : Is<BoolLit>(lc)->val == Is<BoolLit>(rc)->val;
    return equal == (b->op == T_EQ);
}

GOOSE_IMPL Node *TypeCheck::EvalConstQueryNode(ConstQuery *q) {
    auto resolve_type = [&](TypeExpr *raw, const char *what) -> TypeExpr * {
        ConstNamesIn(raw);
        auto t = Subst(raw);
        if (t->kind != TY_FN) ValidateType(t, q->line, VT_POINTEE);
        if (HasGenerics(t)) Error(q, cat(what, " requires concrete types, got ", TypeStr(t)));
        return t;
    };
    auto find_notes = [&](const char *what) -> const vector<Note> * {
        if (q->owner) {
            auto owner = ast.PlainOf(q->owner);
            auto &fields = owner->kind == TY_VARIANT ? owner->var->variant->fields
                                                     : GetStructInst(owner)->st->fields;
            for (auto &f : fields) if (f.name == q->field) return &f.notes;
            Error(q, cat("internal: ", what, " of unknown field ", q->field));
        }
        if (!q->types.empty()) {
            auto t = ast.PlainOf(resolve_type(q->types[0], what));
            if (t->kind == TY_STRUCT) return &t->struc->st->notes;
            if (t->kind == TY_ENUM) return &t->enu->en->notes;
            if (t->kind == TY_VARIANT && t->var->variant) return &t->var->variant->notes;
            Error(q, cat(what, " requires a fields<T> accessor, struct, enum, or variant type, got ", TypeStr(t)));
        }
        Error(q, cat(what, " requires a fields<T> accessor or nominal type"));
    };
    int ptr_bytes = ast.target.ptr_bits / 8;
    switch (q->query) {
        case Q_SIZEOF: {
            auto t = resolve_type(q->types[0], "sizeof");
            auto sz = TypeByteSize(t, ptr_bytes);
            if (sz < 0) Error(q, cat("sizeof requires a fixed-size type, got ", TypeStr(t)));
            return ast.New<IntLit>(q->line, sz);
        }
        case Q_ALIGNOF: {
            auto t = resolve_type(q->types[0], "alignof");
            return ast.New<IntLit>(q->line, TypeAlignOf(t, ptr_bytes));
        }
        case Q_OFFSETOF: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "offsetof"));
            if (t->kind != TY_STRUCT) Error(q, cat("offsetof requires a struct type, got ", TypeStr(t)));
            auto inst = GetStructInst(t);
            auto fname = q->owner ? q->field : q->name;
            int64_t total = 0;
            auto offs = FieldByteOffsets(inst->st->fields, inst->ftypes, total, ptr_bytes);
            for (size_t i = 0; i < inst->st->fields.size(); i++) {
                if (!inst->st->fields[i].ispad && inst->st->fields[i].name == fname) {
                    if (offs[i] < 0)
                        Error(q, cat("offsetof cannot compute static offset of field ", fname,
                                     " after a variable-size field in ", TypeStr(t)));
                    return ast.New<IntLit>(q->line, offs[i]);
                }
            }
            Error(q, cat("struct ", TypeStr(t), " has no field named ", fname));
        }
        case Q_NOTE_ARG: {
            auto notes = find_notes("note_arg");
            for (auto &n : *notes)
                if (n.name == q->arg) return ast.New<StrLit>(q->line, n.args);
            return ast.New<StrLit>(q->line, "");
        }
        case Q_HAS_NOTE: {
            auto notes = find_notes("has_note");
            return ast.New<BoolLit>(q->line, HasNote(*notes, q->arg));
        }
        case Q_HAS_DEFAULT: {
            if (!q->owner)
                Error(q, cat("has_default<", q->name, "> requires ", q->name,
                             " to be a fields<T> accessor binding in scope"));
            auto owner = ast.PlainOf(q->owner);
            auto &fields = owner->kind == TY_VARIANT ? owner->var->variant->fields
                                                     : GetStructInst(owner)->st->fields;
            for (auto &f : fields) if (f.name == q->field) return ast.New<BoolLit>(q->line, f.defaultval != nullptr);
            Error(q, cat("internal: has_default of unknown field ", q->field));
        }
        case Q_SAME: {
            auto t0 = resolve_type(q->types[0], "same");
            auto t1 = resolve_type(q->types[1], "same");
            return ast.New<BoolLit>(q->line, TypeEq(t0, t1));
        }
        case Q_HOLDS_LINEAR: {
            auto t0 = resolve_type(q->types[0], "holds_linear");
            return ast.New<BoolLit>(q->line, t0->kind != TY_FN && HoldsLinear(t0));
        }
        case Q_HOLDS_NOTE: {
            // Ensure nested struct/enum instances behind refs/slices are resolved even when `typesbuilding > 0`.
            unordered_set<const void *> seen_res;
            function<void(TypeExpr *)> ensure_insts = [&](TypeExpr *x) {
                if (!x) return;
                if (x->kind == TY_SLICE) { ensure_insts(x->sub); return; }
                if (x->kind == TY_REF) { ensure_insts(x->ref->sub); return; }
                if (x->kind == TY_ARRAY) { ensure_insts(x->arr->sub); return; }
                if (x->kind == TY_STRUCT) {
                    auto si = GetStructInst(x);
                    if (si && seen_res.insert(si).second)
                        for (auto ft : si->ftypes) ensure_insts(ft);
                } else if (x->kind == TY_ENUM) {
                    auto ei = GetEnumInst(x);
                    if (ei && seen_res.insert(ei).second)
                        for (auto &vf : ei->vftypes) for (auto ft : vf) ensure_insts(ft);
                } else if (x->kind == TY_VARIANT && x->var->adt) {
                    ensure_insts(x->var->adt);
                }
            };
            unordered_set<const void *> seen;
            if (q->owner) {
                auto owner = ast.PlainOf(q->owner);
                auto &fields = owner->kind == TY_VARIANT ? owner->var->variant->fields
                                                         : GetStructInst(owner)->st->fields;
                auto &ftypes = owner->kind == TY_VARIANT
                                   ? GetEnumInst(owner->var->adt)->vftypes[owner->var->adt->enu->en->VariantIndex(owner->var->variant)]
                                   : GetStructInst(owner)->ftypes;
                for (size_t i = 0; i < fields.size(); i++) {
                    if (fields[i].name == q->field) {
                        if (i < ftypes.size()) ensure_insts(ftypes[i]);
                        bool hit = HasNote(fields[i].notes, q->arg) ||
                                   (i < ftypes.size() && TypeHoldsNote(ftypes[i], q->arg, seen));
                        return ast.New<BoolLit>(q->line, hit);
                    }
                }
                Error(q, cat("internal: holds_note of unknown field ", q->field));
            }
            auto t0 = resolve_type(q->types[0], "holds_note");
            ensure_insts(t0);
            return ast.New<BoolLit>(q->line, t0->kind != TY_FN && TypeHoldsNote(t0, q->arg, seen));
        }
        case Q_TYPENAME: {
            auto t = resolve_type(q->types[0], "typename");
            return ast.New<StrLit>(q->line, TypeStr(t));
        }
        case Q_IS_INT: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_int"));
            return ast.New<BoolLit>(q->line, t->kind == TY_INT);
        }
        case Q_IS_SIGNED: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_signed"));
            return ast.New<BoolLit>(q->line, t->kind == TY_INT && !IsUnsigned(t->intstorage));
        }
        case Q_IS_FLOAT: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_float"));
            return ast.New<BoolLit>(q->line, t->kind == TY_FLT);
        }
        case Q_IS_BOOL: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_bool"));
            return ast.New<BoolLit>(q->line, t->kind == TY_BOOL);
        }
        case Q_IS_STRUCT: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_struct"));
            return ast.New<BoolLit>(q->line, t->kind == TY_STRUCT);
        }
        case Q_IS_ENUM: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_enum"));
            return ast.New<BoolLit>(q->line, t->kind == TY_ENUM);
        }
        case Q_IS_SLICE: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_slice"));
            return ast.New<BoolLit>(q->line, t->kind == TY_SLICE);
        }
        case Q_IS_ARRAY: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_array"));
            return ast.New<BoolLit>(q->line, t->kind == TY_ARRAY);
        }
        case Q_FIELD_COUNT: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "field_count"));
            const vector<Field> *fields = t->kind == TY_STRUCT ? &GetStructInst(t)->st->fields
                                        : (t->kind == TY_VARIANT && t->var->variant) ? &t->var->variant->fields
                                        : nullptr;
            if (!fields) Error(q, cat("field_count requires a struct or variant type, got ", TypeStr(t)));
            int64_t cnt = 0;
            for (auto &f : *fields) if (!f.ispad && !f.hidden) cnt++;
            return ast.New<IntLit>(q->line, cnt);
        }
        case Q_VARIANT_COUNT: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "variant_count"));
            if (t->kind != TY_ENUM) Error(q, cat("variant_count requires an enum type, got ", TypeStr(t)));
            return ast.New<IntLit>(q->line, (int64_t)t->enu->en->variants.size());
        }
        case Q_HAS_FIELD: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "has_field"));
            const vector<Field> *fields = t->kind == TY_STRUCT ? &GetStructInst(t)->st->fields
                                        : (t->kind == TY_VARIANT && t->var->variant) ? &t->var->variant->fields
                                        : nullptr;
            if (!fields) return ast.New<BoolLit>(q->line, false);
            for (auto &f : *fields) if (!f.ispad && !f.hidden && f.name == q->arg) return ast.New<BoolLit>(q->line, true);
            return ast.New<BoolLit>(q->line, false);
        }
        case Q_IS_ROOT: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_root"));
            return ast.New<BoolLit>(q->line, t->kind == TY_STRUCT && t->struc->st->isroot);
        }
        case Q_IS_SOA: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_soa"));
            return ast.New<BoolLit>(q->line, t->kind == TY_STRUCT && t->struc->st->issoa);
        }
        case Q_IS_SEALED: {
            auto t = ast.PlainOf(resolve_type(q->types[0], "is_sealed"));
            return ast.New<BoolLit>(q->line, t->kind == TY_STRUCT && t->struc->st->issealed);
        }
        case Q_EFFECTS_HAS: {
            uint32_t bit = ParseEffectBit(q->arg);
            if (!bit)
                Error(q, cat("unknown effect name `", q->arg,
                             "` (expected Pure, Alloc, Blocking, OsTime, Fs, Net, Thread, Extern, Trusted, Abort, AsNarrow, Impure, Suspend)"));
            if (bit == EF_ABORT)
                Error(q, "effects<F>().has(Abort) depends on post-Z3 trap proofs and is only valid in #requires, #assert, or const assert");
            auto rq = (ConstQuery *)q->Clone(ast);
            ResolveEffectsQuery(rq);
            unordered_set<FnSpec *> active_specs;
            for (auto &fr : frames) {
                if (fr.spec) active_specs.insert(fr.spec);
                if (rq->resolved_sf && fr.sf == rq->resolved_sf)
                    Error(q, cat("effects<", rq->resolved_sf->qname, ">(): cannot query a function currently being typechecked (cycle)"));
            }
            if (rq->resolved_sf && !rq->resolved_sf->isextern) {
                Saved<decltype(extrabindings)> eb(extrabindings, nullptr);
                FlagScope bo(bindonly, false);
                Saved<const char *> saved_cc(constcondition, "const if condition");
                if (!rq->resolved_sf->IsGeneric()) {
                    bool has_spec = false;
                    for (auto sp : rq->resolved_sf->specs) if (!sp->layoutcheck) { has_spec = true; break; }
                    if (!has_spec) CheckUnreached(rq->resolved_sf);
                } else if (!rq->types.empty() && rq->types.size() == rq->resolved_sf->generics.size()) {
                    // On-demand standalone check for `effects<generic_fn<ConcreteTypes>>()` if not yet specialized.
                    bool has_match = false;
                    for (auto sp : rq->resolved_sf->specs) {
                        if (!sp || sp->isfunval || sp->layoutcheck) continue;
                        bool ok = true;
                        for (size_t i = 0; i < rq->types.size() && ok; i++) {
                            auto gname = rq->resolved_sf->generics[i].name;
                            auto qa = rq->types[i];
                            bool m = false;
                            for (auto &[tg, bt] : sp->bindings) {
                                if (tg == gname && bt && qa) {
                                    string bd, qd; bt->Dump(bd); qa->Dump(qd);
                                    if (bd == qd) { m = true; break; }
                                }
                            }
                            if (!m) ok = false;
                        }
                        if (ok) { has_match = true; break; }
                    }
                    if (!has_match && !rq->resolved_sf->isthread && !rq->resolved_sf->iscoro && !rq->resolved_sf->brokensig) {
                        vector<pair<string_view, TypeExpr *>> gbind;
                        bool all_concrete = true;
                        for (size_t i = 0; i < rq->types.size(); i++) {
                            auto ta = rq->types[i];
                            if (!ta || HasGenerics(ta) || ta->kind == TY_UNRESOLVED) { all_concrete = false; break; }
                            gbind.push_back({ rq->resolved_sf->generics[i].name, ta });
                        }
                        if (all_concrete) {
                            for (auto &p : rq->resolved_sf->params) if (!p.type) { all_concrete = false; break; }
                        }
                        if (all_concrete) {
                            auto spec = ast.NewFnSpec();
                            spec->sf = rq->resolved_sf;
                            spec->bindings = gbind;
                            WithBindings(gbind, [&]() {
                                for (auto &p : rq->resolved_sf->params) spec->argtypes.push_back(Subst(p.type));
                            });
                            FlagScope ur(in_unreached, true);
                            CheckStandalone(spec, q->line);
                        }
                    }
                }
            }
            bool is_pure = false;
            uint32_t mask = 0;
            string err_out;
            if (!ComputeConstEffects(ast, rq, active_specs, is_pure, mask, err_out))
                Error(q, err_out);
            bool hit = (bit == EF_PURE_SENTINEL) ? is_pure : ((mask & bit) != 0);
            return ast.New<BoolLit>(q->line, hit);
        }
        case Q_EFFECTS_MASK:
        case Q_EFFECTS_SUBSET:
            Error(q, "effects<F>() bitmask/subset_of includes Abort and is only valid in #requires, #assert, or const assert (use effects<F>().has(<Effect>) in #if)");
    }
    Error(q, "internal: unknown const query");
}

GOOSE_IMPL bool TypeCheck::ConstQueryValue(ConstQuery *q) {
    auto res = EvalConstQueryNode(q);
    if (auto bl = Is<BoolLit>(res)) return bl->val;
    Error(q, cat("const condition requires a bool, got ", AConstantKind(res)));
}

// A `const if` condition's value in this specialization (spec
// §6.5): boolean constants and queries, `!`, `&&`, `||`, and comparisons of
// constant operands. Anything else is an error, never a runtime branch.
GOOSE_IMPL bool TypeCheck::ConstCondition(Node *n) {
    if (auto b = Is<BoolLit>(n)) return b->val;
    if (auto q = Is<ConstQuery>(n)) return ConstQueryValue(q);
    if (auto u = Is<Unary>(n); u && u->op == T_NOT) return !ConstCondition(u->child);
    if (auto b = Is<Binary>(n)) {
        switch (b->op) {
            case T_ANDAND: return ConstCondition(b->left) && ConstCondition(b->right);
            case T_OROR:   return ConstCondition(b->left) || ConstCondition(b->right);
            case T_EQ: case T_NEQ: case T_LT: case T_GT: case T_LTEQ: case T_GTEQ:
                return ConstComparison(b);
            default: break;
        }
    }
    auto what = constcondition;
    if (Is<Ident>(n) || Is<IntLit>(n) || Is<FltLit>(n) || Is<StrLit>(n) || Is<Unary>(n) ||
        Is<Binary>(n)) {
        ConstNames(n, what);
        set<VarDecl *> visiting;
        auto c = ExpansionConstant(n, visiting, what);
        if (auto bl = Is<BoolLit>(c)) return bl->val;
        Error(n, cat(what, " requires a bool, not ", AConstantKind(c), ": ", ExprStr(n)));
    }
    Error(n, cat(what, " requires a constant: ", ExprStr(n), " is not one"));
}

GOOSE_IMPL ConstIfBranch *TypeCheck::SelectBranch(ConstIf *ci) {
    for (auto &br : ci->branches)
        if (!br.cond || ConstCondition(br.cond)) return &br;
    return nullptr;
}

// A `const if` in a statement list: the chosen branch's block, in a block
// standing for the selection as ExpandStatements's stands for an expansion,
// and empty where no branch is chosen. The block is a plain scope, not an
// expansion boundary: `break` and `continue` leave it as they leave an
// `if`'s branch. The branch not chosen is never checked.
GOOSE_IMPL Block *TypeCheck::ExpandSelection(ConstIf *ci) {
    auto out = ast.New<Block>(ci->line);
    out->origin = ci->Origin();
    out->expansiontrace = ci->expansiontrace;
    if (auto br = SelectBranch(ci)) out->stmts.push_back(br->body);
    return out;
}

GOOSE_IMPL Val TypeCheck::CheckConstIf(ConstIf *ci, TypeExpr *expected, bool wantvalue) {
    auto br = SelectBranch(ci);
    if (!br) {
        if (wantvalue)
            Error(ci, "const if used as a value has no matching branch (add an else branch)");
        auto empty = ast.New<Block>(ci->line);
        empty->origin = ci->Origin();
        empty->expansiontrace = ci->expansiontrace;
        ci->lowered = empty;
        ci->exprtype = ast.voidtype;
        return VoidVal();
    }
    ci->lowered = br->body;
    auto onpath = argpath == ci;
    auto onjoin = joinpath == ci;
    PathScope ps(*this, onpath ? ci->lowered : nullptr);
    JoinPathScope js(*this, onjoin ? ci->lowered : nullptr);
    auto v = CheckBlockVal(ci->lowered, expected, wantvalue);
    ci->exprtype = v.type ? v.type : ast.voidtype;
    return v;
}

// A `const assert` in this specialization (spec §6.5): nothing,
// where its condition holds, and the error its message words where it does
// not, which the instantiation trace takes to the call that made it so.
GOOSE_IMPL Block *TypeCheck::ExpandAssertion(ConstAssert *ca) {
    Saved<const char *> what(constcondition, "const assert condition");
    if (!TryDeferEffectAssert(ca)) {
        if (!ConstCondition(ca->cond)) Error(ca, ca->msg->val);
    }
    auto out = ast.New<Block>(ca->line);
    out->origin = ca->Origin();
    out->expansiontrace = ca->expansiontrace;
    return out;
}

GOOSE_IMPL void TypeCheck::ExpandConstFor(ConstFor *cf, const function<void(ExpansionClone &)> &emit) {
    // Resolve the complete source before creating any fragment instances.
    vector<vector<ExpansionArg>> entries;
    vector<string> descriptions;
    if (cf->source == ES_CONSTANTS) {
        for (size_t i = 0; i < cf->constants.size(); i++) {
            auto n = cf->constants[i];
            ConstNames(n, "const for source");
            set<VarDecl *> visiting;
            auto value = ExpansionConstant(n, visiting);
            entries.push_back({ { cf->bindings[0], value } });
            descriptions.push_back(cat("constant entry ", i + 1, " (", ExprStr(n), ")"));
        }
    } else if (cf->source == ES_RANGE) {
        auto eval_bound = [&](Node *bn) -> pair<int64_t, bool> {
            ConstNames(bn, "const for range");
            set<VarDecl *> visiting;
            auto v = ExpansionConstant(bn, visiting, "const for range");
            auto il = Is<IntLit>(v);
            if (!il) Error(bn, cat("const for range bound must be an integer constant, got ", AConstantKind(v)));
            return { il->val, il->uns };
        };
        auto [lo, lo_u] = eval_bound(cf->constants[0]);
        auto [hi, hi_u] = eval_bound(cf->constants[1]);
        if (lo_u || hi_u) Error(cf, "const for range bounds must fit in signed i64");
        int64_t count = 0;
        if (cf->range_inclusive) {
            if (hi >= lo) {
                if (lo < 0 && hi > INT64_MAX + lo)
                    Error(cf, "const for range exceeds maximum unroll limit (4096)");
                int64_t diff = hi - lo;
                if (diff >= 4096) Error(cf, "const for range exceeds maximum unroll limit (4096)");
                count = diff + 1;
            }
        } else {
            if (hi > lo) {
                if (lo < 0 && hi > INT64_MAX + lo)
                    Error(cf, "const for range exceeds maximum unroll limit (4096)");
                int64_t diff = hi - lo;
                if (diff > 4096) Error(cf, "const for range exceeds maximum unroll limit (4096)");
                count = diff;
            }
        }
        for (int64_t k = 0; k < count; k++) {
            int64_t val = lo + k;
            entries.push_back({ { cf->bindings[0], ast.New<IntLit>(cf->line, val) } });
            descriptions.push_back(cat("range value ", val));
        }
    } else {
        vector<TypeExpr *> types;
        for (auto raw : cf->types) {
            ConstNamesIn(raw);
            auto t = Subst(raw);
            if (HasGenerics(t)) Error(cf, cat("const for source requires a concrete type, got ", TypeStr(t)));
            if (cf->source == ES_FIELDS && t->kind != TY_STRUCT && t->kind != TY_VARIANT)
                Error(cf, cat("fields requires a concrete struct or variant type, got ", TypeStr(t)));
            if (cf->source == ES_VARIANTS && ast.PlainOf(t)->kind != TY_ENUM)
                Error(cf, cat("variants requires a concrete ADT type, got ", TypeStr(t)));
            if (t->kind != TY_FN) ValidateType(t, cf->line, VT_POINTEE);
            types.push_back(t);
        }
        if (cf->source == ES_FIELDS) {
            // A variant type's payload is a struct-like run of fields (§3.5),
            // reached as a struct's are, on a value of that variant type.
            auto t = ast.PlainOf(types[0]);
            auto run = FieldRuns(t).front();
            for (size_t i = 0; i < run.fields->size(); i++) {
                auto &f = (*run.fields)[i];
                if (f.ispad || f.hidden) continue;
                entries.push_back({ { cf->bindings[0], ast.New<StrLit>(cf->line, string(f.name)) },
                                    { cf->bindings[1], nullptr, nullptr, t, f.name } });
                if (cf->bindings.size() == 3)
                    entries.back().push_back({ cf->bindings[2], nullptr, LoadType((*run.ftypes)[i]) });
                descriptions.push_back(cat("field ", TypeStr(t), ".", f.name));
            }
        } else if (cf->source == ES_VARIANTS) {
            // Every variant in declaration order: its name, and the variant as
            // a type, a pattern, a constructor and, payload-less, a value.
            auto t = ast.PlainOf(types[0]);
            for (auto &v : t->enu->en->variants) {
                auto vt = ast.VariantTypeOf(t, &v, cf->line);
                Node *value = nullptr;
                if (none_of(v.fields.begin(), v.fields.end(), [](const Field &f) { return !f.ispad; }))
                    value = ast.New<StructLit>(cf->line, vt);
                ExpansionArg variant { cf->bindings[1], value, vt };
                variant.variant = v.name;
                entries.push_back({ { cf->bindings[0], ast.New<StrLit>(cf->line, string(v.name)) }, variant });
                descriptions.push_back(cat("variant ", TypeStr(t), ".", v.name));
            }
        } else {
            for (auto t : types) {
                entries.push_back({ { cf->bindings[0], nullptr, t } });
                descriptions.push_back(cat("type ", TypeStr(t)));
            }
        }
    }
    for (size_t i = 0; i < entries.size(); i++) {
        ExpansionClone ctx;
        ctx.args = std::move(entries[i]);
        ctx.trace = ast.Intern(cat("\n  in const for ", descriptions[i], " at ", Where(cf->line),
                                  cf->expansiontrace));
        ctx.size = &expansionsize;
        ctx.error = [&](Line line, const string &msg) {
            ErrorIn(LocOf(line), msg, Chain(ctx.trace));
        };
        // Cloning is the only operation using this context. Recursive
        // expansion and ordinary checking take place after it is restored.
        Saved<ExpansionClone *> clone(ast.expansionclone, &ctx);
        emit(ctx);
    }
}

GOOSE_IMPL Block *TypeCheck::ExpandStatements(ConstFor *cf) {
    auto out = ast.New<Block>(cf->line);
    out->origin = cf->Origin();
    out->expansiontrace = cf->expansiontrace;
    ExpandConstFor(cf, [&](ExpansionClone &) {
        auto body = (Block *)cf->body->Clone(ast);
        body->expansionboundary = true;
        out->stmts.push_back(body);
    });
    return out;
}

// A match's arm list with each `const for` of arms replaced by its arms, one
// set per entry, and each `const if` by its chosen branch's arms, in place:
// the ordinary match checks then see every arm.
GOOSE_IMPL void TypeCheck::ExpandArms(vector<MatchArm> &arms) {
    if (none_of(arms.begin(), arms.end(), [](const MatchArm &a) { return a.expansion != nullptr; }))
        return;
    vector<MatchArm> flat;
    for (auto &arm : arms) {
        vector<MatchArm> generated;
        if (auto cf = Is<ConstFor>(arm.expansion)) {
            ExpandConstFor(cf, [&](ExpansionClone &) {
                for (auto &a : cf->arms) {
                    generated.push_back(CloneArm(ast, a));
                    generated.back().generated = true;
                }
            });
        } else if (auto ci = Is<ConstIf>(arm.expansion)) {
            // Arms chosen inside a const for's arms are generated ones too.
            if (auto br = SelectBranch(ci))
                for (auto &a : br->arms) {
                    generated.push_back(a);
                    generated.back().generated |= arm.generated;
                }
        } else {
            flat.push_back(arm);
            continue;
        }
        ExpandArms(generated);
        flat.insert(flat.end(), generated.begin(), generated.end());
    }
    arms = std::move(flat);
}

GOOSE_IMPL void TypeCheck::ExpandInitializers(vector<FieldInit> &inits) {
    auto expansion = [](const FieldInit &fi) { return Is<ConstFor>(fi.val) || Is<ConstIf>(fi.val); };
    if (none_of(inits.begin(), inits.end(), expansion)) return;
    vector<FieldInit> flat;
    for (auto &fi : inits) {
        vector<FieldInit> generated;
        if (auto cf = Is<ConstFor>(fi.val)) {
            ExpandConstFor(cf, [&](ExpansionClone &) {
                for (auto &entry : cf->inits) generated.push_back(ast.CloneFieldInit(entry));
            });
        } else if (auto ci = Is<ConstIf>(fi.val)) {
            if (auto br = SelectBranch(ci))
                for (auto &entry : br->inits) generated.push_back(entry);
        } else {
            flat.push_back(fi);
            continue;
        }
        ExpandInitializers(generated);
        flat.insert(flat.end(), generated.begin(), generated.end());
    }
    inits = std::move(flat);
}

} // namespace goose
