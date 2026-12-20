// Goose compiler — loop shaping, the optimizer's last step. Some loops compile
// to C that the C compiler cannot make fast, while an equivalent restatement
// of the same loop it can. This pass recognizes those loops in the final
// bodies, where inlining has exposed them, and marks them; codegen emits the
// restatement where its own conditions hold too (CodeGen::Dupable, and an
// iteration count fixed at entry). No tree is rewritten. Each mark records a
// fact about the loop as written that makes the restatement compute exactly
// what the loop does, aborts included:
//
// * ForLoop::stripk: a loop whose counter starts at 0 and steps by 1 takes
//   it modulo a small constant K. Run in blocks of K iterations whose first
//   counter is a multiple of K, `i % K` is the position in the block (§6.2's
//   `%` is Euclidean, and the counter is never negative), which codegen
//   writes as the inner loop's counter: with a constant there, a `T[K]`
//   indexed by it lives in registers once the block is unrolled.
// * ForLoop::sumred: a loop whose body is `s += e` on a float local `s` that
//   `e` neither reads nor writes, and nothing else changes. Floating-point
//   addition is not associative, so the C compiler keeps the whole loop
//   scalar; computing the terms of a block of iterations first and adding
//   them to `s` one by one in order keeps every result bit for bit, and the
//   term computation vectorizes. An abort in a term happens at the same term
//   either way, and the partial sum it leaves unadded is a local nothing
//   reads afterwards.
// * While::countdown: `while v > 0 { v--; ... }` where nothing else in the
//   body can write v runs v's value at entry times, with v going down from
//   it, so codegen counts up to that value instead. The decrement cannot
//   wrap or overflow, as v > 0 before it.
#pragma once

namespace goose {

// The pass over every live body, from the optimizer's driver once the final
// trees are known (Optimizer::ShapeLoops).
struct LoopShaper {
    Optimizer &o;
    unordered_map<VarDef *, Optimizer::VarFacts> &facts;

    // The largest K a loop is strip-mined by, and the size of a body that
    // gets emitted twice.
    static constexpr int64_t MAXSTRIP = 16;
    static constexpr int MAXBODY = 300;

    LoopShaper(Optimizer &_o, unordered_map<VarDef *, Optimizer::VarFacts> &f) : o(_o), facts(f) {}

    void Run(Ast &ast) {
        for (auto sp : ast.fnspecs)
            if (sp->live && sp->body) Walk(sp->body);
    }

    void Walk(Node *n) {
        if (!n) return;
        if (auto f = Is<ForLoop>(n)) ShapeFor(f);
        else if (auto w = Is<While>(n)) ShapeWhile(w);
        RunChildren(n, [&](Node *ch) { Walk(ch); });
    }

    // A local scalar only the named writes in its own tree can change: not a
    // global, not captured, and never the operand of `&`, which is how every
    // reference to a scalar is made (Optimizer::Analyze). An inlined copy has
    // its original's facts, and every use of it lies in the copied tree.
    bool PrivateScalar(VarDef *v) {
        if (!v || v->isglobal || v->captured || !v->type) return false;
        auto it = facts.find(v);
        return it == facts.end() || it->second.addrof == 0;
    }

    static bool IsVarRef(Node *n, VarDef *v) {
        auto id = Is<Ident>(n);
        return id && id->vdef == v;
    }

    // Whether n assigns or steps v by name anywhere inside.
    static bool Writes(Node *n, VarDef *v) {
        if (!n) return false;
        if (auto a = Is<Assign>(n); a && IsVarRef(a->lval, v)) return true;
        if (auto x = Is<IncDec>(n); x && IsVarRef(x->lval, v)) return true;
        auto found = false;
        RunChildren(n, [&](Node *ch) { found = found || Writes(ch, v); });
        return found;
    }

    static bool IsZero(Node *n) {
        auto lit = Is<IntLit>(n);
        return lit && !lit->uns && lit->val == 0;
    }

    void ShapeWhile(While *w) {
        auto c = Is<Binary>(w->cond);
        if (!c) return;
        Node *var = nullptr;
        if (c->op == T_GT && IsZero(c->right)) var = c->left;
        else if (c->op == T_LT && IsZero(c->left)) var = c->right;
        auto id = Is<Ident>(var);
        auto v = id ? id->vdef : nullptr;
        if (!v || !v->isvar || !v->type || v->type->kind != TY_INT ||
            v->type->intstorage == IS_VARINT || !PrivateScalar(v))
            return;
        auto &st = w->body->stmts;
        if (st.empty()) return;
        auto one = [](Node *n) {
            auto lit = Is<IntLit>(n);
            return lit && !lit->uns && lit->val == 1;
        };
        auto dec = Is<IncDec>(st[0]);
        auto sub = Is<Assign>(st[0]);
        if (!(dec && dec->op == T_DEC && IsVarRef(dec->lval, v)) &&
            !(sub && sub->op == T_MINUSEQ && IsVarRef(sub->lval, v) && one(sub->rhs)))
            return;
        for (size_t i = 1; i < st.size(); i++)
            if (Writes(st[i], v)) return;
        if (Writes(w->body->tail, v)) return;
        // The restated loop counts in C locals, which a yield does not keep.
        if (HasYield(w->body)) return;
        if (!o.TakeOpt()) return;
        w->countdown = true;
    }

    void ShapeFor(ForLoop *f) {
        if (f->reduce != RED_NONE) return;
        if (CountNodes(f->body) > MAXBODY) return;
        ShapeStrip(f);
        if (!f->stripk) ShapeSum(f);
        if (!f->stripk && !f->sumred) ShapeMonoid(f);
    }

    // The counter the loop's `% K` reads: an array's index, or a count's or
    // a range's own variable where it starts at 0 and runs at the range's
    // own type.
    static VarDef *ZeroBasedCounter(ForLoop *f) {
        if (f->iterkind == IK_ARRAY || f->iterkind == IK_SLICE) {
            auto ix = f->idxdef;
            return ix && ix->type && ix->type->intstorage == IS_I64 ? ix : nullptr;
        }
        auto r = Is<RangeExpr>(f->iter);
        if (r && !IsZero(r->lo)) return nullptr;
        auto ct = r ? r->exprtype : f->iter->exprtype;
        auto v = f->vdef;
        if (!v || !v->type || !ct || ct->kind != TY_INT || v->type->kind != TY_INT ||
            v->type->intstorage != ct->intstorage)
            return nullptr;
        return v;
    }

    void ShapeStrip(ForLoop *f) {
        auto ctr = ZeroBasedCounter(f);
        if (!PrivateScalar(ctr)) return;
        int64_t k = 0;
        vector<Binary *> mods;
        function<void(Node *)> find = [&](Node *n) {
            if (!n) return;
            if (auto b = Is<Binary>(n); b && b->op == T_MOD && IsVarRef(b->left, ctr)) {
                auto lit = Is<IntLit>(b->right);
                if (lit && !lit->uns && lit->val >= 2 && lit->val <= MAXSTRIP &&
                    (!k || lit->val == k)) {
                    k = lit->val;
                    mods.push_back(b);
                }
            }
            RunChildren(n, find);
        };
        find(f->body);
        if (!k) return;
        if (!o.TakeOpt()) return;
        f->stripk = (int)k;
        f->lanemods = std::move(mods);
    }

    // Whether e computes a value with no effect but a possible abort, without
    // reading s. `ibs` holds the inlined bodies around the node inside e,
    // whose returns only leave them.
    bool PureTerm(Node *e, VarDef *s, vector<SFunction *> &ibs) {
        if (!e) return true;
        if (Is<IntLit>(e) || Is<FltLit>(e) || Is<BoolLit>(e)) return true;
        if (auto id = Is<Ident>(e)) return id->vdef && id->vdef != s;
        if (auto b = Is<Binary>(e))
            return PureTerm(b->left, s, ibs) && PureTerm(b->right, s, ibs);
        if (auto u = Is<Unary>(e))
            return u->op != T_BITAND && PureTerm(u->child, s, ibs);
        if (auto c = Is<AsCast>(e)) return PureTerm(c->child, s, ibs);
        if (auto ix = Is<Index>(e)) return PureTerm(ix->obj, s, ibs) && PureTerm(ix->idx, s, ibs);
        if (auto d = Is<Dot>(e)) {
            if (d->variantconst) return true;
            return (d->IsField() || d->member == B_LEN || d->member == B_CAP) &&
                   PureTerm(d->obj, s, ibs);
        }
        if (auto fi = Is<IfExpr>(e))
            return PureTerm(fi->cond, s, ibs) && PureTerm(fi->thenb, s, ibs) &&
                   PureTerm(fi->elseb, s, ibs);
        if (auto ib = Is<InlineBlock>(e)) {
            ibs.push_back(ib->sf);
            auto ok = PureTerm(ib->body, s, ibs);
            ibs.pop_back();
            return ok;
        }
        if (auto r = Is<Return>(e)) {
            if (std::find(ibs.begin(), ibs.end(), r->target) == ibs.end()) return false;
            for (auto v : r->vals) if (!PureTerm(v, s, ibs)) return false;
            return true;
        }
        if (auto vd = Is<VarDecl>(e)) {
            if (vd->defs.size() != 1 || vd->inits.size() != 1 || vd->byref) return false;
            auto d = vd->defs[0];
            auto t = d ? d->type : nullptr;
            if (!t || d->captured ||
                (t->kind != TY_INT && t->kind != TY_FLT && t->kind != TY_BOOL))
                return false;
            return PureTerm(vd->inits[0], s, ibs);
        }
        if (auto bl = Is<Block>(e)) {
            for (auto st : bl->stmts) if (!PureTerm(st, s, ibs)) return false;
            return PureTerm(bl->tail, s, ibs);
        }
        return false;
    }

    void ShapeSum(ForLoop *f) {
        auto body = f->body;
        Node *st = nullptr;
        if (body->stmts.size() == 1 && !body->tail) st = body->stmts[0];
        else if (body->stmts.empty()) st = body->tail;
        auto a = Is<Assign>(st);
        if (!a || a->op != T_PLUSEQ || a->pointee) return;
        auto id = Is<Ident>(a->lval);
        auto s = id ? id->vdef : nullptr;
        if (!s || !s->type || s->type->kind != TY_FLT || !PrivateScalar(s)) return;
        vector<SFunction *> ibs;
        if (!PureTerm(a->rhs, s, ibs)) return;
        if (!o.TakeOpt()) return;
        f->sumred = true;
    }

    // Allowlist for total, non-trapping combiner bodies safe to reassociate.
    // Sets `debug_trap` when signed arithmetic or shifts could trap under GS_DEBUG.
    static bool TotalCombiner(Node *n, bool &debug_trap) {
        if (!n) return true;
        if (Is<IntLit>(n) || Is<BoolLit>(n) || Is<Ident>(n)) return true;
        if (auto b = Is<Binary>(n)) {
            if (b->op == T_DIV || b->op == T_MOD) return false;
            if (b->op == T_SHL || b->op == T_SHR) debug_trap = true;
            if ((b->op == T_PLUS || b->op == T_MINUS || b->op == T_MUL) &&
                b->exprtype && b->exprtype->kind == TY_INT && !IsUnsigned(b->exprtype->intstorage))
                debug_trap = true;
            return TotalCombiner(b->left, debug_trap) && TotalCombiner(b->right, debug_trap);
        }
        if (auto u = Is<Unary>(n)) {
            if (u->op == T_BITAND) return false;
            if (u->op == T_MINUS && u->exprtype && u->exprtype->kind == TY_INT &&
                !IsUnsigned(u->exprtype->intstorage))
                debug_trap = true;
            return TotalCombiner(u->child, debug_trap);
        }
        if (auto c = Is<AsCast>(n)) {
            if (!c->unchecked) return false;
            return TotalCombiner(c->child, debug_trap);
        }
        if (auto fi = Is<IfExpr>(n)) {
            if (fi->contract != 0) return false;
            return TotalCombiner(fi->cond, debug_trap) && TotalCombiner(fi->thenb, debug_trap) &&
                   TotalCombiner(fi->elseb, debug_trap);
        }
        if (auto vd = Is<VarDecl>(n)) {
            if (vd->defs.size() != 1 || vd->inits.size() != 1 || vd->byref) return false;
            auto d = vd->defs[0];
            auto t = d ? d->type : nullptr;
            if (!t || d->captured || (t->kind != TY_INT && t->kind != TY_BOOL)) return false;
            return TotalCombiner(vd->inits[0], debug_trap);
        }
        if (auto a = Is<Assign>(n)) {
            auto id = Is<Ident>(a->lval);
            if (!id || !id->vdef || id->vdef->isglobal || id->vdef->captured || a->pointee)
                return false;
            if (a->op == T_DIVEQ || a->op == T_MODEQ) return false;
            if (a->op == T_SHLEQ || a->op == T_SHREQ) debug_trap = true;
            if ((a->op == T_PLUSEQ || a->op == T_MINUSEQ || a->op == T_MULEQ) &&
                id->vdef->type && id->vdef->type->kind == TY_INT &&
                !IsUnsigned(id->vdef->type->intstorage))
                debug_trap = true;
            return TotalCombiner(a->rhs, debug_trap);
        }
        if (auto r = Is<Return>(n)) {
            for (auto v : r->vals) if (!TotalCombiner(v, debug_trap)) return false;
            return true;
        }
        if (auto bl = Is<Block>(n)) {
            for (auto st : bl->stmts) if (!TotalCombiner(st, debug_trap)) return false;
            return TotalCombiner(bl->tail, debug_trap);
        }
        return false;
    }

    // Stage 35A: recognize `acc = combine(acc, term)` (or `combine(term, acc)`)
    // where `combine` carries `@monoid(...)` or `@associative`; CodeGen gates
    // actual 4x ILP emission on Z3 having populated `ast.proved_monoids`/`proved_assoc`.
    void ShapeMonoid(ForLoop *f) {
        auto body = f->body;
        Node *st = nullptr;
        if (body->stmts.size() == 1 && !body->tail) st = body->stmts[0];
        else if (body->stmts.empty()) st = body->tail;
        auto a = Is<Assign>(st);
        if (!a || a->op != T_ASSIGN || a->pointee) return;
        auto id = Is<Ident>(a->lval);
        auto acc = id ? id->vdef : nullptr;
        if (!acc || !acc->type || !PrivateScalar(acc)) return;
        if (acc->type->kind != TY_INT && acc->type->kind != TY_BOOL) return;
        if (acc->type->kind == TY_INT && acc->type->intstorage == IS_VARINT) return;
        auto c = Is<Call>(a->rhs);
        if (!c || !c->spec || !c->spec->sf || c->spec->sf->isextern || c->builtin >= 0 ||
            !c->dispatch.empty() || c->fvbody || c->args.size() != 2)
            return;
        auto sp = c->spec;
        if (!sp->body || sp->params.size() != 2 || sp->rets.size() != 1) return;
        if (!Optimizer::SameType(acc->type, sp->params[0]->type) ||
            !Optimizer::SameType(acc->type, sp->params[1]->type) ||
            !Optimizer::SameType(acc->type, sp->rets[0]))
            return;
        bool has_alg = false;
        for (auto &n : sp->sf->notes)
            if (n.name == "monoid" || n.name == "associative") { has_alg = true; break; }
        if (!has_alg) return;
        bool debug_trap = false;
        if (!TotalCombiner(sp->body, debug_trap)) return;
        auto a0 = Is<Ident>(c->args[0]), a1 = Is<Ident>(c->args[1]);
        bool left_acc = a0 && a0->vdef == acc;
        bool right_acc = a1 && a1->vdef == acc;
        if (left_acc == right_acc) return;  // must appear as exactly one operand
        auto term = left_acc ? c->args[1] : c->args[0];
        vector<SFunction *> ibs;
        if (!PureTerm(term, acc, ibs)) return;
        if (!o.TakeOpt()) return;
        f->monoid_fn = sp;
        f->monoid_rhs_first = right_acc;
        f->monoid_debug_trap = debug_trap;
        if (!sp->outofline) sp->cinline = true;
    }
};

inline void Optimizer::ShapeLoops() { LoopShaper(*this, facts).Run(ast); }

}  // namespace goose
