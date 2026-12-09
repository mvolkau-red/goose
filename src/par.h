// Goose compiler — what the body of a `par for` or a `simd for` may touch.
//
// `par for` is written out by the parser as a nested function over one chunk of
// the range and a call of it (Parser::ParseParFor); the code generator runs
// the chunks on a pool of threads of the same program. Running the iterations
// in any order, on any number of threads, must give what the loop gives, which
// holds when the body, and what it calls, has no effect but writes to places
// no other iteration touches. This pass judges that on the checked bodies, before
// the optimizer, which would inline the functions whose parameters' roots tell
// the arrays apart (docs/design/child_threads.md 4.3):
//
// * Everything the body names from outside it is read-only: no assignment to a
//   variable of the enclosing function or a global, no growing, no write
//   through a reference or slice it holds.
// * What the iteration owns is writable: the element `a[i]` of a named array at
//   the loop's own index, with any fields of the element after it, and what
//   `&x` binds in `par for &x, i in a`.
// * An array the loop stores to is touched only at that index; every other
//   array it reads is another array: an owner of its elements that is another
//   variable, or a parameter of a root class the calls keep apart from it.
// * What it calls has no effect of its own: it stores only to its own locals,
//   calls nothing that does, and, of the runtime, only what has none (the
//   math functions, assert, abort, len).
// * No `return` or `break` leaves the loop, and no growable local is made, as
//   no data stack stands behind a pool thread.
#pragma once

namespace goose {

struct ParCheck {
    Ast &ast;
    explicit ParCheck(Ast &_ast) : ast(_ast) {}

    FnSpec *sp = nullptr;          // The chunk function being judged, or the one holding a `simd for`.
    FnSpec *env = nullptr;         // Whose parameters' roots tell arrays apart: the chunk's lexical parent.
    ForLoop *loop = nullptr;       // Its loop over the chunk, or the `simd for`.
    bool simdmode = false;
    set<VarDef *> declared;        // In a `simd for`: what its header and body declare.
    string what = "par for";
    set<VarDef *> ctrs;            // The loop's own index: the range's variable, or the `i` of `&x, i`.
    vector<VarDef *> written;      // Arrays whose element at the index the body stores to.
    vector<TypeExpr *> elems;
    bool bad = false;

    void Error(Line at, const string &msg) {
        Diagnostic d;
        d.where = LocOf(at);
        d.message = msg;
        ast.Report(d);
        bad = true;
    }

    // Whether v is the body's own: a local or parameter of the function being
    // judged, or of a function value's body in it.
    static bool Inside(FnSpec *fn, VarDef *v) {
        if (v->isglobal) return false;
        for (auto s = v->ownerspec; s; s = s->lexparent)
            if (s == fn) return true;
        return false;
    }

    // Whether v is the loop's own: in a par for, what its chunk function declares; in
    // a simd for, what its header and body declare, the function's other variables being
    // the enclosing function's.
    bool InLoop(VarDef *v) { return simdmode ? declared.count(v) > 0 : Inside(sp, v); }

    static bool Fixed(TypeExpr *t) {
        if (!t) return true;
        switch (t->kind) {
            case TY_REF: case TY_SLICE: return false;
            case TY_ARRAY: return t->arr->akind == A_FIXED || t->arr->akind == A_LIMITED;
            default: return true;
        }
    }

    // The array a `par for &x, i in a` walks: the object of the slice of the chunk
    // the parser wrote (Parser::ParseParFor).
    static Ident *IterArray(ForLoop *f) {
        auto sl = Is<SliceExpr>(f->iter);
        return sl ? Is<Ident>(sl->obj) : Is<Ident>(f->iter);
    }

    // A struct that may hold references, which this pass does not follow.
    static bool HoldsRefs(TypeExpr *t) {
        if (!t || t->kind != TY_STRUCT) return false;
        if (t->struc->inst) return !t->struc->inst->flat;
        // Not matched to its instance yet: any instance of the struct that is not flat.
        for (auto i : t->struc->st->insts)
            if (!i->flat) return true;
        return false;
    }

    static bool IsArrayish(TypeExpr *t) {
        return t && (t->kind == TY_ARRAY || t->kind == TY_SLICE || t->kind == TY_REF);
    }

    // The places a store may reach. Local: a value of the body's own frame.
    // Owned: an element of a named array at the loop's index.
    enum Kind { LOCAL, OWNED, BAD };
    struct Place {
        Kind kind = BAD;
        VarDef *arr = nullptr;
        TypeExpr *elem = nullptr;
        string why;
    };

    Place Classify(FnSpec *fn, Node *lv, bool inbody) {
        Place p;
        auto Inside = [&](FnSpec *, VarDef *v) { return inbody ? InLoop(v) : ParCheck::Inside(fn, v); };
        // The value fields after the place are inside the element.
        vector<Node *> path;
        while (true) {
            if (auto d = Is<Dot>(lv); d && d->IsField()) {
                path.push_back(lv);
                lv = d->obj;
            } else if (auto ix = Is<Index>(lv)) {
                auto base = Is<Ident>(ix->obj);
                auto at = Is<Ident>(ix->idx);
                auto v = base ? base->vdef : nullptr;
                if (v && inbody && at && ctrs.count(at->vdef) && !Inside(fn, v) && IsArrayish(v->type)) {
                    for (auto n : path)
                        if (!Fixed(n->exprtype)) { p.why = "through a reference or slice in the element"; return p; }
                    p.kind = OWNED;
                    p.arr = v;
                    p.elem = ix->exprtype;
                    return p;
                }
                if (v && Inside(fn, v) && v->type->kind == TY_ARRAY && Fixed(v->type)) {
                    p.kind = LOCAL;   // An element of a fixed array the body made.
                    return p;
                }
                if (v && !Inside(fn, v)) {
                    p.why = cat("the element `", v->name, "[...]` is not at the loop's own index");
                } else {
                    p.why = "an element of an array the body does not own";
                }
                return p;
            } else {
                break;
            }
        }
        auto id = Is<Ident>(lv);
        auto v = id ? id->vdef : nullptr;
        if (!v) { p.why = "a place the body cannot show is its own"; return p; }
        if (inbody && loop && loop->byref && v == loop->vdef) {
            for (auto n : path)
                if (!Fixed(n->exprtype)) { p.why = "through a reference or slice in the element"; return p; }
            p.kind = OWNED;
            p.arr = IterArray(loop)->vdef;   // The array the chunk's slice, or the loop, is of.
            p.elem = v->type->kind == TY_REF ? v->type->ref->sub : v->type;
            return p;
        }
        if (Inside(fn, v)) {
            if (!Fixed(v->type)) {
                p.why = cat("it writes through `", v->name, "`, a reference or slice");
                return p;
            }
            for (auto n : path)
                if (!Fixed(n->exprtype)) {
                    p.why = cat("it writes through a reference or slice inside `", v->name, "`");
                    return p;
                }
            p.kind = LOCAL;
            return p;
        }
        p.why = cat("`", v->name, "` belongs to ", v->isglobal ? "the program, not the loop" :
                    "the enclosing function, not the loop");
        return p;
    }

    // What a call of a function may do, for a par body: the first thing it does
    // that a pool thread may not. Memoized per specialization; a cycle is judged
    // as it is entered, so the answer for its other members is the one found.
    unordered_map<FnSpec *, string> effects;
    set<FnSpec *> entered;
    bool cycle_hit = false;

    string Effect(FnSpec *fn) {
        auto it = effects.find(fn);
        if (it != effects.end()) return it->second;
        if (entered.count(fn)) { cycle_hit = true; return ""; }
        auto prev_cycle = cycle_hit;
        cycle_hit = false;
        entered.insert(fn);
        string r;
        if (fn->sf->isextern) {
            if (!fn->sf->ispure) r = cat("it calls the C function ", fn->sf->name, ", which is not declared pure");
        } else if (fn->body) {
            function<void(Node *)> walk = [&](Node *n) {
                if (!n || !r.empty()) return;
                Scan(fn, n, r, walk);
            };
            walk(fn->body);
        }
        entered.erase(fn);
        bool tainted = cycle_hit;
        cycle_hit = prev_cycle || tainted;
        if (!r.empty() || !tainted) effects[fn] = r;
        return r;
    }

    // One node of the body of fn, where fn is a function the par body calls
    // (not the par body itself): stores only to fn's own locals, calls only
    // what has no effect.
    void Scan(FnSpec *fn, Node *n, string &r, const function<void(Node *)> &walk) {
        auto store = [&](Node *lv, Line at) {
            auto p = Classify(fn, lv, false);
            if (p.kind != LOCAL) r = cat("line ", at.line, " stores to a place that is not its own");
        };
        if (auto a = Is<Assign>(n)) {
            if (a->op == T_DOTASSIGN) r = cat("line ", n->line.line, " rebinds a reference");
            else store(a->lval, n->line);
        }
        if (auto a = Is<IncDec>(n)) store(a->lval, n->line);
        if (auto vd = Is<VarDecl>(n)) {
            if ((vd->byref && !vd->inline_arg) || vd->isglobal)
                r = cat("line ", n->line.line, " binds a reference");
            for (auto d : vd->defs)
                if (!Fixed(d->type) && d->type->kind != TY_REF && d->type->kind != TY_SLICE)
                    r = cat("line ", n->line.line, " makes a growable local");
        }
        if (auto c = Is<Call>(n)) {
            auto e = CallEffect(c);
            if (!e.empty()) r = e;
        }
        if (r.empty()) RunChildren(n, walk);
    }

    // The effect of a call node: empty where a pool thread may make it.
    string CallEffect(Call *c) {
        if (c->builtin >= 0) {
            switch (c->builtin) {
                case B_ASSERT: case B_ABORT: case B_LEN: case B_CAP: case B_DEFAULT: case B_COPY:
                case B_INDEX_OF: case B_RANGE_INDEX: case B_BYTES_OF: case B_HARDWARE_THREADS:
                case B_FILE: case B_LINE: case B_PREFETCH_READ: case B_PREFETCH_WRITE:
                    return "";
                default:
                    return cat("it calls ", BuiltinByKind(c->builtin).name,
                               ", which has effects of its own");
            }
        }
        if (c->spec) {
            if (c->spec->sf->ispar) return "it starts a par for inside a par for";
            auto e = Effect(c->spec);
            if (!e.empty()) return cat("it calls ", c->spec->sf->name, ", but ", e);
        }
        for (auto s : c->dispatch) {
            auto e = Effect(s);
            if (!e.empty()) return cat("it calls ", s->sf->name, ", but ", e);
        }
        if (!c->spec && c->dispatch.empty() && !c->fvbody)
            return "it calls a function it cannot see";
        return "";
    }

    // Storage that cannot be one another's, as the chunk function's lexical
    // parent knows it: owners that are two variables, or an owner against a
    // parameter whose root class is not a global, or two parameters of
    // different exact classes (RootArg).
    bool Apart(VarDef *a, VarDef *b) {
        if (a == b) return false;
        auto param = [&](VarDef *v) {
            for (size_t i = 0; env && i < env->params.size(); i++)
                if (env->params[i] == v) return (int)i;
            return -1;
        };
        auto pa = param(a), pb = param(b);
        auto owner = [&](VarDef *v, int p) { return p < 0 && v->type->kind == TY_ARRAY; };
        auto notglobal = [&](int p) {
            auto &r = env->roots[p];
            return r.exact && r.cls > 0 && r.depthkey != 0;
        };
        if (pa >= 0 && pb >= 0) {
            auto &ra = env->roots[pa], &rb = env->roots[pb];
            return ra.exact && rb.exact && ra.cls > 0 && rb.cls > 0 && ra.cls != rb.cls;
        }
        if (owner(a, pa) && owner(b, pb)) return true;
        if (owner(a, pa) && pb >= 0) return !a->isglobal || notglobal(pb);
        if (owner(b, pb) && pa >= 0) return !b->isglobal || notglobal(pa);
        return false;
    }

    // Judges one loop: the chunk loop of a par for chunk function (`fn`), or a `simd for` of
    // the function `fn`.
    void Judge(FnSpec *fn, ForLoop *l, bool simd) {
        sp = fn;
        loop = l;
        simdmode = simd;
        what = simd ? "simd for" : "par for";
        env = simd ? fn : fn->lexparent;
        ctrs.clear();
        written.clear();
        elems.clear();
        declared.clear();
        bad = false;
        if (simd) {
            // Everything the loop declares: its bindings, and in the body what declares a variable.
            declared.insert(loop->vdef);
            if (loop->idxdef) declared.insert(loop->idxdef);
            function<void(Node *)> decl = [&](Node *n) {
                if (!n) return;
                if (auto vd = Is<VarDecl>(n)) for (auto d : vd->defs) declared.insert(d);
                if (auto f = Is<ForLoop>(n)) { declared.insert(f->vdef); if (f->idxdef) declared.insert(f->idxdef); }
                if (auto me = Is<MatchExpr>(n)) for (auto &arm : me->arms) {
                    if (arm.binder) declared.insert(arm.binder);
                    for (auto c : arm.captures) declared.insert(c);
                }
                if (auto c = Is<Call>(n)) for (auto p : c->fvparams) declared.insert(p);
                RunChildren(n, decl);
            };
            decl(loop->body);
            // The index: the range's variable, or the array loop's index binder.
            if (loop->iterkind == IK_RANGE || loop->iterkind == IK_COUNT) ctrs.insert(loop->vdef);
            else if (loop->idxdef) ctrs.insert(loop->idxdef);
        } else if (!loop->byref) {
            ctrs.insert(loop->vdef);
        } else if (!loop->body->stmts.empty()) {
            // The `i` the parser binds to __lo + __j.
            if (auto vd = Is<VarDecl>(loop->body->stmts[0]); vd && vd->names.size() == 1 && !vd->defs.empty())
                if (auto b = Is<Binary>(vd->inits.empty() ? nullptr : vd->inits[0]); b && b->op == T_PLUS)
                    ctrs.insert(vd->defs[0]);
        }
        if (loop->byref && !IterArray(loop)) {
            Error(loop->line, cat(what, " &x walks a named array"));
            return;
        }
        auto body = [&] { return cat("a ", what, " body"); };
        // The first walk finds the stores; the second judges what reads and calls.
        function<void(Node *, int)> stores = [&](Node *n, int loops) {
            if (!n || bad) return;
            auto want = [&](Node *lv, Line at, const char *this_) {
                auto p = Classify(sp, lv, true);
                if (p.kind == BAD) {
                    Error(at, cat(body(), " may store only to its own locals and to the element of an "
                                  "array at the loop's own index, and ", this_, " stores elsewhere: ", p.why));
                } else if (p.kind == OWNED) {
                    if (find(written.begin(), written.end(), p.arr) == written.end()) {
                        written.push_back(p.arr);
                        elems.push_back(p.elem);
                    }
                }
            };
            if (auto a = Is<Assign>(n)) {
                if (a->op == T_DOTASSIGN) Error(n->line, cat(body(), " cannot rebind a reference"));
                else want(a->lval, n->line, "this assignment");
            }
            if (auto a = Is<IncDec>(n)) want(a->lval, n->line, "this update");
            if (auto vd = Is<VarDecl>(n)) {
                // An inlined call binds its reference arguments so; what it stores through them is judged as a store.
                if (vd->byref && !vd->inline_arg)
                    Error(n->line, cat(body(), " cannot bind a reference to a place with `.=`"));
                for (auto d : vd->defs)
                    if (d->type && d->type->kind == TY_ARRAY && !Fixed(d->type))
                        Error(n->line, cat(body(), " cannot make the growable local `", d->name,
                                           "`: no data stack stands behind a pool thread, and a lane has no stack"));
            }
            if (auto r = Is<Return>(n)) {
                auto escapes = !r->target || r->target == sp->sf;
                for (auto p = sp->lexparent; p && !escapes; p = p->lexparent)
                    if (p->sf == r->target) escapes = true;
                if (escapes)
                    Error(n->line, cat("a return cannot leave a ", what, ": end the iteration with `continue`"));
            }
            if (Is<Break>(n) && loops == 0)
                Error(n->line, cat("a break cannot leave a ", what, ": end the iteration with `continue`"));
            if (auto c = Is<Call>(n)) {
                auto e = CallEffect(c);
                if (!e.empty()) Error(n->line, cat(body(), " may call only what has no effect, and ", e));
            }
            if (Is<ForLoop>(n) || Is<While>(n) || Is<LoopExpr>(n) || Is<EarlyBlock>(n)) loops++;
            RunChildren(n, [&](Node *ch) { stores(ch, loops); });
        };
        stores(loop->body, 0);
        if (loop->byref) {
            auto v = IterArray(loop)->vdef;
            if (find(written.begin(), written.end(), v) == written.end()) {
                written.push_back(v);
                elems.push_back(loop->vdef->type->kind == TY_REF ? loop->vdef->type->ref->sub : loop->vdef->type);
            }
        }
        if (bad) return;
        // Every use of an array the body names from outside: read-only unless it is one it
        // stores to, and then only at the index.
        vector<pair<VarDef *, Line>> arrays;
        function<void(Node *)> uses = [&](Node *n) {
            if (!n || bad) return;
            if (auto ix = Is<Index>(n)) {
                auto base = Is<Ident>(ix->obj);
                if (base && base->vdef && !InLoop(base->vdef) && IsArrayish(base->vdef->type)) {
                    auto at = Is<Ident>(ix->idx);
                    auto w = find(written.begin(), written.end(), base->vdef) != written.end();
                    if (w && !(at && ctrs.count(at->vdef))) {
                        Error(n->line, cat("`", base->vdef->name, "` is stored to by the loop, so it may be read ",
                                           "only at the loop's own index, not here"));
                        return;
                    }
                    arrays.push_back({ base->vdef, n->line });
                    uses(ix->idx);
                    return;
                }
            }
            if (auto id = Is<Ident>(n); id && id->vdef && !InLoop(id->vdef)) {
                if (HoldsRefs(id->vdef->type)) {
                    Error(n->line, cat(body(), " cannot use `", id->vdef->name, "`, a struct that holds references: "
                                       "name the arrays it points at, as variables or parameters of their own"));
                    return;
                }
                if (IsArrayish(id->vdef->type)) {
                    if (find(written.begin(), written.end(), id->vdef) != written.end()) {
                        Error(n->line, cat("`", id->vdef->name, "` is stored to by the loop, so it may be named only "
                                           "as `", id->vdef->name, "[i]` at the loop's own index"));
                        return;
                    }
                    arrays.push_back({ id->vdef, n->line });
                }
            }
            // `.len` of a captured array reads its header, which nothing in the loop changes.
            RunChildren(n, uses);
        };
        uses(loop->body);
        if (bad) return;
        for (auto w : written) {
            for (auto &[r, at] : arrays) {
                if (r == w) continue;
                if (!Apart(w, r)) {
                    Error(at, cat("cannot show that `", w->name, "`, which the loop stores to, and `", r->name,
                                  "` are different arrays: pass them as parameters of different roots, "
                                  "or make each a variable that owns its elements"));
                    return;
                }
            }
            for (auto w2 : written)
                if (w != w2 && !Apart(w, w2)) {
                    Error(loop->line, cat("cannot show that `", w->name, "` and `", w2->name,
                                          "`, which the loop stores to, are different arrays"));
                    return;
                }
        }
        if (!simd) ast.parwrites[sp] = elems;
    }

    // The par for chunk functions, and the simd for loops in every live function.
    void Run() {
        for (auto fn : ast.fnspecs) {
            if (!fn->body) continue;
            ForLoop *parloop = nullptr;
            if (fn->sf->ispar) {
                for (auto st : fn->body->stmts)
                    if (!parloop) parloop = Is<ForLoop>(st);
                if (!parloop && fn->body->tail) parloop = Is<ForLoop>(fn->body->tail);
                if (parloop) Judge(fn, parloop, false);
            }
            function<void(Node *)> find_simd = [&](Node *n) {
                if (!n) return;
                if (auto l = Is<ForLoop>(n); l && l->simd && l != parloop) Judge(fn, l, true);
                RunChildren(n, find_simd);
            };
            find_simd(fn->body);
        }
    }
};

}  // namespace goose
