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

    // Whether v is the loop's own: in a par for, what its chunk function declares; in
    // a simd for, what its header and body declare, the function's other variables being
    // the enclosing function's.
    bool InLoop(VarDef *v) { return simdmode ? declared.count(v) > 0 : VarInFn(sp, v); }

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
        auto Inside = [&](VarDef *v) { return inbody ? InLoop(v) : VarInFn(fn, v); };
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
                if (v && inbody && at && ctrs.count(at->vdef) && !Inside(v) && IsArrayish(v->type)) {
                    for (auto n : path)
                        if (!Fixed(n->exprtype)) { p.why = "through a reference or slice in the element"; return p; }
                    p.kind = OWNED;
                    p.arr = v;
                    p.elem = ix->exprtype;
                    return p;
                }
                if (v && Inside(v) && v->type->kind == TY_ARRAY && Fixed(v->type)) {
                    if (!Fixed(ix->exprtype)) { p.why = "through a reference or slice in the element"; return p; }
                    for (auto n : path)
                        if (!Fixed(n->exprtype)) { p.why = "through a reference or slice in the element"; return p; }
                    p.kind = LOCAL;   // An element of a fixed array the body made.
                    return p;
                }
                // CP-174 (GI-13b): peel through field accesses / nested fixed-array indices
                // to reach loop-local fixed values (e.g. `h0.v[r] = 0.0`, `mat[i][j] = x`, `out[tid].v[r] = 0.0`).
                if (ix->obj && ix->obj->exprtype && ix->obj->exprtype->kind == TY_ARRAY && Fixed(ix->obj->exprtype)) {
                    path.push_back(lv);
                    lv = ix->obj;
                    continue;
                }
                if (v && !Inside(v)) {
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
        if (Inside(v)) {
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
    unordered_map<FnSpec *, vector<int>> param_writes; // GI-13: param indices written via slice/ref
    set<FnSpec *> entered;
    bool cycle_hit = false;

    // True only when a type holds no internal references/slices anywhere (flat value storage).
    static bool PureLocalValue(TypeExpr *t) {
        if (!t || !Fixed(t) || HoldsRefs(t)) return false;
        if (t->kind == TY_ARRAY) return PureLocalValue(t->arr->sub);
        return true;
    }

    // Peel only pure value projections (never across ref/slice fields or ref-holding containers).
    static Node *PeelLocalBase(Node *n) {
        while (n) {
            if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
            if (auto ix = Is<Index>(n)) {
                if (!ix->obj || !PureLocalValue(ix->obj->exprtype)) return nullptr;
                n = ix->obj;
                continue;
            }
            if (auto d = Is<Dot>(n)) {
                if (!d->obj || !PureLocalValue(d->obj->exprtype)) return nullptr;
                n = d->obj;
                continue;
            }
            if (auto sl = Is<SliceExpr>(n)) {
                if (!sl->obj || !sl->obj->exprtype || sl->obj->exprtype->kind != TY_ARRAY ||
                    !PureLocalValue(sl->obj->exprtype))
                    return nullptr;
                n = sl->obj;
                continue;
            }
            break;
        }
        return (n && PureLocalValue(n->exprtype)) ? n : nullptr;
    }

    static Node *PeelParamBase(Node *n) {
        while (n) {
            if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
            if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
            if (auto d = Is<Dot>(n)) { n = d->obj; continue; }
            if (auto sl = Is<SliceExpr>(n)) { n = sl->obj; continue; }
            break;
        }
        return n;
    }

    int ParamIndexOf(FnSpec *fn, Node *lv) {
        Node *base = PeelParamBase(lv);
        auto id = Is<Ident>(base);
        if (!id || !id->vdef || !fn) return -1;
        for (size_t i = 0; i < fn->params.size(); i++) {
            if (fn->params[i] == id->vdef) {
                auto pt = id->vdef->type;
                if (pt && (pt->kind == TY_SLICE || pt->kind == TY_REF)) return (int)i;
                return -1;
            }
        }
        return -1;
    }

    void AddParamWrite(FnSpec *fn, int pi) {
        auto &pw = param_writes[fn];
        if (find(pw.begin(), pw.end(), pi) == pw.end()) pw.push_back(pi);
    }

    string Effect(FnSpec *fn) {
        auto it = effects.find(fn);
        if (it != effects.end()) return it->second;
        if (entered.count(fn)) { cycle_hit = true; return ""; }
        auto prev_cycle = cycle_hit;
        cycle_hit = false;
        entered.insert(fn);
        param_writes[fn].clear();
        string r;
        if (fn->sf->isextern) {
            bool stdlib_simd = ast.StdlibFile(fn->sf->line.fileidx) && fn->sf->dylib.empty() &&
                               (fn->sf->cname.rfind("gs_v16_", 0) == 0 ||
                                fn->sf->cname.rfind("gs_v32_", 0) == 0);
            if (!fn->sf->ispure && !stdlib_simd) {
                r = cat("it calls the C function ", fn->sf->name, ", which is not declared pure");
            } else if (!fn->sf->ispure && stdlib_simd) {
                for (size_t i = 0; i < fn->params.size(); i++) {
                    auto pt = fn->params[i] ? fn->params[i]->type : nullptr;
                    bool mut_ref = pt && pt->kind == TY_REF && !pt->cq && (!pt->ref || !pt->ref->sub || !pt->ref->sub->cq);
                    bool mut_sl = pt && pt->kind == TY_SLICE && !pt->cq && (!pt->sub || !pt->sub->cq);
                    if (mut_ref || mut_sl) AddParamWrite(fn, (int)i);
                }
            }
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
        if (tainted) {
            // Conservatively mark every slice/ref param of a recursive cycle member as written
            // so swapped recursive args (e.g. f(b, a)) can never silently write a shared slice.
            for (size_t i = 0; i < fn->params.size(); i++) {
                auto pt = fn->params[i] ? fn->params[i]->type : nullptr;
                if (pt && (pt->kind == TY_SLICE || pt->kind == TY_REF)) AddParamWrite(fn, (int)i);
            }
        }
        if (!r.empty() || !tainted) effects[fn] = r;
        return r;
    }

    // One node of the body of fn, where fn is a function the par body calls
    // (not the par body itself): stores only to fn's own locals or slice/ref
    // parameters (which the par caller must bind to iteration-local storage, GI-13).
    void Scan(FnSpec *fn, Node *n, string &r, const function<void(Node *)> &walk) {
        auto store = [&](Node *lv, Line at) {
            auto p = Classify(fn, lv, false);
            if (p.kind == LOCAL) return;
            int pi = ParamIndexOf(fn, lv);
            if (pi >= 0) { AddParamWrite(fn, pi); return; }
            r = cat("line ", at.line, " stores to a place that is not its own");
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
            auto e = CallEffectIn(fn, c, false);
            if (!e.empty()) r = e;
        }
        if (r.empty()) RunChildren(n, walk);
    }

    // The effect of a call node: empty where a pool thread may make it.
    string CallEffect(Call *c) { return CallEffectIn(sp, c, true); }

    string CallEffectIn(FnSpec *caller, Call *c, bool in_loop) {
        if (c->builtin >= 0) {
            switch (c->builtin) {
                case B_ASSERT: case B_ABORT: case B_LEN: case B_CAP: case B_DEFAULT: case B_TUPLE_CTOR: case B_COPY:
                case B_INDEX_OF: case B_RANGE_INDEX: case B_BYTES_OF: case B_RAW_SLICE: case B_RAW_SLICE_MUT: case B_REQUIRE_STATIC: case B_HARDWARE_THREADS:
                case B_FILE: case B_LINE: case B_FUNC: case B_PREFETCH_READ: case B_PREFETCH_WRITE:
                case B_LIKELY: case B_UNLIKELY: case B_SELECT: case B_CT_MASK: case B_CT_SELECT: case B_CPU_PAUSE:
                    return "";
                default:
                    return cat("it calls ", BuiltinByKind(c->builtin).name,
                               ", which has effects of its own");
            }
        }
        auto check_callee = [&](FnSpec *callee) -> string {
            if (callee->sf->ispar) return "it starts a par for inside a par for";
            auto e = Effect(callee);
            if (!e.empty()) return cat("it calls ", callee->sf->name, ", but ", e);
            auto pwi = param_writes.find(callee);
            if (pwi != param_writes.end()) {
                for (int pi : pwi->second) {
                    if (pi < 0 || (size_t)pi >= c->args.size())
                        return cat("it calls ", callee->sf->name, ", which writes through a missing parameter");
                    Node *arg_base = PeelLocalBase(c->args[pi]);
                    if (arg_base) {
                        auto p = Classify(caller, arg_base, in_loop);
                        if (p.kind == LOCAL) continue;
                    }
                    if (!in_loop) {
                        int cpi = ParamIndexOf(caller, c->args[pi]);
                        if (cpi >= 0) { AddParamWrite(caller, cpi); continue; }
                    }
                    return cat("it calls ", callee->sf->name,
                               ", which writes through a parameter that is not iteration-local");
                }
            }
            return "";
        };
        if (c->spec) {
            auto e = check_callee(c->spec);
            if (!e.empty()) return e;
        }
        for (auto s : c->dispatch) {
            auto e = check_callee(s);
            if (!e.empty()) return e;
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
        if (!simd) {
            ast.parwrites[sp] = elems;
            auto can_restrict = [&](VarDef *v) -> bool {
                if (!v || v->isglobal || !v->type) return false;
                for (size_t i = 0; env && i < env->params.size(); i++) {
                    if (env->params[i] == v) {
                        if (i >= env->roots.size()) return false;
                        auto &r = env->roots[i];
                        return r.exact && r.cls > 0 && r.depthkey != 0 && !r.unknown;
                    }
                }
                return v->type->kind == TY_ARRAY;
            };
            auto &pr = ast.parrestrict[sp];
            for (auto w : written) if (can_restrict(w)) pr.insert(w);
            for (auto &[r, at] : arrays) if (can_restrict(r)) pr.insert(r);
        }
    }

    // Phase 28B/28C: GPU kernel admission — race-free disjoint writes, allowed scalar/SoA
    // types, SharedTile<T, N> SMEM capacity admission, and structurally uniform
    // `workgroup_barrier()` enforcement.
    static bool IsGpuIntrinsic(const Call *c, const char *leaf) {
        return c && c->spec && c->spec->sf && c->spec->sf->ns == "gpu" && c->spec->sf->name == leaf;
    }

    static bool IsGpuAtomicIntrinsic(const Call *c) {
        return c && c->spec && Ast::IsGpuAtomic(c->spec->sf);
    }

    static bool IsGpuMath(const SFunction *sf) {
        if (!sf || (sf->ns != "math" && sf->ns != "std" && !sf->ns.empty())) return false;
        const auto &nm = sf->name;
        return nm == "sqrt" || nm == "rsqrt" || nm == "mul_add" || nm == "sin" || nm == "cos" ||
               nm == "exp" || nm == "exp2" || nm == "log2" || nm == "floor" || nm == "ceil" ||
               nm == "fract" || nm == "abs" || nm == "min" || nm == "max" || nm == "clamp";
    }

    static bool IsGpuScalar(const TypeExpr *t) {
        if (!t) return false;
        if (t->kind == TY_BOOL) return true;
        if (t->kind == TY_FLT) return t->fltstorage == FS_F32;
        if (t->kind == TY_INT)
            return t->intstorage == IS_U32 || t->intstorage == IS_I32 ||
                   t->intstorage == IS_U64 || t->intstorage == IS_I64 ||
                   t->intstorage == IS_U8 || t->intstorage == IS_I8 ||
                   t->intstorage == IS_U16 || t->intstorage == IS_I16;
        if (Ast::IsGpuUnitEnum(t)) return true;
        return false;
    }

    static int64_t GpuScalarBytes(const TypeExpr *t) {
        if (!t) return 0;
        if (t->kind == TY_BOOL) return 1;
        if (t->kind == TY_FLT) return t->fltstorage == FS_F32 ? 4 : 8;
        if (Ast::IsGpuUnitEnum(t)) return Ast::GpuUnitEnumBytes(t);
        if (t->kind == TY_INT) {
            switch (t->intstorage) {
                case IS_I8: case IS_U8: return 1;
                case IS_I16: case IS_U16: return 2;
                case IS_I32: case IS_U32: return 4;
                default: return 8;
            }
        }
        return 0;
    }

    static bool IsGpuParamType(const TypeExpr *t) {
        if (!t) return false;
        if (IsGpuScalar(t)) return true;
        if (t->kind == TY_SLICE && t->sub) {
            if (IsGpuScalar(t->sub)) return true;
            if (t->sub->kind == TY_STRUCT && t->sub->struc && t->sub->struc->st &&
                t->sub->struc->st->issoa && t->sub->struc->inst) {
                for (auto ft : t->sub->struc->inst->ftypes)
                    if (!IsGpuScalar(ft)) return false;
                return !t->sub->struc->inst->ftypes.empty();
            }
        }
        return false;
    }

    void JudgeGpuKernel(FnSpec *fn) {
        sp = fn;
        bad = false;
        int bx = 256, by = 1, bz = 1;
        int64_t smem_max = 32768;
        bool fast_math = false;
        ast.GpuKernelConfig(fn->sf, bx, by, bz, smem_max, fast_math);
        if (bx <= 0 || by <= 0 || bz <= 0 || bx > 1024 || by > 1024 || bz > 64 ||
            (int64_t)bx * by * bz > 1024 || smem_max < 0) {
            Error(fn->sf->line, cat("#gpu::kernel `", fn->sf->qname,
                                    "` has invalid block dimensions (", bx, ", ", by, ", ", bz, ") or smem_max"));
            return;
        }
        bool is_1d = (by == 1 && bz == 1);

        // 1. Validate parameter types (u32/i32/f32/u8/bool scalars, slices, or soa struct slices).
        set<VarDef *> param_set;
        int total_buf_bindings = 0;
        bool has_ubo_param = false;
        for (size_t i = 0; i < fn->params.size(); i++) {
            auto tp = fn->params[i]->type;
            param_set.insert(fn->params[i]);
            if (!IsGpuParamType(tp)) {
                Error(fn->sf->line, cat("#gpu::kernel `", fn->sf->qname, "` parameter `",
                                        fn->params[i]->name, "` has unsupported GPU type (use u32/i32/f32/u8/bool, slices, or soa struct slices)"));
                return;
            }
            if (tp->kind == TY_SLICE && tp->sub) {
                has_ubo_param = true; // slice length lives in UBO
                if (tp->sub->kind != TY_STRUCT) total_buf_bindings++;
            } else {
                has_ubo_param = true;
            }
        }

        // 2. Track thread-coordinate identities, SharedTile SMEM bytes, and varying vars.
        enum IdxKind { IK_NONE = 0, IK_GID_X, IK_GID_Y, IK_TID_X, IK_TID_Y, IK_BID_X, IK_GID_2D, IK_ATOMIC_SLOT };
        map<VarDef *, IdxKind> idx_kind;
        map<VarDef *, pair<VarDef *, int64_t>> atomic_slot_src; // let pos = atomic_add_u32(buf, const_k, 1)
        set<VarDef *> atomic_params;                            // global slice params accessed via gpu::atomic_*
        set<pair<VarDef *, int64_t>> tainted_atomic_slots;      // (buf, const_k) mutated by non-add-1 atomic
        set<VarDef *> tainted_atomic_bufs;                      // buf mutated by non-const-index atomic
        set<VarDef *> varying;
        set<VarDef *> atomic_tainted;
        set<VarDef *> smem_vars;
        map<VarDef *, pair<VarDef *, int64_t>> gid2d_mult_of;
        set<pair<VarDef *, int>> used_soa_cols;
        map<VarDef *, VarDef *> slice_alias;
        bool uses_barrier = false;
        bool uses_warp = false;
        bool uses_warp_alloc = false;
        bool uses_wg_geom = false;
        auto resolve_slice_base = [&](VarDef *v) -> VarDef * {
            while (v) {
                auto it = slice_alias.find(v);
                if (it == slice_alias.end()) break;
                v = it->second;
            }
            return v;
        };
        int64_t total_smem = 0;

        auto strip_cast = [](Node *n) -> Node * {
            while (auto ca = Is<AsCast>(n)) {
                auto ct = ca->totype ? ca->totype : ca->exprtype;
                auto ft = ca->child ? ca->child->exprtype : nullptr;
                if (auto cid = Is<Ident>(ca->child); cid && cid->vdef && cid->vdef->type) ft = cid->vdef->type;
                if (!ct || !ft || ct->kind != TY_INT || ft->kind != TY_INT || IntBits(ct->intstorage) < 32)
                    break;
                n = ca->child;
            }
            return n;
        };

        function<bool(Node *)> is_varying = [&](Node *n) -> bool {
            if (!n) return false;
            if (auto c = Is<Call>(n)) {
                // CP-175a: warp vote collectives return a warp-uniform result across all 32 lanes.
                if (IsGpuIntrinsic(c, "warp_ballot") || IsGpuIntrinsic(c, "warp_all") ||
                    IsGpuIntrinsic(c, "warp_any"))
                    return false;
                if (IsGpuIntrinsic(c, "gid_x") || IsGpuIntrinsic(c, "gid_y") ||
                    IsGpuIntrinsic(c, "tid_x") || IsGpuIntrinsic(c, "tid_y") ||
                    IsGpuIntrinsic(c, "warp_lane") ||
                    IsGpuIntrinsic(c, "warp_shfl_xor") || IsGpuAtomicIntrinsic(c))
                    return true;
                for (auto a : c->args) if (is_varying(a)) return true;
                return false;
            }
            // WGSL uniformity parity: loads from non-const storage buffers or SharedTile are varying.
            if (auto ix = Is<Index>(n)) {
                auto obj = ix->obj;
                if (auto d = Is<Dot>(obj)) obj = d->obj;
                if (auto id = Is<Ident>(obj); id && id->vdef) {
                    auto base = resolve_slice_base(id->vdef);
                    if (smem_vars.count(base)) return true;
                    if (param_set.count(base) && base->type && base->type->kind == TY_SLICE) {
                        bool is_ro = base->type->cq || (base->type->sub && base->type->sub->cq);
                        if (!is_ro) return true;
                    }
                }
            }
            if (auto id = Is<Ident>(n)) return id->vdef && varying.count(id->vdef) > 0;
            bool v = false;
            RunChildren(n, [&](Node *ch) { if (!v && is_varying(ch)) v = true; });
            return v;
        };

        function<bool(Node *)> is_atomic_tainted = [&](Node *n) -> bool {
            if (!n) return false;
            if (auto c = Is<Call>(n)) {
                if (IsGpuAtomicIntrinsic(c)) return true;
                for (auto a : c->args) if (is_atomic_tainted(a)) return true;
                return false;
            }
            if (auto id = Is<Ident>(n)) return id->vdef && atomic_tainted.count(id->vdef) > 0;
            bool v = false;
            RunChildren(n, [&](Node *ch) { if (!v && is_atomic_tainted(ch)) v = true; });
            return v;
        };

        auto extract_atomic_slot_src = [&](Node *n, pair<VarDef *, int64_t> &out_src) -> bool {
            n = strip_cast(n);
            if (auto c = Is<Call>(n); c && c->args.size() == 3 &&
                (IsGpuIntrinsic(c, "atomic_add_u32") || IsGpuIntrinsic(c, "warp_alloc_u32"))) {
                auto bid = Is<Ident>(c->args[0]);
                auto base = bid ? resolve_slice_base(bid->vdef) : nullptr;
                auto ki = Is<IntLit>(strip_cast(c->args[1]));
                bool stride_ok = IsGpuIntrinsic(c, "warp_alloc_u32");
                if (!stride_ok) {
                    auto di = Is<IntLit>(strip_cast(c->args[2]));
                    stride_ok = di && !di->uns && di->val == 1;
                }
                if (base && param_set.count(base) &&
                    ki && !ki->uns && ki->val >= 0 && ki->val <= (int64_t)UINT32_MAX && stride_ok) {
                    out_src = { base, ki->val };
                    return true;
                }
            }
            if (auto id = Is<Ident>(n); id && id->vdef) {
                if (auto it = atomic_slot_src.find(id->vdef); it != atomic_slot_src.end()) {
                    out_src = it->second;
                    return true;
                }
            }
            return false;
        };

        auto extract_gid2d_mult = [&](Node *n, VarDef *&mvar_out, int64_t &mconst_out) -> bool {
            mvar_out = nullptr; mconst_out = 0;
            n = strip_cast(n);
            if (auto id = Is<Ident>(n); id && id->vdef) {
                auto it = gid2d_mult_of.find(id->vdef);
                if (it != gid2d_mult_of.end()) {
                    mvar_out = it->second.first;
                    mconst_out = it->second.second;
                    return true;
                }
                return false;
            }
            if (auto b = Is<Binary>(n); b && b->op == T_PLUS) {
                auto try_ymul = [&](Node *e, VarDef *&mv, int64_t &mc) -> bool {
                    e = strip_cast(e);
                    auto m = Is<Binary>(e);
                    if (!m || m->op != T_MUL) return false;
                    auto lk = is_varying(m->left), rk = is_varying(m->right);
                    auto li = Is<Ident>(strip_cast(m->left)), ri = Is<Ident>(strip_cast(m->right));
                    auto lkind = li && li->vdef && idx_kind.count(li->vdef) ? idx_kind[li->vdef] : IK_NONE;
                    auto rkind = ri && ri->vdef && idx_kind.count(ri->vdef) ? idx_kind[ri->vdef] : IK_NONE;
                    if (auto lc = Is<Call>(strip_cast(m->left)); IsGpuIntrinsic(lc, "gid_y")) lkind = IK_GID_Y;
                    if (auto rc = Is<Call>(strip_cast(m->right)); IsGpuIntrinsic(rc, "gid_y")) rkind = IK_GID_Y;
                    Node *other = nullptr;
                    if (lkind == IK_GID_Y && !rk) other = strip_cast(m->right);
                    else if (rkind == IK_GID_Y && !lk) other = strip_cast(m->left);
                    else return false;
                    if (auto oid = Is<Ident>(other); oid && oid->vdef) { mv = oid->vdef; return true; }
                    if (auto oil = Is<IntLit>(other); oil && !oil->uns && oil->val > 0) { mc = oil->val; return true; }
                    return true;
                };
                auto is_gx = [&](Node *e) {
                    e = strip_cast(e);
                    if (auto c = Is<Call>(e); IsGpuIntrinsic(c, "gid_x")) return true;
                    if (auto id = Is<Ident>(e); id && id->vdef && idx_kind.count(id->vdef))
                        return idx_kind[id->vdef] == IK_GID_X;
                    return false;
                };
                if (try_ymul(b->left, mvar_out, mconst_out) && is_gx(b->right)) return true;
                mvar_out = nullptr; mconst_out = 0;
                if (try_ymul(b->right, mvar_out, mconst_out) && is_gx(b->left)) return true;
            }
            return false;
        };

        auto classify_idx = [&](Node *n) -> IdxKind {
            n = strip_cast(n);
            if (auto c = Is<Call>(n)) {
                if (IsGpuIntrinsic(c, "gid_x")) return IK_GID_X;
                if (IsGpuIntrinsic(c, "gid_y")) return IK_GID_Y;
                if (IsGpuIntrinsic(c, "tid_x")) return IK_TID_X;
                if (IsGpuIntrinsic(c, "tid_y")) return IK_TID_Y;
                if (IsGpuIntrinsic(c, "bid_x")) return IK_BID_X;
                pair<VarDef *, int64_t> asrc;
                if (extract_atomic_slot_src(c, asrc)) return IK_ATOMIC_SLOT;
                return IK_NONE;
            }
            if (auto id = Is<Ident>(n); id && id->vdef) {
                auto it = idx_kind.find(id->vdef);
                return it != idx_kind.end() ? it->second : IK_NONE;
            }
            VarDef *mv = nullptr; int64_t mc = 0;
            if (extract_gid2d_mult(n, mv, mc)) return IK_GID_2D;
            return IK_NONE;
        };

        // Helper validator: recursively check scalar-only non-recursive pure GPU helper callees.
        set<FnSpec *> helper_done;
        set<FnSpec *> helper_stack;
        function<void(FnSpec *, Line)> check_helper = [&](FnSpec *h, Line call_line) {
            if (!h || bad || helper_done.count(h)) return;
            if (h == fn || helper_stack.count(h)) {
                Error(call_line, cat("#gpu::kernel `", fn->sf->qname, "` cannot call recursive helper `", h->sf->qname, "`"));
                return;
            }
            if (!h->body || h->rets.size() != 1 || !IsGpuScalar(h->rets[0])) {
                Error(call_line, cat("#gpu::kernel `", fn->sf->qname, "` helper `", h->sf->qname, "` must return a single GPU scalar"));
                return;
            }
            for (auto hp : h->params) {
                if (!IsGpuScalar(hp->type)) {
                    Error(call_line, cat("#gpu::kernel `", fn->sf->qname, "` helper `", h->sf->qname, "` parameters must be GPU scalars"));
                    return;
                }
            }
            helper_stack.insert(h);
            function<void(Node *)> walk_h = [&](Node *x) {
                if (!x || bad) return;
                if (auto vd = Is<VarDecl>(x)) {
                    for (auto d : vd->defs) {
                        if (!IsGpuScalar(d->type)) {
                            Error(vd->line, cat("#gpu::kernel helper `", h->sf->qname, "` local `", d->name, "` must be a GPU scalar"));
                            return;
                        }
                    }
                }
                if (auto id = Is<Ident>(x); id && id->vdef && id->vdef->isglobal &&
                    (id->vdef->isvar || !id->vdef->constknown || !IsGpuScalar(id->vdef->type))) {
                    Error(x->line, cat("#gpu::kernel helper `", h->sf->qname, "` cannot access non-constant global `", id->vdef->name, "`"));
                    return;
                }
                if (auto cl = Is<Call>(x); cl && cl->spec) {
                    if (cl->spec->sf->ns == "gpu") {
                        Error(cl->line, cat("#gpu::kernel helper `", h->sf->qname, "` cannot call GPU intrinsic `", cl->spec->sf->qname, "` (pass coordinates as parameters)"));
                        return;
                    }
                    if (IsGpuMath(cl->spec->sf)) { /* allowed hardware GPU SFU intrinsic (GI-01/GI-08) */ }
                    else if (cl->spec->sf->isextern) {
                        Error(cl->line, cat("#gpu::kernel helper `", h->sf->qname, "` cannot call extern `", cl->spec->sf->qname, "`"));
                        return;
                    } else {
                        check_helper(cl->spec, cl->line);
                    }
                }
                RunChildren(x, walk_h);
            };
            walk_h(h->body);
            helper_stack.erase(h);
            helper_done.insert(h);
        };

        // Pre-pass: collect SharedTile locals, enforce GPU scalar locals, and validate calls/globals.
        function<void(Node *)> scan_decls = [&](Node *n) {
            if (!n || bad) return;
            if (auto vd = Is<VarDecl>(n)) {
                for (size_t i = 0; i < vd->defs.size(); i++) {
                    auto def = vd->defs[i];
                    TypeExpr *elem = nullptr;
                    int64_t cnt = 0;
                    if (Ast::IsSharedTileType(def->type, &elem, &cnt)) {
                        if (!IsGpuScalar(elem)) {
                            Error(vd->line, cat("#gpu::kernel `", fn->sf->qname, "` SharedTile element must be a GPU scalar"));
                            return;
                        }
                        int64_t eb = GpuScalarBytes(elem);
                        if (cnt < 0 || (eb > 0 && cnt > (INT64_MAX - total_smem) / eb)) {
                            Error(vd->line, cat("#gpu::kernel `", fn->sf->qname, "` SharedTile size overflows smem_max"));
                            return;
                        }
                        smem_vars.insert(def);
                        total_smem += cnt * eb;
                    } else if (auto rid = (!def->isvar && def->type && def->type->kind == TY_SLICE &&
                                           i < vd->inits.size()) ? Is<Ident>(vd->inits[i]) : nullptr) {
                        auto base = resolve_slice_base(rid->vdef);
                        if (base && param_set.count(base)) {
                            slice_alias[def] = base;
                        } else {
                            Error(vd->line, cat("#gpu::kernel `", fn->sf->qname, "` local `", def->name, "` must be a GPU scalar or SharedTile"));
                            return;
                        }
                    } else if (!IsGpuScalar(def->type)) {
                        Error(vd->line, cat("#gpu::kernel `", fn->sf->qname, "` local `", def->name, "` must be a GPU scalar or SharedTile"));
                        return;
                    }
                }
            }
            if (auto id = Is<Ident>(n); id && id->vdef && id->vdef->isglobal) {
                if (id->vdef->isvar || !id->vdef->constknown || !IsGpuScalar(id->vdef->type)) {
                    Error(n->line, cat("#gpu::kernel `", fn->sf->qname, "` cannot access non-constant global `", id->vdef->name, "`"));
                    return;
                }
            }
            if (auto d = Is<Dot>(n); d && (d->IsField() || d->colidx >= 0)) {
                Node *obj = d->obj;
                if (auto ix = Is<Index>(obj)) obj = ix->obj;
                if (auto id = Is<Ident>(obj); id && id->vdef) {
                    auto base = resolve_slice_base(id->vdef);
                    if (base && param_set.count(base) && base->type && base->type->kind == TY_SLICE &&
                        base->type->sub && base->type->sub->kind == TY_STRUCT &&
                        base->type->sub->struc && base->type->sub->struc->st && base->type->sub->struc->st->issoa) {
                        int ci = d->colidx >= 0 ? d->colidx : d->fieldidx;
                        if (ci < 0) {
                            auto &flds = base->type->sub->struc->st->fields;
                            for (size_t fi = 0; fi < flds.size(); fi++)
                                if (flds[fi].name == d->name) { ci = (int)fi; break; }
                        }
                        if (ci >= 0) used_soa_cols.insert({ base, ci });
                    }
                }
            }
            if (auto c = Is<Call>(n); c && c->spec) {
                if (c->spec == fn) {
                    Error(n->line, cat("#gpu::kernel `", fn->sf->qname, "` cannot be recursive"));
                    return;
                }
                if (c->spec->sf->ns == "gpu" || IsGpuMath(c->spec->sf)) {
                    if (IsGpuIntrinsic(c, "workgroup_barrier")) uses_barrier = true;
                    if (IsGpuIntrinsic(c, "tid_x") || IsGpuIntrinsic(c, "tid_y") ||
                        IsGpuIntrinsic(c, "bid_x") || IsGpuIntrinsic(c, "bid_y") ||
                        IsGpuIntrinsic(c, "bdim_x") || IsGpuIntrinsic(c, "bdim_y")) uses_wg_geom = true;
                    if (IsGpuIntrinsic(c, "warp_ballot") || IsGpuIntrinsic(c, "warp_all") ||
                        IsGpuIntrinsic(c, "warp_any") || IsGpuIntrinsic(c, "warp_shfl_xor") ||
                        IsGpuIntrinsic(c, "warp_lane")) uses_warp = true;
                    if (IsGpuIntrinsic(c, "warp_alloc_u32")) { uses_warp = true; uses_warp_alloc = true; }
                    if (IsGpuAtomicIntrinsic(c)) {
                        auto aid = c->args.size() >= 1 ? Is<Ident>(c->args[0]) : nullptr;
                        auto base = aid ? resolve_slice_base(aid->vdef) : nullptr;
                        if (!base || !param_set.count(base) || !base->type || base->type->kind != TY_SLICE) {
                            Error(c->line, cat("#gpu::kernel `", fn->sf->qname,
                                               "`: GPU atomic intrinsic target must be a slice parameter"));
                            return;
                        }
                        atomic_params.insert(base);
                        // Any mutating atomic other than `atomic_add_u32(buf, const_k >= 0, 1)` or `warp_alloc_u32`
                        // taints that slot/buffer so it cannot be trusted as a monotonic unique slot allocator.
                        if (!IsGpuIntrinsic(c, "atomic_load_u64") && !IsGpuIntrinsic(c, "atomic_load_u32")) {
                            pair<VarDef *, int64_t> ok_add1;
                            if (!extract_atomic_slot_src(c, ok_add1)) {
                                auto ki = c->args.size() >= 2 ? Is<IntLit>(strip_cast(c->args[1])) : nullptr;
                                if (ki && !ki->uns && ki->val >= 0 && ki->val <= (int64_t)UINT32_MAX)
                                    tainted_atomic_slots.insert({ base, ki->val });
                                else tainted_atomic_bufs.insert(base);
                            }
                        }
                    }
                } else if (c->spec->sf->isextern) {
                    Error(n->line, cat("#gpu::kernel `", fn->sf->qname, "` cannot call extern `", c->spec->sf->qname, "`"));
                    return;
                } else {
                    check_helper(c->spec, c->line);
                }
            }
            RunChildren(n, scan_decls);
        };
        scan_decls(fn->body);
        if (bad) return;
        if (uses_warp_alloc) {
            if (total_smem > INT64_MAX - 8) {
                Error(fn->sf->line, cat("#gpu::kernel `", fn->sf->qname, "` SharedTile usage overflows smem_max"));
                return;
            }
            total_smem += 8; // 2x shared uint (_g_wa_cnt, _g_wa_base) on portable SPIR-V/Metal path
        }
        if (total_smem > smem_max) {
            Error(fn->sf->line, cat("#gpu::kernel `", fn->sf->qname, "` SharedTile usage (", total_smem,
                                    " bytes) exceeds smem_max (", smem_max, " bytes)"));
            return;
        }
        int metal_bufs = total_buf_bindings + (int)used_soa_cols.size() + (has_ubo_param ? 1 : 0);
        if (metal_bufs > 31) {
            Error(fn->sf->line, cat("#gpu::kernel `", fn->sf->qname, "` requires ", metal_bufs,
                                    " buffer bindings, exceeding the 31-buffer portable/Metal limit"));
            return;
        }
        // Full fixpoint varying + workgroup-varying + atomic-taint dataflow (tracks data + control + loop-exit dependence + IncDec).
        bool changed = true;
        int fix_iters = 0;
        set<VarDef *> wg_varying;
        set<Node *> var_exit_loops;
        set<Node *> wg_exit_loops;
        set<Node *> atomic_exit_loops;
        function<bool(Node *)> is_wg_varying = [&](Node *n) -> bool {
            if (!n) return false;
            if (auto id = Is<Ident>(n)) return id->vdef && (varying.count(id->vdef) || wg_varying.count(id->vdef));
            if (auto c = Is<Call>(n)) {
                if (IsGpuIntrinsic(c, "warp_ballot") || IsGpuIntrinsic(c, "warp_all") ||
                    IsGpuIntrinsic(c, "warp_any") || IsGpuIntrinsic(c, "warp_shfl_xor") ||
                    IsGpuIntrinsic(c, "warp_alloc_u32"))
                    return true;
                if (is_varying(c)) return true;
                for (auto a : c->args) if (is_wg_varying(a)) return true;
                return false;
            }
            bool hit = false;
            RunChildren(n, [&](Node *ch) { if (!hit && is_wg_varying(ch)) hit = true; });
            return hit;
        };
        struct ParBreakScope { bool is_loop = false; bool pm_block = false; Node *loop_node = nullptr; bool var_exit = false; bool atomic_exit = false; bool wg_exit = false; };
        while (changed && fix_iters++ < 64) {
            changed = false;
            int ctrl_var = 0;
            int ctrl_wg = 0;
            int ctrl_atomic = 0;
            bool prop_var_ret = false;
            bool prop_wg_ret = false;
            bool prop_atomic_ret = false;
            vector<ParBreakScope> pscopes;
            function<void(Node *)> prop = [&](Node *n) {
                if (!n) return;
                if (auto vd = Is<VarDecl>(n)) {
                    for (size_t i = 0; i < vd->defs.size(); i++) {
                        auto def = vd->defs[i];
                        Node *init = i < vd->inits.size() ? vd->inits[i] : nullptr;
                        if (ctrl_var > 0 || (init && is_varying(init))) {
                            if (varying.insert(def).second) changed = true;
                        }
                        if (ctrl_wg > 0 || (init && is_wg_varying(init))) {
                            if (wg_varying.insert(def).second) changed = true;
                        }
                        if (ctrl_atomic > 0 || (init && is_atomic_tainted(init))) {
                            if (atomic_tainted.insert(def).second) changed = true;
                        }
                        if (!def->isvar && init) {
                            auto k = classify_idx(init);
                            if (k != IK_NONE) {
                                if (!idx_kind.count(def) || idx_kind[def] != k) {
                                    idx_kind[def] = k;
                                    changed = true;
                                }
                                if (k == IK_ATOMIC_SLOT) {
                                    pair<VarDef *, int64_t> asrc;
                                    if (extract_atomic_slot_src(init, asrc))
                                        atomic_slot_src[def] = asrc;
                                } else if (k == IK_GID_2D) {
                                    VarDef *mv = nullptr; int64_t mc = 0;
                                    if (extract_gid2d_mult(init, mv, mc))
                                        gid2d_mult_of[def] = { mv, mc };
                                }
                            } else {
                                if (idx_kind.erase(def) > 0) changed = true;
                                gid2d_mult_of.erase(def);
                            }
                        }
                    }
                    for (auto init : vd->inits) prop(init);
                    return;
                }
                if (auto a = Is<Assign>(n)) {
                    prop(a->rhs);
                    if (auto id = Is<Ident>(a->lval); id && id->vdef) {
                        if (idx_kind.erase(id->vdef) > 0) changed = true;
                        gid2d_mult_of.erase(id->vdef);
                        if (ctrl_var > 0 || is_varying(a->rhs)) {
                            if (varying.insert(id->vdef).second) changed = true;
                        }
                        if (ctrl_wg > 0 || is_wg_varying(a->rhs)) {
                            if (wg_varying.insert(id->vdef).second) changed = true;
                        }
                        if (ctrl_atomic > 0 || is_atomic_tainted(a->rhs)) {
                            if (atomic_tainted.insert(id->vdef).second) changed = true;
                        }
                    }
                    return;
                }
                if (auto inc = Is<IncDec>(n)) {
                    if (auto id = Is<Ident>(inc->lval); id && id->vdef) {
                        if (idx_kind.erase(id->vdef) > 0) changed = true;
                        gid2d_mult_of.erase(id->vdef);
                        if (ctrl_var > 0) {
                            if (varying.insert(id->vdef).second) changed = true;
                        }
                        if (ctrl_wg > 0) {
                            if (wg_varying.insert(id->vdef).second) changed = true;
                        }
                        if (ctrl_atomic > 0) {
                            if (atomic_tainted.insert(id->vdef).second) changed = true;
                        }
                    }
                    return;
                }
                if (auto r = Is<Return>(n)) {
                    for (auto rv : r->vals) prop(rv);
                    // Latch varying/wg/atomic control after divergent early return so subsequent writes stay tainted.
                    if (ctrl_var > 0 && !prop_var_ret) {
                        prop_var_ret = true;
                        ctrl_var++;
                    }
                    if (ctrl_wg > 0 && !prop_wg_ret) {
                        prop_wg_ret = true;
                        ctrl_wg++;
                    }
                    if (ctrl_atomic > 0 && !prop_atomic_ret) {
                        prop_atomic_ret = true;
                        ctrl_atomic++;
                    }
                    return;
                }
                if (auto eb = Is<EarlyBlock>(n)) {
                    pscopes.push_back({ false, eb->pm_block, nullptr, false, false, false });
                    prop(eb->body);
                    if (pscopes.back().var_exit) ctrl_var--;
                    if (pscopes.back().atomic_exit) ctrl_atomic--;
                    if (pscopes.back().wg_exit) ctrl_wg--;
                    pscopes.pop_back();
                    return;
                }
                if (auto br = Is<Break>(n)) {
                    if (br->val) prop(br->val);
                    if (ctrl_var > 0 || ctrl_wg > 0 || ctrl_atomic > 0) {
                        for (int si = (int)pscopes.size() - 1; si >= 0; si--) {
                            if (br->pm_exit ? !pscopes[si].pm_block : pscopes[si].pm_block) continue;
                            if (pscopes[si].is_loop) {
                                if (ctrl_var > 0 && pscopes[si].loop_node && var_exit_loops.insert(pscopes[si].loop_node).second)
                                    changed = true;
                                if (ctrl_wg > 0 && pscopes[si].loop_node && wg_exit_loops.insert(pscopes[si].loop_node).second)
                                    changed = true;
                                if (ctrl_atomic > 0 && pscopes[si].loop_node && Is<ForLoop>(pscopes[si].loop_node) &&
                                    atomic_exit_loops.insert(pscopes[si].loop_node).second)
                                    changed = true;
                            } else {
                                if (ctrl_var > 0 && !pscopes[si].var_exit) {
                                    pscopes[si].var_exit = true;
                                    ctrl_var++;
                                }
                                if (ctrl_wg > 0 && !pscopes[si].wg_exit) {
                                    pscopes[si].wg_exit = true;
                                    ctrl_wg++;
                                }
                                if (ctrl_atomic > 0 && !pscopes[si].atomic_exit) {
                                    pscopes[si].atomic_exit = true;
                                    ctrl_atomic++;
                                }
                            }
                            break;
                        }
                    }
                    return;
                }
                if (Is<Continue>(n)) {
                    if (ctrl_var > 0 || ctrl_wg > 0 || ctrl_atomic > 0) {
                        for (int si = (int)pscopes.size() - 1; si >= 0; si--) {
                            if (!pscopes[si].is_loop) continue;
                            if (ctrl_var > 0 && pscopes[si].loop_node && var_exit_loops.insert(pscopes[si].loop_node).second)
                                changed = true;
                            if (ctrl_wg > 0 && pscopes[si].loop_node && wg_exit_loops.insert(pscopes[si].loop_node).second)
                                changed = true;
                            if (ctrl_atomic > 0 && pscopes[si].loop_node && atomic_exit_loops.insert(pscopes[si].loop_node).second)
                                changed = true;
                            break;
                        }
                    }
                    return;
                }
                if (auto me = Is<MatchExpr>(n); me && !me->lowered) {
                    prop(me->scrutinee);
                    int added = 0, wadded = 0, aadded = 0;
                    if (is_varying(me->scrutinee)) { ctrl_var++; added++; }
                    if (is_wg_varying(me->scrutinee)) { ctrl_wg++; wadded++; }
                    if (is_atomic_tainted(me->scrutinee)) { ctrl_atomic++; aadded++; }
                    for (auto &arm : me->arms) {
                        if (arm.guard) {
                            prop(arm.guard);
                            if (is_varying(arm.guard)) { ctrl_var++; added++; }
                            if (is_wg_varying(arm.guard)) { ctrl_wg++; wadded++; }
                            if (is_atomic_tainted(arm.guard)) { ctrl_atomic++; aadded++; }
                        }
                        if (arm.body) prop(arm.body);
                    }
                    ctrl_var -= added;
                    ctrl_wg -= wadded;
                    ctrl_atomic -= aadded;
                    return;
                }
                if (auto ie = Is<IfExpr>(n)) {
                    if (ie->lowered) { prop(ie->lowered); return; }
                    prop(ie->cond);
                    bool vc = is_varying(ie->cond);
                    bool wc = is_wg_varying(ie->cond);
                    bool ac = is_atomic_tainted(ie->cond);
                    if (vc) ctrl_var++;
                    if (wc) ctrl_wg++;
                    if (ac) ctrl_atomic++;
                    prop(ie->thenb);
                    if (ie->elseb) prop(ie->elseb);
                    if (ac) ctrl_atomic--;
                    if (wc) ctrl_wg--;
                    if (vc) ctrl_var--;
                    return;
                }
                if (auto w = Is<While>(n)) {
                    prop(w->cond);
                    bool vc = is_varying(w->cond) || var_exit_loops.count(w) > 0;
                    bool wc = is_wg_varying(w->cond) || wg_exit_loops.count(w) > 0;
                    bool ac = is_atomic_tainted(w->cond) || atomic_exit_loops.count(w) > 0;
                    pscopes.push_back({ true, false, w, false, false, false });
                    if (vc) ctrl_var++;
                    if (wc) ctrl_wg++;
                    if (ac) ctrl_atomic++;
                    prop(w->body);
                    if (ac) ctrl_atomic--;
                    if (wc) ctrl_wg--;
                    if (vc) ctrl_var--;
                    pscopes.pop_back();
                    return;
                }
                if (auto lp = Is<LoopExpr>(n)) {
                    bool vc = var_exit_loops.count(lp) > 0;
                    bool wc = wg_exit_loops.count(lp) > 0;
                    bool ac = atomic_exit_loops.count(lp) > 0;
                    pscopes.push_back({ true, false, lp, false, false, false });
                    if (vc) ctrl_var++;
                    if (wc) ctrl_wg++;
                    if (ac) ctrl_atomic++;
                    prop(lp->body);
                    if (ac) ctrl_atomic--;
                    if (wc) ctrl_wg--;
                    if (vc) ctrl_var--;
                    pscopes.pop_back();
                    return;
                }
                if (auto fl = Is<ForLoop>(n)) {
                    bool vc = ctrl_var > 0 || is_varying(fl->iter) || var_exit_loops.count(fl) > 0;
                    bool wc = ctrl_wg > 0 || is_wg_varying(fl->iter) || wg_exit_loops.count(fl) > 0;
                    bool ac = ctrl_atomic > 0 || is_atomic_tainted(fl->iter) || atomic_exit_loops.count(fl) > 0;
                    if (fl->vdef && vc) {
                        if (varying.insert(fl->vdef).second) changed = true;
                    }
                    if (fl->vdef && wc) {
                        if (wg_varying.insert(fl->vdef).second) changed = true;
                    }
                    if (fl->vdef && ac) {
                        if (atomic_tainted.insert(fl->vdef).second) changed = true;
                    }
                    pscopes.push_back({ true, false, fl, false, false, false });
                    if (vc) ctrl_var++;
                    if (wc) ctrl_wg++;
                    if (ac) ctrl_atomic++;
                    prop(fl->body);
                    if (ac) ctrl_atomic--;
                    if (wc) ctrl_wg--;
                    if (vc) ctrl_var--;
                    pscopes.pop_back();
                    return;
                }
                RunChildren(n, prop);
            };
            prop(fn->body);
        }

        // 3. Walk CFG: verify write-disjointness (per-(base, colidx) for SoA slices), uniform workgroup_barrier(), and SMEM RAW/WAR barrier discipline.
        map<pair<VarDef *, int>, IdxKind> written_param_kind;
        map<pair<VarDef *, int>, pair<VarDef *, int64_t>> written_atomic_src;
        map<pair<VarDef *, int>, pair<VarDef *, int64_t>> written_gid2d_mult;
        set<VarDef *> smem_dirty;
        set<VarDef *> smem_xread;
        auto soa_col_index = [&](VarDef *base, Dot *d) -> int {
            if (!base || !base->type || base->type->kind != TY_SLICE || !base->type->sub) return -1;
            auto st_t = base->type->sub;
            if (st_t->kind != TY_STRUCT || !st_t->struc || !st_t->struc->st || !st_t->struc->st->issoa) return -1;
            if (d->colidx >= 0) return d->colidx;
            if (d->fieldidx >= 0) return d->fieldidx;
            auto &flds = st_t->struc->st->fields;
            for (size_t fi = 0; fi < flds.size(); fi++)
                if (flds[fi].name == d->name) return (int)fi;
            return -1;
        };
        auto is_tid0_cond = [&](Node *cond) -> bool {
            auto b = Is<Binary>(cond);
            if (!b || b->op != T_EQ) return false;
            auto is_t0 = [&](Node *a, Node *z) {
                auto il = Is<IntLit>(strip_cast(z));
                return il && il->val == 0 && classify_idx(a) == IK_TID_X;
            };
            return is_t0(b->left, b->right) || is_t0(b->right, b->left);
        };
        auto extract_mem_target = [&](Node *n, VarDef *&base_out, int &col_out, Node *&idx_out, bool &is_smem_out) -> bool {
            base_out = nullptr; col_out = -1; idx_out = nullptr; is_smem_out = false;
            Dot *outer_d = Is<Dot>(n);
            Node *cur = outer_d ? outer_d->obj : n; // p[i].x
            auto ix = Is<Index>(cur);
            if (!ix) return false;
            idx_out = ix->idx;
            auto obj = ix->obj;
            Dot *inner_d = Is<Dot>(obj);
            if (inner_d) obj = inner_d->obj; // p.x[i] or tile.data[i]
            auto id = Is<Ident>(obj);
            if (!id || !id->vdef) return false;
            base_out = resolve_slice_base(id->vdef);
            is_smem_out = smem_vars.count(base_out) > 0;
            if (!is_smem_out) {
                if (outer_d) col_out = soa_col_index(base_out, outer_d);
                else if (inner_d) col_out = soa_col_index(base_out, inner_d);
            }
            return true;
        };
        int div_depth = 0;
        int wg_div_depth = 0;
        int tid0_depth = 0;
        bool saw_varying_return = false;
        bool saw_varying_loop_jump = false;
        bool saw_wg_return = false;
        bool saw_wg_loop_jump = false;
        set<VarDef *> gidx_lt_vars;
        vector<int64_t> gidx_lt_consts;
        auto add_gidx_lt_bound = [&](Node *lhs, Node *rhs, set<VarDef *> &gv, vector<int64_t> &gc) {
            if (!lhs || !rhs || classify_idx(lhs) != IK_GID_X) return;
            Node *r = strip_cast(rhs);
            // Must be an immutable uniform variable (`!isvar`) or positive constant literal.
            if (auto id = Is<Ident>(r); id && id->vdef && !id->vdef->isvar && !is_varying(r))
                gv.insert(id->vdef);
            else if (auto il = Is<IntLit>(r); il && !il->uns && il->val > 0)
                gc.push_back(il->val);
        };
        function<void(Node *, set<VarDef *> &, vector<int64_t> &)> collect_gidx_lt =
            [&](Node *cond, set<VarDef *> &gv, vector<int64_t> &gc) {
            if (!cond) return;
            if (auto b = Is<Binary>(cond)) {
                if (b->op == T_ANDAND) {
                    collect_gidx_lt(b->left, gv, gc);
                    collect_gidx_lt(b->right, gv, gc);
                    return;
                }
                if (b->op == T_LT) add_gidx_lt_bound(b->left, b->right, gv, gc);
                else if (b->op == T_GT) add_gidx_lt_bound(b->right, b->left, gv, gc);
            }
        };
        // Early-return idiom: `if (gid_x() >= w || gid_y() >= h) { return; }` establishes `gid_x < w` afterwards.
        function<void(Node *, set<VarDef *> &, vector<int64_t> &)> collect_gidx_ge_neg =
            [&](Node *cond, set<VarDef *> &gv, vector<int64_t> &gc) {
            if (!cond) return;
            if (auto b = Is<Binary>(cond)) {
                if (b->op == T_OROR) {
                    collect_gidx_ge_neg(b->left, gv, gc);
                    collect_gidx_ge_neg(b->right, gv, gc);
                    return;
                }
                if (b->op == T_GTEQ) add_gidx_lt_bound(b->left, b->right, gv, gc);
                else if (b->op == T_LTEQ) add_gidx_lt_bound(b->right, b->left, gv, gc);
            }
        };
        auto block_ends_in_return = [](Node *n) -> bool {
            if (!n) return false;
            if (Is<Return>(n)) return true;
            if (auto blk = Is<Block>(n)) {
                if (blk->tail && Is<Return>(blk->tail)) return true;
                if (!blk->stmts.empty() && Is<Return>(blk->stmts.back())) return true;
            }
            return false;
        };
        auto cond_is_loop_invariant = [&](While *w) -> bool {
            set<VarDef *> crefs;
            function<void(Node *)> collect_refs = [&](Node *x) {
                if (!x) return;
                if (auto id = Is<Ident>(x); id && id->vdef) crefs.insert(id->vdef);
                RunChildren(x, collect_refs);
            };
            collect_refs(w->cond);
            if (crefs.empty()) return true;
            bool modified = false;
            function<void(Node *)> check_mod = [&](Node *x) {
                if (!x || modified) return;
                if (auto a = Is<Assign>(x)) {
                    if (auto id = Is<Ident>(a->lval); id && id->vdef && crefs.count(id->vdef)) { modified = true; return; }
                } else if (auto inc = Is<IncDec>(x)) {
                    if (auto id = Is<Ident>(inc->lval); id && id->vdef && crefs.count(id->vdef)) { modified = true; return; }
                }
                RunChildren(x, check_mod);
            };
            check_mod(w->body);
            return !modified;
        };
        auto subtree_has_atomic_break = [&](Node *root) -> bool {
            bool found = false;
            int ad = 0;
            struct AbScope { bool pm_block = false; bool atomic_exit = false; };
            vector<AbScope> ascopes;
            function<void(Node *)> scan_ret_only = [&](Node *y) {
                if (!y || found) return;
                if (Is<Return>(y)) { if (ad > 0) found = true; return; }
                if (auto ie = Is<IfExpr>(y)) {
                    if (ie->lowered) { scan_ret_only(ie->lowered); return; }
                    bool ac = is_atomic_tainted(ie->cond);
                    if (ac) ad++;
                    scan_ret_only(ie->thenb);
                    if (ie->elseb) scan_ret_only(ie->elseb);
                    if (ac) ad--;
                    return;
                }
                if (auto me = Is<MatchExpr>(y); me && !me->lowered) {
                    int added = 0;
                    if (is_atomic_tainted(me->scrutinee)) { ad++; added++; }
                    for (auto &arm : me->arms) {
                        if (arm.guard && is_atomic_tainted(arm.guard)) { ad++; added++; }
                        if (arm.body) scan_ret_only(arm.body);
                    }
                    ad -= added;
                    return;
                }
                RunChildren(y, scan_ret_only);
            };
            function<void(Node *)> scan = [&](Node *x) {
                if (!x || found) return;
                if (auto eb = Is<EarlyBlock>(x)) {
                    ascopes.push_back({ eb->pm_block, false });
                    scan(eb->body);
                    if (ascopes.back().atomic_exit) ad--;
                    ascopes.pop_back();
                    return;
                }
                if (Is<While>(x) || Is<ForLoop>(x) || Is<LoopExpr>(x)) {
                    // Inner loop absorbs its own break/continue, but an atomic-conditioned `return` still exits!
                    scan_ret_only(x);
                    return;
                }
                if (auto br = Is<Break>(x)) {
                    if (br->val) scan(br->val);
                    bool handled = false;
                    for (int si = (int)ascopes.size() - 1; si >= 0; si--) {
                        if (br->pm_exit ? !ascopes[si].pm_block : ascopes[si].pm_block) continue;
                        if (ad > 0 && !ascopes[si].atomic_exit) { ascopes[si].atomic_exit = true; ad++; }
                        handled = true;
                        break;
                    }
                    if (!handled && ad > 0) found = true;
                    return;
                }
                if (Is<Continue>(x) || Is<Return>(x)) { if (ad > 0) found = true; return; }
                if (auto ie = Is<IfExpr>(x)) {
                    if (ie->lowered) { scan(ie->lowered); return; }
                    bool ac = is_atomic_tainted(ie->cond);
                    if (ac) ad++;
                    scan(ie->thenb);
                    if (ie->elseb) scan(ie->elseb);
                    if (ac) ad--;
                    return;
                }
                if (auto me = Is<MatchExpr>(x); me && !me->lowered) {
                    int added = 0;
                    if (is_atomic_tainted(me->scrutinee)) { ad++; added++; }
                    for (auto &arm : me->arms) {
                        if (arm.guard && is_atomic_tainted(arm.guard)) { ad++; added++; }
                        if (arm.body) scan(arm.body);
                    }
                    ad -= added;
                    return;
                }
                RunChildren(x, scan);
            };
            scan(root);
            return found;
        };
        auto check_store_lval = [&](Node *lval, Line ln) {
            VarDef *base = nullptr;
            int col = -1;
            Node *idx = nullptr;
            bool is_smem = false;
            if (!extract_mem_target(lval, base, col, idx, is_smem)) return;
            auto ik = classify_idx(idx);
            if (is_smem) {
                if (!is_1d || ik != IK_TID_X) {
                    Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                  "`: SharedTile `", base->name, "` may only be written at thread-local index `tid_x` in a 1D block"));
                    return;
                }
                if (smem_xread.count(base)) {
                    Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                  "`: writing SharedTile `", base->name, "` after a cross-thread read requires an intervening workgroup_barrier()"));
                    return;
                }
                smem_dirty.insert(base);
            } else if (param_set.count(base)) {
                if (atomic_params.count(base)) {
                    Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                  "`: cannot mix non-atomic store with GPU atomic ops on buffer `", base->name, "`"));
                    return;
                }
                pair<VarDef *, int> key { base, col };
                bool slot_ok = false;
                pair<VarDef *, int64_t> asrc { nullptr, -1 };
                if (ik == IK_ATOMIC_SLOT && extract_atomic_slot_src(idx, asrc)) {
                    bool tainted = tainted_atomic_bufs.count(asrc.first) > 0 ||
                                   tainted_atomic_slots.count(asrc) > 0;
                    if (!tainted) {
                        bool conflict = false;
                        for (auto &[wk, wasrc] : written_atomic_src) {
                            if (wk.first != base) continue;
                            bool overlaps = (wk.second == col) || (wk.second == -1) || (col == -1);
                            if (overlaps && wasrc != asrc) { conflict = true; break; }
                        }
                        if (!conflict) {
                            written_atomic_src[key] = asrc;
                            slot_ok = true;
                        }
                    }
                }
                bool ok_idx = (is_1d && (ik == IK_GID_X || (ik == IK_BID_X && tid0_depth > 0))) ||
                              (bz == 1 && ik == IK_GID_2D) || slot_ok;
                if (!ok_idx) {
                    Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                  "`: store to output buffer `", base->name,
                                  "` must use thread-unique index (`gid_x` in 1D, `gid_y * width + gid_x` in 2D, `bid_x` under `tid_x == 0`, or a single clean `atomic_add_u32(counter, const_slot, 1)` allocator)"));
                    return;
                }
                if (ik == IK_GID_2D) {
                    VarDef *mv = nullptr; int64_t mc = 0;
                    extract_gid2d_mult(idx, mv, mc);
                    bool guarded = false;
                    if (mv && gidx_lt_vars.count(mv)) guarded = true;
                    if (!guarded && mc > 0) {
                        for (auto c : gidx_lt_consts) if (c <= mc) { guarded = true; break; }
                    }
                    if (!guarded) {
                        Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                      "`: 2D store to `", base->name,
                                      "` with `gid_y * width + gid_x` requires an enclosing immutable `gid_x < width` guard"));
                        return;
                    }
                    pair<VarDef *, int64_t> cur_m { mv, mc };
                    for (auto &[wk, wm] : written_gid2d_mult) {
                        if (wk.first != base) continue;
                        bool overlaps = (wk.second == col) || (wk.second == -1) || (col == -1);
                        if (overlaps && wm != cur_m) {
                            Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                          "`: 2D stores to `", base->name, "` cannot mix different row strides"));
                            return;
                        }
                    }
                    written_gid2d_mult[key] = cur_m;
                }
                for (auto &[wk, wkind] : written_param_kind) {
                    if (wk.first != base) continue;
                    bool overlaps = (wk.second == col) || (wk.second == -1) || (col == -1);
                    if (overlaps && wkind != ik) {
                        Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                      "`: output buffer `", base->name, "` cannot mix different thread index kinds"));
                        return;
                    }
                }
                written_param_kind[key] = ik;
            }
        };
        auto subtree_has_barrier = [&](Node *root) -> bool {
            bool found = false;
            function<void(Node *)> scan = [&](Node *x) {
                if (!x || found) return;
                if (auto c = Is<Call>(x); IsGpuIntrinsic(c, "workgroup_barrier") ||
                                          IsGpuIntrinsic(c, "warp_ballot") ||
                                          IsGpuIntrinsic(c, "warp_all") ||
                                          IsGpuIntrinsic(c, "warp_any") ||
                                          IsGpuIntrinsic(c, "warp_shfl_xor") ||
                                          IsGpuIntrinsic(c, "warp_alloc_u32")) { found = true; return; }
                RunChildren(x, scan);
            };
            scan(root);
            return found;
        };
        auto subtree_has_varying_loop_exit = [&](Node *root, int base_div) -> bool {
            bool found = false;
            int dd = base_div;
            vector<ParBreakScope> sscopes;
            function<void(Node *)> scan = [&](Node *x) {
                if (!x || found) return;
                if (auto eb = Is<EarlyBlock>(x)) {
                    sscopes.push_back({ false, eb->pm_block, nullptr, false });
                    scan(eb->body);
                    if (sscopes.back().var_exit) dd--;
                    sscopes.pop_back();
                    return;
                }
                if (auto br = Is<Break>(x)) {
                    if (br->val) scan(br->val);
                    bool handled = false;
                    for (int si = (int)sscopes.size() - 1; si >= 0; si--) {
                        if (br->pm_exit ? !sscopes[si].pm_block : sscopes[si].pm_block) continue;
                        if (dd > 0 && !sscopes[si].var_exit) { sscopes[si].var_exit = true; dd++; }
                        handled = true;
                        break;
                    }
                    if (!handled && dd > 0) found = true;
                    return;
                }
                if (Is<Continue>(x) || Is<Return>(x)) {
                    if (dd > 0) found = true;
                    return;
                }
                if (auto me = Is<MatchExpr>(x); me && !me->lowered) {
                    int added = 0;
                    if (is_varying(me->scrutinee)) { dd++; added++; }
                    for (auto &arm : me->arms) {
                        if (arm.guard) { scan(arm.guard); if (is_varying(arm.guard)) { dd++; added++; } }
                        if (arm.body) scan(arm.body);
                    }
                    dd -= added;
                    return;
                }
                if (auto ie = Is<IfExpr>(x)) {
                    if (ie->lowered) { scan(ie->lowered); return; }
                    bool vc = is_varying(ie->cond);
                    if (vc) dd++;
                    scan(ie->thenb);
                    if (ie->elseb) scan(ie->elseb);
                    if (vc) dd--;
                    return;
                }
                // Inner loops absorb their own break/continue, only Return escapes (tracking inner loop divergence).
                if (Is<While>(x) || Is<ForLoop>(x) || Is<LoopExpr>(x)) {
                    vector<ParBreakScope> rscopes;
                    function<void(Node *)> scan_ret = [&](Node *y) {
                        if (!y || found) return;
                        if (auto eb = Is<EarlyBlock>(y)) {
                            rscopes.push_back({ false, eb->pm_block, nullptr, false });
                            scan_ret(eb->body);
                            if (rscopes.back().var_exit) dd--;
                            rscopes.pop_back();
                            return;
                        }
                        if (auto br = Is<Break>(y)) {
                            if (br->val) scan_ret(br->val);
                            for (int si = (int)rscopes.size() - 1; si >= 0; si--) {
                                if (br->pm_exit ? !rscopes[si].pm_block : rscopes[si].pm_block) continue;
                                if (!rscopes[si].is_loop && dd > 0 && !rscopes[si].var_exit) {
                                    rscopes[si].var_exit = true;
                                    dd++;
                                }
                                break;
                            }
                            return;
                        }
                        if (Is<Return>(y) && dd > 0) { found = true; return; }
                        if (auto me2 = Is<MatchExpr>(y); me2 && !me2->lowered) {
                            int added = 0;
                            if (is_varying(me2->scrutinee)) { dd++; added++; }
                            for (auto &arm : me2->arms) {
                                if (arm.guard) { scan_ret(arm.guard); if (is_varying(arm.guard)) { dd++; added++; } }
                                if (arm.body) scan_ret(arm.body);
                            }
                            dd -= added;
                            return;
                        }
                        if (auto ie2 = Is<IfExpr>(y)) {
                            if (ie2->lowered) { scan_ret(ie2->lowered); return; }
                            bool vc = is_varying(ie2->cond);
                            if (vc) dd++;
                            scan_ret(ie2->thenb);
                            if (ie2->elseb) scan_ret(ie2->elseb);
                            if (vc) dd--;
                            return;
                        }
                        if (auto w2 = Is<While>(y)) {
                            bool vc = is_varying(w2->cond) || var_exit_loops.count(w2) > 0;
                            rscopes.push_back({ true, false, w2, false });
                            if (vc) dd++;
                            scan_ret(w2->body);
                            if (vc) dd--;
                            rscopes.pop_back();
                            return;
                        }
                        if (auto lp2 = Is<LoopExpr>(y)) {
                            bool vc = var_exit_loops.count(lp2) > 0;
                            rscopes.push_back({ true, false, lp2, false });
                            if (vc) dd++;
                            scan_ret(lp2->body);
                            if (vc) dd--;
                            rscopes.pop_back();
                            return;
                        }
                        if (auto fl2 = Is<ForLoop>(y)) {
                            bool vc = is_varying(fl2->iter) || var_exit_loops.count(fl2) > 0;
                            rscopes.push_back({ true, false, fl2, false });
                            if (vc) dd++;
                            scan_ret(fl2->body);
                            if (vc) dd--;
                            rscopes.pop_back();
                            return;
                        }
                        RunChildren(y, scan_ret);
                    };
                    scan_ret(x);
                    return;
                }
                RunChildren(x, scan);
            };
            scan(root);
            return found;
        };

        struct CfgScope {
            bool is_loop = false;
            bool pm_block = false;
            Node *loop_node = nullptr;
            bool var_exit = false;
            bool wg_exit = false;
            set<VarDef *> brk_d, brk_x, cnt_d, cnt_x;
        };
        vector<CfgScope> cfg_scopes;

        function<void(Node *)> walk_cfg = [&](Node *n) {
            if (!n || bad) return;
            if (auto c = Is<Call>(n); IsGpuIntrinsic(c, "warp_ballot") ||
                                      IsGpuIntrinsic(c, "warp_all") ||
                                      IsGpuIntrinsic(c, "warp_any") ||
                                      IsGpuIntrinsic(c, "warp_shfl_xor") ||
                                      IsGpuIntrinsic(c, "warp_alloc_u32")) {
                bool is_wa = IsGpuIntrinsic(c, "warp_alloc_u32");
                if (div_depth > 0 || saw_varying_return || saw_varying_loop_jump ||
                    (is_wa && (wg_div_depth > 0 || saw_wg_return || saw_wg_loop_jump))) {
                    Error(c->line, cat("#gpu::kernel `", fn->sf->qname,
                                       "`: ", c->spec->sf->name,
                                       is_wa ? "() must be structurally workgroup-uniform (cannot appear inside warp- or thread-divergent control flow)"
                                             : "() must be called in warp-uniform control flow (pass thread condition as predicate arg)"));
                    return;
                }
                if (is_wa && c->args.size() >= 2 && is_varying(c->args[1])) {
                    Error(c->line, cat("#gpu::kernel `", fn->sf->qname,
                                       "`: warp_alloc_u32() counter index must be warp-uniform (not thread-varying)"));
                    return;
                }
                for (auto a : c->args) walk_cfg(a);
                return;
            }
            if (auto c = Is<Call>(n); IsGpuIntrinsic(c, "workgroup_barrier")) {
                if (div_depth > 0 || wg_div_depth > 0 || saw_varying_return || saw_varying_loop_jump ||
                    saw_wg_return || saw_wg_loop_jump) {
                    Error(c->line, cat("#gpu::kernel `", fn->sf->qname,
                                       "`: workgroup_barrier() must be structurally uniform (cannot appear inside or after thread- or warp-varying control flow)"));
                    return;
                }
                smem_dirty.clear();
                smem_xread.clear();
                return;
            }
            if (auto eb = Is<EarlyBlock>(n)) {
                cfg_scopes.push_back({ false, eb->pm_block, nullptr, false, false, {}, {}, {}, {} });
                walk_cfg(eb->body);
                smem_dirty.insert(cfg_scopes.back().brk_d.begin(), cfg_scopes.back().brk_d.end());
                smem_xread.insert(cfg_scopes.back().brk_x.begin(), cfg_scopes.back().brk_x.end());
                if (cfg_scopes.back().var_exit) div_depth--;
                if (cfg_scopes.back().wg_exit) wg_div_depth--;
                cfg_scopes.pop_back();
                return;
            }
            if (auto b = Is<Block>(n)) {
                auto saved_gv = gidx_lt_vars;
                auto saved_gc = gidx_lt_consts;
                for (auto st : b->stmts) walk_cfg(st);
                if (b->tail) walk_cfg(b->tail);
                gidx_lt_vars = std::move(saved_gv);
                gidx_lt_consts = std::move(saved_gc);
                return;
            }
            if (auto me = Is<MatchExpr>(n); me && !me->lowered) {
                walk_cfg(me->scrutinee);
                int added = 0, wadded = 0;
                bool vsc = is_varying(me->scrutinee);
                bool wsc = !vsc && is_wg_varying(me->scrutinee);
                if (vsc) { div_depth++; added++; }
                if (wsc) { wg_div_depth++; wadded++; }
                auto smem_before = smem_dirty;
                auto xread_before = smem_xread;
                set<VarDef *> smem_join, xread_join;
                bool any_div = vsc || wsc;
                for (auto &arm : me->arms) {
                    if (!any_div) {
                        smem_dirty = smem_before;
                        smem_xread = xread_before;
                    }
                    if (arm.guard) {
                        walk_cfg(arm.guard);
                        if (is_varying(arm.guard)) { div_depth++; added++; any_div = true; }
                        else if (is_wg_varying(arm.guard)) { wg_div_depth++; wadded++; any_div = true; }
                    }
                    if (arm.body) walk_cfg(arm.body);
                    smem_join.insert(smem_dirty.begin(), smem_dirty.end());
                    xread_join.insert(smem_xread.begin(), smem_xread.end());
                }
                smem_dirty = std::move(smem_join);
                smem_xread = std::move(xread_join);
                div_depth -= added;
                wg_div_depth -= wadded;
                return;
            }
            if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) { walk_cfg(ie->lowered); return; }
                walk_cfg(ie->cond);
                bool vcond = is_varying(ie->cond);
                bool wcond = !vcond && is_wg_varying(ie->cond);
                bool t0 = is_tid0_cond(ie->cond);
                auto smem_before = smem_dirty;
                auto xread_before = smem_xread;
                auto saved_gvars = gidx_lt_vars;
                auto saved_gconsts = gidx_lt_consts;
                collect_gidx_lt(ie->cond, gidx_lt_vars, gidx_lt_consts);
                if (vcond) div_depth++;
                if (wcond) wg_div_depth++;
                if (t0) tid0_depth++;
                walk_cfg(ie->thenb);
                if (t0) tid0_depth--;
                gidx_lt_vars = std::move(saved_gvars);
                gidx_lt_consts = std::move(saved_gconsts);
                auto smem_then = smem_dirty;
                auto xread_then = smem_xread;
                // Only uniform branches are mutually exclusive across the workgroup;
                // divergent branches run concurrently so `elseb` sees `thenb`'s SMEM effects.
                if (!vcond && !wcond) {
                    smem_dirty = smem_before;
                    smem_xread = xread_before;
                }
                if (ie->elseb) walk_cfg(ie->elseb);
                else if (block_ends_in_return(ie->thenb)) {
                    // `if (gid_x() >= w || ...) { return; }` guarantees `gid_x < w` for subsequent statements.
                    collect_gidx_ge_neg(ie->cond, gidx_lt_vars, gidx_lt_consts);
                }
                smem_dirty.insert(smem_then.begin(), smem_then.end());
                smem_xread.insert(xread_then.begin(), xread_then.end());
                if (wcond) wg_div_depth--;
                if (vcond) div_depth--;
                return;
            }
            if (auto w = Is<While>(n)) {
                walk_cfg(w->cond);
                // Static LBE spin-wait ban: reject atomic-conditioned spin loops (Apple Silicon / Intel / WebGPU deadlock).
                if (is_atomic_tainted(w->cond) || (cond_is_loop_invariant(w) && subtree_has_atomic_break(w->body))) {
                    Error(w->line, cat("#gpu::kernel `", fn->sf->qname,
                                       "`: unbounded GPU spin-wait loop conditioned on atomic op is forbidden (LBE forward-progress deadlock on Apple Silicon/Intel/WebGPU)"));
                    return;
                }
                bool vc = is_varying(w->cond) || var_exit_loops.count(w) > 0;
                bool wc = !vc && (is_wg_varying(w->cond) || wg_exit_loops.count(w) > 0);
                if (vc) div_depth++;
                if (wc) wg_div_depth++;
                if (subtree_has_barrier(w->body) && subtree_has_varying_loop_exit(w->body, div_depth)) {
                    Error(w->line, cat("#gpu::kernel `", fn->sf->qname,
                                       "`: loop containing workgroup_barrier() cannot have thread-varying break/continue/return"));
                    if (wc) wg_div_depth--;
                    if (vc) div_depth--;
                    return;
                }
                bool saved_lj = saw_varying_loop_jump;
                bool saved_wlj = saw_wg_loop_jump;
                auto sd0 = smem_dirty, sx0 = smem_xread;
                cfg_scopes.push_back({ true, false, w, false, false, {}, {}, {}, {} });
                walk_cfg(w->body);
                smem_dirty.insert(cfg_scopes.back().cnt_d.begin(), cfg_scopes.back().cnt_d.end());
                smem_xread.insert(cfg_scopes.back().cnt_x.begin(), cfg_scopes.back().cnt_x.end());
                if (!bad && (smem_dirty != sd0 || smem_xread != sx0)) {
                    walk_cfg(w->cond);
                    walk_cfg(w->body);
                }
                // Account for 0-iteration bypass and any `break` paths skipping a post-break barrier.
                smem_dirty.insert(sd0.begin(), sd0.end());
                smem_xread.insert(sx0.begin(), sx0.end());
                smem_dirty.insert(cfg_scopes.back().brk_d.begin(), cfg_scopes.back().brk_d.end());
                smem_xread.insert(cfg_scopes.back().brk_x.begin(), cfg_scopes.back().brk_x.end());
                cfg_scopes.pop_back();
                saw_varying_loop_jump = saved_lj;
                saw_wg_loop_jump = saved_wlj;
                if (wc) wg_div_depth--;
                if (vc) div_depth--;
                return;
            }
            if (auto lp = Is<LoopExpr>(n)) {
                if (subtree_has_atomic_break(lp->body)) {
                    Error(lp->line, cat("#gpu::kernel `", fn->sf->qname,
                                        "`: unbounded GPU `loop {}` spin-wait conditioned on atomic op is forbidden (LBE forward-progress deadlock on Apple Silicon/Intel/WebGPU)"));
                    return;
                }
                bool vc = var_exit_loops.count(lp) > 0;
                bool wc = !vc && wg_exit_loops.count(lp) > 0;
                if (vc) div_depth++;
                if (wc) wg_div_depth++;
                if (subtree_has_barrier(lp->body) && subtree_has_varying_loop_exit(lp->body, div_depth)) {
                    Error(lp->line, cat("#gpu::kernel `", fn->sf->qname,
                                        "`: loop containing workgroup_barrier() cannot have thread-varying break/continue/return"));
                    if (wc) wg_div_depth--;
                    if (vc) div_depth--;
                    return;
                }
                bool saved_lj = saw_varying_loop_jump;
                bool saved_wlj = saw_wg_loop_jump;
                auto sd0 = smem_dirty, sx0 = smem_xread;
                cfg_scopes.push_back({ true, false, lp, false, false, {}, {}, {}, {} });
                walk_cfg(lp->body);
                smem_dirty.insert(cfg_scopes.back().cnt_d.begin(), cfg_scopes.back().cnt_d.end());
                smem_xread.insert(cfg_scopes.back().cnt_x.begin(), cfg_scopes.back().cnt_x.end());
                if (!bad && (smem_dirty != sd0 || smem_xread != sx0)) {
                    walk_cfg(lp->body);
                }
                smem_dirty.insert(cfg_scopes.back().brk_d.begin(), cfg_scopes.back().brk_d.end());
                smem_xread.insert(cfg_scopes.back().brk_x.begin(), cfg_scopes.back().brk_x.end());
                cfg_scopes.pop_back();
                saw_varying_loop_jump = saved_lj;
                saw_wg_loop_jump = saved_wlj;
                if (wc) wg_div_depth--;
                if (vc) div_depth--;
                return;
            }
            if (auto fl = Is<ForLoop>(n)) {
                walk_cfg(fl->iter);
                bool vc = is_varying(fl->iter) || var_exit_loops.count(fl) > 0;
                bool wc = !vc && (is_wg_varying(fl->iter) || wg_exit_loops.count(fl) > 0);
                if (vc) div_depth++;
                if (wc) wg_div_depth++;
                if (subtree_has_barrier(fl->body) && subtree_has_varying_loop_exit(fl->body, div_depth)) {
                    Error(fl->line, cat("#gpu::kernel `", fn->sf->qname,
                                       "`: loop containing workgroup_barrier() cannot have thread-varying break/continue/return"));
                    if (wc) wg_div_depth--;
                    if (vc) div_depth--;
                    return;
                }
                bool saved_lj = saw_varying_loop_jump;
                bool saved_wlj = saw_wg_loop_jump;
                auto sd0 = smem_dirty, sx0 = smem_xread;
                cfg_scopes.push_back({ true, false, fl, false, false, {}, {}, {}, {} });
                walk_cfg(fl->body);
                smem_dirty.insert(cfg_scopes.back().cnt_d.begin(), cfg_scopes.back().cnt_d.end());
                smem_xread.insert(cfg_scopes.back().cnt_x.begin(), cfg_scopes.back().cnt_x.end());
                if (!bad && (smem_dirty != sd0 || smem_xread != sx0)) walk_cfg(fl->body);
                smem_dirty.insert(sd0.begin(), sd0.end());
                smem_xread.insert(sx0.begin(), sx0.end());
                smem_dirty.insert(cfg_scopes.back().brk_d.begin(), cfg_scopes.back().brk_d.end());
                smem_xread.insert(cfg_scopes.back().brk_x.begin(), cfg_scopes.back().brk_x.end());
                cfg_scopes.pop_back();
                saw_varying_loop_jump = saved_lj;
                saw_wg_loop_jump = saved_wlj;
                if (wc) wg_div_depth--;
                if (vc) div_depth--;
                return;
            }
            if (auto r = Is<Return>(n)) {
                for (auto rv : r->vals) walk_cfg(rv);
                if (div_depth > 0 || saw_varying_loop_jump) saw_varying_return = true;
                if (wg_div_depth > 0 || saw_wg_loop_jump) saw_wg_return = true;
                return;
            }
            if (auto br = Is<Break>(n)) {
                if (br->val) walk_cfg(br->val);
                for (int si = (int)cfg_scopes.size() - 1; si >= 0; si--) {
                    if (br->pm_exit ? !cfg_scopes[si].pm_block : cfg_scopes[si].pm_block) continue;
                    cfg_scopes[si].brk_d.insert(smem_dirty.begin(), smem_dirty.end());
                    cfg_scopes[si].brk_x.insert(smem_xread.begin(), smem_xread.end());
                    if (cfg_scopes[si].is_loop) {
                        if (div_depth > 0) saw_varying_loop_jump = true;
                        if (wg_div_depth > 0) saw_wg_loop_jump = true;
                    } else {
                        if (div_depth > 0 && !cfg_scopes[si].var_exit) {
                            cfg_scopes[si].var_exit = true;
                            div_depth++;
                        }
                        if (wg_div_depth > 0 && !cfg_scopes[si].wg_exit) {
                            cfg_scopes[si].wg_exit = true;
                            wg_div_depth++;
                        }
                    }
                    break;
                }
                return;
            }
            if (Is<Continue>(n)) {
                if (div_depth > 0) saw_varying_loop_jump = true;
                if (wg_div_depth > 0) saw_wg_loop_jump = true;
                for (int si = (int)cfg_scopes.size() - 1; si >= 0; si--) {
                    if (!cfg_scopes[si].is_loop) continue;
                    cfg_scopes[si].cnt_d.insert(smem_dirty.begin(), smem_dirty.end());
                    cfg_scopes[si].cnt_x.insert(smem_xread.begin(), smem_xread.end());
                    break;
                }
                return;
            }
            if (auto a = Is<Assign>(n)) {
                walk_cfg(a->rhs);
                check_store_lval(a->lval, a->line);
                return;
            }
            if (auto inc = Is<IncDec>(n)) {
                check_store_lval(inc->lval, inc->line);
                return;
            }
            if (auto ix = Is<Index>(n)) {
                // Check for cross-thread SharedTile RAW read without an intervening workgroup_barrier(),
                // and record cross-thread read to catch subsequent WAR overwrites without a barrier.
                auto obj = ix->obj;
                if (auto d = Is<Dot>(obj)) obj = d->obj;
                if (auto id = Is<Ident>(obj); id && id->vdef && smem_vars.count(id->vdef)) {
                    if (classify_idx(ix->idx) != IK_TID_X) {
                        if (smem_dirty.count(id->vdef)) {
                            Error(ix->line, cat("#gpu::kernel `", fn->sf->qname,
                                                "`: reading SharedTile `", id->vdef->name,
                                                "` at a cross-thread index requires an intervening workgroup_barrier()"));
                            return;
                        }
                        smem_xread.insert(id->vdef);
                    }
                }
                walk_cfg(ix->idx);
                return;
            }
            RunChildren(n, walk_cfg);
        };
        walk_cfg(fn->body);
        if (bad) return;

        // 4. Verify no written output buffer (or written SoA column) is read at a non-self index (prevents RAW/WAR races).
        int r_tid0 = 0;
        set<VarDef *> r_gvars;
        vector<int64_t> r_gconsts;
        auto check_param_read = [&](VarDef *base, int col, Node *idx, Line ln) {
            if (!base || !param_set.count(base)) return;
            if (atomic_params.count(base)) {
                Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                              "`: buffer `", base->name,
                              "` uses GPU atomics; read it via `gpu::atomic_load_u64` / atomic intrinsics"));
                return;
            }
            for (auto &[wk, wkind] : written_param_kind) {
                if (wk.first != base) continue;
                bool overlaps = (wk.second == col) || (wk.second == -1) || (col == -1);
                if (!overlaps) continue;
                auto rk = classify_idx(idx);
                bool ok_read = (wkind != IK_ATOMIC_SLOT) && (rk == wkind) &&
                               (wkind != IK_BID_X || r_tid0 > 0);
                if (ok_read && wkind == IK_GID_2D) {
                    VarDef *mv = nullptr; int64_t mc = 0;
                    extract_gid2d_mult(idx, mv, mc);
                    auto wit = written_gid2d_mult.find(wk);
                    bool guarded = (mv && r_gvars.count(mv) > 0);
                    if (!guarded && mc > 0) {
                        for (auto c : r_gconsts) if (c <= mc) { guarded = true; break; }
                    }
                    if (wit == written_gid2d_mult.end() || wit->second != make_pair(mv, mc) || !guarded)
                        ok_read = false;
                }
                if (!ok_read) {
                    Error(ln, cat("#gpu::kernel `", fn->sf->qname,
                                  "`: output buffer `", base->name,
                                  "` is written by the kernel and may only be read at the thread's own index"));
                    return;
                }
            }
        };
        function<void(Node *)> check_reads = [&](Node *n) {
            if (!n || bad) return;
            if (auto b = Is<Block>(n)) {
                auto sgv = r_gvars;
                auto sgc = r_gconsts;
                for (auto st : b->stmts) check_reads(st);
                if (b->tail) check_reads(b->tail);
                r_gvars = std::move(sgv);
                r_gconsts = std::move(sgc);
                return;
            }
            if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) { check_reads(ie->lowered); return; }
                check_reads(ie->cond);
                bool t0 = is_tid0_cond(ie->cond);
                auto sgv = r_gvars;
                auto sgc = r_gconsts;
                collect_gidx_lt(ie->cond, r_gvars, r_gconsts);
                if (t0) r_tid0++;
                check_reads(ie->thenb);
                if (t0) r_tid0--;
                r_gvars = std::move(sgv);
                r_gconsts = std::move(sgc);
                if (ie->elseb) check_reads(ie->elseb);
                else if (block_ends_in_return(ie->thenb)) {
                    collect_gidx_ge_neg(ie->cond, r_gvars, r_gconsts);
                }
                return;
            }
            if (auto a = Is<Assign>(n)) {
                Node *lv = a->lval;
                if (auto d = Is<Dot>(lv)) lv = d->obj;
                if (auto ix = Is<Index>(lv)) check_reads(ix->idx);
                check_reads(a->rhs);
                return;
            }
            if (auto inc = Is<IncDec>(n)) {
                Node *lv = inc->lval;
                if (auto d = Is<Dot>(lv)) lv = d->obj;
                if (auto ix = Is<Index>(lv)) check_reads(ix->idx);
                return;
            }
            if (auto d = Is<Dot>(n); d && d->IsField() && Is<Index>(d->obj)) {
                VarDef *base = nullptr; int col = -1; Node *idx = nullptr; bool is_smem = false;
                if (extract_mem_target(d, base, col, idx, is_smem) && !is_smem) {
                    check_param_read(base, col, idx, d->line);
                    check_reads(idx);
                    return;
                }
            }
            if (auto ix = Is<Index>(n)) {
                VarDef *base = nullptr; int col = -1; Node *idx = nullptr; bool is_smem = false;
                if (extract_mem_target(ix, base, col, idx, is_smem) && !is_smem) {
                    check_param_read(base, col, idx, ix->line);
                }
            }
            RunChildren(n, check_reads);
        };
        check_reads(fn->body);
        if (!bad && !uses_barrier && !uses_warp && !uses_wg_geom && total_smem == 0 && atomic_params.empty()) {
            ast.gpu_pure_elem.insert(fn);
        }
    }

    // The par for chunk functions, simd for loops, and #gpu::kernel bodies.
    void Run() {
        for (auto fn : ast.fnspecs) {
            if (!fn->body) continue;
            if (Ast::IsGpuKernel(fn->sf)) {
                JudgeGpuKernel(fn);
                continue;
            }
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
