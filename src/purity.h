// Goose compiler — purity (docs/design/contracts_smt_comptime.md 3, "pure fn").
//
// A function is pure when its result depends on its arguments alone and running it changes
// nothing a caller can see. The checked rule set, on the specialized bodies before the
// optimizer, is the smallest that makes that sound:
//
// * It stores only to variables it declares itself (a parameter passed by value included),
//   never through a reference or slice, and never to a global or to a variable of an
//   enclosing function. Growing and shrinking its own arrays is a store to them.
// * It reads no `var` global: a mutable global is an input the arguments do not name.
// * It calls only what is pure: a `pure fn`, a function this pass finds pure, an `extern fn`
//   declared `pure`, and of the runtime only what neither does I/O nor depends on the machine
//   (print, exit, hardware_threads, threads and queues are out; assert and abort stay in: a
//   crash is not a value).
//
// A function that is not declared `pure` gets the same verdict by inference: every body is
// scanned once for its own impure operation and its callees, and impurity then spreads to the
// callers until nothing changes, so recursion needs no special case. `pure fn` is the promise
// the compiler checks (an error naming the first impure operation), and the verdict of the
// others is what contract clauses, the Z3 tier and `#run` ask (src/z3prove.h, src/comptime.h).
#pragma once

namespace goose {

struct Purity {
    Ast &ast;
    explicit Purity(Ast &_ast) : ast(_ast) {}

    // Why a specialization is not pure: the operation, where it is, and the callee it was
    // inherited from, if it is not the body's own.
    struct Why {
        Line at;
        string what;
        FnSpec *via = nullptr;
    };
    unordered_map<FnSpec *, Why> impure;
    unordered_map<FnSpec *, vector<pair<FnSpec *, Line>>> callers;
    int npure = 0, ndeclared = 0, nbodies = 0;
    bool done = false;
    // A `#run` program may call the compiler's own table and output hooks (comptime.h).
    bool comptimeok = false;

    // Only specializations this pass judged: one the optimizer made later is not known pure.
    unordered_set<FnSpec *> pures;
    bool IsPure(FnSpec *sp) const { return pures.count(sp) > 0; }

    static bool Inside(FnSpec *fn, VarDef *v) {
        if (v->isglobal) return false;
        for (auto s = v->ownerspec; s; s = s->lexparent)
            if (s == fn) return true;
        return false;
    }

    // The variable a place is rooted at (x, x.f, x[i], &x), or null.
    static VarDef *RootOf(Node *n) {
        for (;;) {
            if (auto id = Is<Ident>(n)) return id->vdef;
            if (auto d = Is<Dot>(n)) { n = d->obj; continue; }
            if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
            if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
            return nullptr;
        }
    }

    string Where(Line l) const {
        auto &path = ast.sources[l.fileidx].first;
        auto slash = path.find_last_of("/\\");
        return cat(slash == string::npos ? path : path.substr(slash + 1), ":", l.line);
    }

    // What a store to the place `lv` in `fn` is, when it is not to a variable of its own;
    // `rebind`: `r .= x`, which moves the reference variable r and writes nothing through it.
    string StoreWhy(FnSpec *fn, Node *lv, bool rebind = false) {
        for (auto cur = lv; cur; ) {
            if (auto d = Is<Dot>(cur)) {
                auto k = d->obj && d->obj->exprtype ? d->obj->exprtype->kind : TY_INT;
                if (k == TY_REF || k == TY_SLICE) return "writes through a reference or slice";
                cur = d->obj;
                continue;
            }
            if (auto ix = Is<Index>(cur)) {
                auto k = ix->obj && ix->obj->exprtype ? ix->obj->exprtype->kind : TY_INT;
                if (k == TY_REF || k == TY_SLICE) return "writes through a reference or slice";
                cur = ix->obj;
                continue;
            }
            if (auto u = Is<Unary>(cur); u && u->op == T_BITAND) { cur = u->child; continue; }
            break;
        }
        auto v = RootOf(lv);
        if (!v) return "stores to a place it cannot show is its own";
        if (v->isglobal) return cat("writes the global ", v->name);
        if (!Inside(fn, v)) return cat("writes ", v->name, ", a variable of the enclosing function");
        auto k = v->type ? v->type->kind : TY_INT;
        if (!rebind && (k == TY_REF || k == TY_SLICE)) return cat("writes through ", v->name, ", a reference or slice");
        return "";
    }

    // The builtins that do I/O, start threads or ask the machine; the writing ones are stores
    // to their receiver (CallWhy), and the rest read nothing outside their arguments.
    static bool BuiltinOk(int b) {
        switch (b) {
            case B_PRINT: case B_EXIT: case B_HARDWARE_THREADS: case B_THREAD_SPAWN:
            case B_THREAD_SPAWN_CONTAINED: case B_THREAD_WAIT: case B_QPUT: case B_QGET:
            case B_QPOLL: case B_QLIMIT: case B_MPUT: case B_MPUT_ALL: case B_MGET:
            case B_MPOLL: case B_CT_BAKE:
                return false;
            default:
                return true;
        }
    }

    void Scan(FnSpec *fn, Node *n, Why &w) {
        if (!n || !w.what.empty()) return;
        // A contract check is an assumption about the body, not part of what it does.
        if (auto i = Is<IfExpr>(n); i && i->contract) return;
        auto bad = [&](const string &what) { w = { n->line, what, nullptr }; };
        if (auto as = Is<Assign>(n)) {
            if (auto s = StoreWhy(fn, as->lval, as->op == T_DOTASSIGN); !s.empty()) { bad(s); return; }
        } else if (auto inc = Is<IncDec>(n)) {
            if (auto s = StoreWhy(fn, inc->lval); !s.empty()) { bad(s); return; }
        } else if (auto id = Is<Ident>(n)) {
            if (id->vdef && id->vdef->isglobal && id->vdef->isvar) {
                bad(cat("reads the global var ", id->vdef->name));
                return;
            }
        } else if (auto c = Is<Call>(n)) {
            if (auto s = CallWhy(fn, c); !s.empty()) { bad(s); return; }
        }
        RunChildren(n, [&](Node *ch) { Scan(fn, ch, w); });
    }

    // Records the call's callees as edges and says what makes the call itself impure.
    string CallWhy(FnSpec *fn, Call *c) {
        auto edge = [&](FnSpec *s) { callers[s].push_back({ fn, c->line }); };
        if (c->builtin >= 0) {
            auto &d = BuiltinByKind(c->builtin);
            if (!BuiltinOk(c->builtin)) return cat("calls ", d.name, ", which does I/O or asks the machine");
            // The receiver of a.f(b) is the callee's object; of f(a, b), the first argument.
            auto dot = Is<Dot>(c->callee);
            auto first = dot ? dot->obj : c->args.empty() ? nullptr : c->args[0];
            if (first && ((d.flags & BF_WRITE) || c->builtin == B_TAKE || c->builtin == B_REPLACE ||
                          c->builtin == B_RESUME))
                if (auto s = StoreWhy(fn, first); !s.empty()) return s;
            if (d.flags & BF_OUTARG) {
                auto k = dot ? 0 : 1;
                if ((int)c->args.size() > k)
                    if (auto s = StoreWhy(fn, c->args[k]); !s.empty()) return s;
            }
            if (c->builtin == B_RESUME && c->spec) edge(c->spec);
            for (auto &fs : c->fmtspecs) edge(fs.second);
            return "";
        }
        auto n = 0;
        if (c->spec) { edge(c->spec); n++; }
        for (auto s : c->dispatch) { edge(s); n++; }
        // A call of a function value runs the body checked at the call (RunChildren walks it).
        if (!n && !c->fvbody) return "calls a function it cannot see";
        return "";
    }

    string Describe(FnSpec *sp) const {
        auto &w = impure.at(sp);
        if (!w.via) return cat(w.what, " (", Where(w.at), ")");
        return cat("calls ", w.via->sf->name, " (", Where(w.at), "), which ", Describe(w.via));
    }

    // The compiler's own hooks a #run's generator may call (comptime.goose): the declaration
    // table it reads, the text it emits, the failure it names. Not files, not the clock.
    static bool CtHook(SFunction *sf) {
        return sf->cname == "gs_ct_emit" || sf->cname == "gs_ct_decls" || sf->cname == "gs_ct_table" ||
               sf->cname == "gs_ct_fail";
    }

    // The verdicts, to a fixpoint; then the errors: a `pure fn` that is not, and a contract
    // clause that calls what is not.
    void Run() {
        if (done) return;
        done = true;
        vector<FnSpec *> work;
        for (auto sp : ast.fnspecs) {
            if (sp->isfunval) continue;
            if (!sp->body) {
                // An extern's body is C's: pure only where its declaration says so.
                auto ok = sp->sf->isextern && (sp->sf->ispure || (comptimeok && CtHook(sp->sf)));
                if (!ok) {
                    impure[sp] = { sp->sf->line, sp->sf->isextern ? cat("is the extern fn ", sp->sf->name,
                                   ", not declared pure") : "has no body", nullptr };
                    work.push_back(sp);
                }
                continue;
            }
            nbodies++;
            Why w;
            Scan(sp, sp->body, w);
            if (!w.what.empty()) { impure[sp] = w; work.push_back(sp); }
        }
        while (!work.empty()) {
            auto s = work.back();
            work.pop_back();
            auto it = callers.find(s);
            if (it == callers.end()) continue;
            for (auto &[caller, at] : it->second)
                if (!impure.count(caller)) {
                    impure[caller] = { at, "", s };
                    work.push_back(caller);
                }
        }
        for (auto sp : ast.fnspecs)
            if (!sp->isfunval && !impure.count(sp)) {
                if (sp->body) npure++;
                pures.insert(sp);
                ndeclared += sp->body && sp->sf->ispure;
            }
        Judge();
    }

    void Error(Line at, const string &msg) {
        Diagnostic d;
        d.where = LocOf(at);
        d.message = msg;
        ast.Report(d);
    }

    void Judge() {
        set<SFunction *> told;
        for (auto sp : ast.fnspecs) {
            if (!sp->body || sp->isfunval || !impure.count(sp)) continue;
            if (sp->sf->ispure && told.insert(sp->sf).second)
                Error(impure[sp].at, cat("pure fn ", sp->sf->name, " is not pure: ", Describe(sp)));
        }
        // A clause is an assumption about the program, not part of it: what it calls must
        // have no effect, or running with contracts off (or proving them) changes the program.
        for (auto sp : ast.fnspecs) {
            if (!sp->body || sp->isfunval) continue;
            function<void(Node *)> walk = [&](Node *n) {
                if (!n) return;
                if (auto i = Is<IfExpr>(n); i && i->contract) { Clause(i->cond); return; }
                RunChildren(n, walk);
            };
            walk(sp->body);
        }
    }

    void Clause(Node *n) {
        if (!n) return;
        if (Is<Assign>(n) || Is<IncDec>(n)) {
            Error(n->line, "a contract clause cannot mutate state");
            return;
        }
        if (auto c = Is<Call>(n)) {
            if (c->builtin >= 0) {
                // Reads only: a clause that grows an array or takes from a place changes what it checks.
                auto &d = BuiltinByKind(c->builtin);
                if ((d.flags & (BF_WRITE | BF_OUTARG)) || !BuiltinOk(c->builtin) || c->builtin == B_TAKE ||
                    c->builtin == B_REPLACE || c->builtin == B_RESUME) {
                    Error(c->line, cat("a contract clause calls ", d.name, ", which is not a read"));
                    return;
                }
            }
            auto one = [&](FnSpec *s) {
                if (impure.count(s))
                    Error(c->line, cat("a contract clause calls ", s->sf->name, ", which is not pure: ", Describe(s)));
            };
            if (c->spec && c->builtin < 0) one(c->spec);
            for (auto s : c->dispatch) one(s);
            for (auto &fs : c->fmtspecs) one(fs.second);
            if (c->builtin < 0 && !c->spec && c->dispatch.empty() && !c->fvbody) {
                Error(c->line, "a contract clause calls a function it cannot see");
                return;
            }
        }
        RunChildren(n, [&](Node *ch) { Clause(ch); });
    }
};

}  // namespace goose
