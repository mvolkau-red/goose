#pragma once

// Contracts, Z3 tier (docs/design/contracts_smt_comptime.md §1.2, step C2a).
//
// The parser lowers every `requires` / `ensures` clause to a check, an IfExpr tagged
// `contract` (1 requires, 2 ensures): `if Q {} else { abort(...) }`. After the optimizer and
// BCE, this pass walks each live specialization's body symbolically and asks Z3 whether the
// path condition at a check implies its clause. A proven check's condition becomes `true`,
// which the C compiler drops; every other check stays, so an unproven clause is still
// checked at run time.
//
// The model is deliberately small and always sound:
//  - integers are bitvectors of their storage width (Goose arithmetic wraps; a signed
//    overflow that aborts in a debug build aborts before any later check, so proving under
//    wraparound is sound for both builds), bools are bools;
//  - `.len` of a variable is an unknown in 0..2^48 (BCE's axiom), forgotten at any call;
//  - whatever is not modeled (fields, elements, floats, calls' results) is a fresh unknown;
//  - an `if` forks and merges; a loop's body runs once on a state where everything it
//    writes is unknown, and that is forgotten again after it; a call forgets globals;
//  - a check is assumed to hold after it (the program aborts otherwise).
// Z3 runs with a resource limit (rlimit), not a timeout: the same input gives the same
// answer on every machine, and an exhausted limit is "unknown", which keeps the check.

#ifdef GOOSE_Z3
#include <z3.h>

namespace goose {

struct ContractProver {
    Ast &ast;
    Z3_context c;
    unsigned rlimit;
    bool report;
    FILE *out;
    int total = 0, proven = 0, refuted = 0, unknown = 0, vacuous = 0;
    // Per clause line: copies proved for any values, copies proved unreachable, copies proved
    // where reachable. One unreachable copy is a branch folding made dead, not a weak clause.
    map<pair<int, int>, array<int, 3>> vacuity;
    // Per clause line (file, line): (copies proved, copies kept), for --contracts-test.
    map<pair<int, int>, pair<int, int>> lineout;

    // The symbolic state of the path being walked.
    struct State {
        map<VarDef *, Z3_ast> vals;   // known values of scalar variables
        map<VarDef *, Z3_ast> lens;   // known lengths of array variables
        map<VarDef *, VarDef *> alias; // `let r .= x` / `.= &x`: r reads x
        vector<Z3_ast> pc;            // the path condition, as conjuncts
    };
    State st;

    ContractProver(Ast &_ast, unsigned _rlimit, bool _report, FILE *_out)
        : ast(_ast), rlimit(_rlimit), report(_report), out(_out) {
        auto cfg = Z3_mk_config();
        c = Z3_mk_context(cfg);   // terms live as long as the context
        Z3_del_config(cfg);
    }
    ~ContractProver() { Z3_del_context(c); }

    // Work per specialization is bounded: past it the walk stops, and the checks it has not
    // reached are kept (those it proved stay proved: each was proved on a real path).
    static constexpr long BUDGET = 200000;
    long steps = 0;
    struct OutOfBudget {};
    void Step() { if (++steps > BUDGET) throw OutOfBudget {}; }
    int overbudget = 0;

    // V2 (design note 1.6): a mutant is the body with one operator flipped or one integer
    // literal moved by one. It is killed when a check that held on the body fails on it.
    // While `dry` is set, verdicts only collect the refuted checks and change nothing.
    set<IfExpr *> *dry = nullptr;
    bool allbounds = false;   // --z3-bounds: judge kept bounds checks in every body
    struct Mutant { int file, line; string what; bool killed; };
    vector<Mutant> mutants;

    set<IfExpr *> DryRun(Node *body) {
        set<IfExpr *> refuted;
        dry = &refuted;
        st = State {};
        steps = 0;
        try { Exec(body); } catch (OutOfBudget &) {}
        dry = nullptr;
        return refuted;
    }

    static TType Flip(TType op) {
        switch (op) {
            case T_LT: return T_LTEQ;   case T_LTEQ: return T_LT;
            case T_GT: return T_GTEQ;   case T_GTEQ: return T_GT;
            case T_EQ: return T_NEQ;    case T_NEQ: return T_EQ;
            case T_PLUS: return T_MINUS; case T_MINUS: return T_PLUS;
            case T_ANDAND: return T_OROR; case T_OROR: return T_ANDAND;
            default: return op;
        }
    }

    // Mutants of the specializations whose own function has clauses (at -O0 each is its own
    // body); sites inside the clauses' checks are not mutated.
    void Mutate() {
        for (auto sp : ast.fnspecs) {
            if (!sp->live || !sp->body || !sp->sf || (sp->sf->requires_.empty() && sp->sf->ensures_.empty()))
                continue;
            vector<Node *> sites;
            function<void(Node *)> walk = [&](Node *x) {
                if (!x) return;
                if (auto i = Is<IfExpr>(x); i && i->contract) return;
                if (auto b = Is<Binary>(x); b && Flip(b->op) != b->op) sites.push_back(x);
                if (Is<IntLit>(x)) sites.push_back(x);
                x->Children(walk);
            };
            walk(sp->body);
            // Vx's rule (research_vx.md): each clause must be shown to fail on its own, so every
            // ensures and invariant of the body counts the mutants that make it fail.
            function<void(Node *)> clauses = [&](Node *x) {
                if (!x) return;
                if (auto i = Is<IfExpr>(x); i && (i->contract == 2 || i->contract == 3)) {
                    auto &l = i->Origin()->line;
                    breaks.try_emplace({ l.fileidx, l.line }, 0);
                }
                x->Children(clauses);
            };
            clauses(sp->body);
            auto base = DryRun(sp->body);
            for (auto s : sites) {
                string what;
                auto b = Is<Binary>(s);
                auto lit = Is<IntLit>(s);
                auto old = b ? b->op : T_PLUS;
                auto oldval = lit ? lit->val : 0;
                if (b) {
                    b->op = Flip(old);
                    what = cat(TName(old), " to ", TName(b->op));
                } else {
                    lit->val = oldval + 1;
                    what = cat(to_string(oldval), " to ", to_string(oldval + 1));
                }
                auto got = DryRun(sp->body);
                if (b) b->op = old; else lit->val = oldval;
                auto killed = false;
                set<int> by;   // the clause lines that failed on this mutant and held on the body
                for (auto r : got)
                    if (!base.count(r)) {
                        killed = true;
                        auto &cl = r->Origin()->line;
                        by.insert(cl.line);
                        if (auto it = breaks.find({ cl.fileidx, cl.line }); it != breaks.end()) it->second++;
                    }
                auto &l = s->Origin()->line;
                mutants.push_back({ l.fileidx, l.line, what, killed });
                if (report) {
                    auto file = l.fileidx < (int)ast.sources.size() ? ast.sources[l.fileidx].first.c_str() : "?";
                    string lines;
                    for (auto n : by) lines += cat(lines.empty() ? " by line " : ", ", n);
                    fprintf(out, "mutant %s:%d: %s %s%s\n", file, l.line, what.c_str(),
                            killed ? "killed" : "survived", lines.c_str());
                }
            }
        }
        for (auto &[where, n] : breaks)
            if (n == 0 && report) {
                auto file = where.first < (int)ast.sources.size() ? ast.sources[where.first].first.c_str() : "?";
                fprintf(out, "clause %s:%d: no mutant breaks it\n", file, where.second);
            }
    }
    // Per ensures/invariant line: how many mutants make it fail (0: not shown to do anything).
    map<pair<int, int>, int> breaks;
    int Unbroken() const { auto n = 0; for (auto &b : breaks) n += b.second == 0; return n; }

    void Run() {
        for (auto sp : ast.fnspecs) {
            if (!sp->live || !sp->body || !HasContract(sp->body, allbounds)) continue;
            st = State {};
            steps = 0;
            try {
                Exec(sp->body);
            } catch (OutOfBudget &) {
                overbudget++;
            }
        }
    }

    // Only bodies with a contract check (their own, or an inlined callee's) or a bounds check
    // BCE kept are walked.
    // Bounds checks alone get a walk only with --z3-bounds: on tlc.goose that proves 11 of 153
    // kept checks for 9x the compile time (bench/compile_cost.py), so by default only bodies
    // with contracts, whose facts make the proofs, have their kept bounds checks judged.
    static bool HasContract(Node *n, bool bounds = false) {
        auto found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (auto i = Is<IfExpr>(x); i && i->contract) { found = true; return; }
            if (auto ix = Is<Index>(x); bounds && ix && !ix->nobc && Is<Ident>(ix->obj)) { found = true; return; }
            x->Children(walk);
        };
        walk(n);
        return found;
    }

    // ---- sorts and values

    Z3_sort SortOf(TypeExpr *t) {
        if (!t) return nullptr;
        if (t->kind == TY_BOOL) return Z3_mk_bool_sort(c);
        if (IsIntT(t)) return Z3_mk_bv_sort(c, IntBits(t->intstorage));
        return nullptr;
    }
    Z3_ast Fresh(TypeExpr *t, const char *what = "v") {
        auto s = SortOf(t);
        return s ? Z3_mk_fresh_const(c, what, s) : nullptr;
    }
    bool IsBv(Z3_ast a) { return a && Z3_get_sort_kind(c, Z3_get_sort(c, a)) == Z3_BV_SORT; }
    bool IsBool(Z3_ast a) { return a && Z3_get_sort_kind(c, Z3_get_sort(c, a)) == Z3_BOOL_SORT; }
    unsigned Width(Z3_ast a) { return Z3_get_bv_sort_size(c, Z3_get_sort(c, a)); }
    bool Unsigned(Node *n) { return n->exprtype && IsIntT(n->exprtype) && IsUnsigned(n->exprtype->intstorage); }
    Z3_ast And(Z3_ast a, Z3_ast b) { Z3_ast v[2] = {a, b}; return Z3_mk_and(c, 2, v); }
    Z3_ast Or(Z3_ast a, Z3_ast b) { Z3_ast v[2] = {a, b}; return Z3_mk_or(c, 2, v); }

    // The variable a place is rooted at (x, x.f, x[i], ...), or null.
    VarDef *RootVar(Node *n) {
        for (;;) {
            if (auto id = Is<Ident>(n)) return id->vdef;
            if (auto d = Is<Dot>(n)) { n = d->obj; continue; }
            if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
            return nullptr;
        }
    }

    // The variable a reference variable stands for (`let r .= x`), else v itself.
    VarDef *Target(VarDef *v) {
        for (int i = 0; v && i < 16; i++) {
            auto it = st.alias.find(v);
            if (it == st.alias.end()) break;
            v = it->second;
        }
        return v;
    }
    static Node *StripRef(Node *n) {
        auto u = Is<Unary>(n);
        return u && u->op == T_BITAND ? u->child : n;
    }

    // A call may write any global and resize any array it reaches: forget them.
    void ForgetEffects() {
        for (auto it = st.vals.begin(); it != st.vals.end();)
            it = it->first->isglobal ? st.vals.erase(it) : std::next(it);
        st.lens.clear();
    }

    // An integer value widened (by its type's signedness) or cut to 64 bits.
    Z3_ast To64(Z3_ast a, Node *n) {
        if (!IsBv(a)) return nullptr;
        auto w = Width(a);
        if (w == 64) return a;
        if (w > 64) return Z3_mk_extract(c, 63, 0, a);
        return Unsigned(n) ? Z3_mk_zero_ext(c, 64 - w, a) : Z3_mk_sign_ext(c, 64 - w, a);
    }

    Z3_ast LenOf(VarDef *v) {
        auto it = st.lens.find(v);
        if (it != st.lens.end()) return it->second;
        auto l = Z3_mk_fresh_const(c, "len", Z3_mk_bv_sort(c, 64));
        auto lim = Z3_mk_int64(c, (int64_t)1 << 48, Z3_get_sort(c, l));
        st.pc.push_back(Z3_mk_bvule(c, l, lim));   // 0 <= len <= 2^48, unsigned
        st.lens[v] = l;
        return l;
    }

    // ---- expressions: the value, or null when it is not modeled

    Z3_ast E(Node *n) {
        if (!n) return nullptr;
        Step();
        switch (n->nkind) {
            case NK_IntLit: {
                auto s = SortOf(n->exprtype);
                return s && IsBvSort(s) ? Z3_mk_int64(c, static_cast<IntLit *>(n)->val, s) : nullptr;
            }
            case NK_BoolLit: return static_cast<BoolLit *>(n)->val ? Z3_mk_true(c) : Z3_mk_false(c);
            case NK_Ident: {
                auto v = Target(static_cast<Ident *>(n)->vdef);
                if (!v) return nullptr;
                auto it = st.vals.find(v);
                if (it != st.vals.end()) return it->second;
                auto f = Fresh(v->type, string(v->name).c_str());   // first read: any value
                if (f) st.vals[v] = f;
                return f;
            }
            case NK_Unary: {
                auto u = static_cast<Unary *>(n);
                auto a = E(u->child);
                if (!a) return nullptr;
                if (u->op == T_BITAND) return a;   // &x: x's value, read through the reference
                if (u->op == T_NOT && IsBool(a)) return Z3_mk_not(c, a);
                if (u->op == T_MINUS && IsBv(a)) return Z3_mk_bvneg(c, a);
                if (u->op == T_BITNOT && IsBv(a)) return Z3_mk_bvnot(c, a);
                return nullptr;
            }
            case NK_Binary: return Bin(static_cast<Binary *>(n));
            case NK_AsCast: {
                auto ac = static_cast<AsCast *>(n);
                auto a = E(ac->child);
                auto to = SortOf(n->exprtype);
                if (!a || !IsBv(a) || !to || !IsBvSort(to)) return nullptr;
                auto w = Width(a), tw = Z3_get_bv_sort_size(c, to);
                if (tw == w) return a;
                if (tw < w) return Z3_mk_extract(c, tw - 1, 0, a);
                return Unsigned(ac->child) ? Z3_mk_zero_ext(c, tw - w, a) : Z3_mk_sign_ext(c, tw - w, a);
            }
            case NK_Dot: {
                auto d = static_cast<Dot *>(n);
                if (d->member == B_LEN && SortOf(n->exprtype)) {
                    auto v = RootVar(d->obj);
                    if (v && Is<Ident>(d->obj)) {
                        auto l = LenOf(Target(v));
                        auto w = Z3_get_bv_sort_size(c, SortOf(n->exprtype));
                        return w == 64 ? l : Z3_mk_extract(c, w - 1, 0, l);
                    }
                }
                return Fresh(n->exprtype);
            }
            case NK_Block: {
                auto b = static_cast<Block *>(n);
                for (auto s : b->stmts) if (!Exec(s)) return nullptr;
                return b->tail ? E(b->tail) : nullptr;
            }
            case NK_Call: {
                auto call = static_cast<Call *>(n);
                for (auto a : call->args) E(a);
                // The length effect of push / pop / pop_n / clear / resize on a variable.
                VarDef *arr = nullptr;
                Z3_ast newlen = nullptr;
                auto b = call->builtin;
                if (b == B_PUSH || b == B_POP || b == B_POP_N || b == B_CLEAR || b == B_RESIZE) {
                    auto dot = Is<Dot>(call->callee);
                    auto recv = dot ? dot->obj : call->args.empty() ? nullptr : call->args[0];
                    size_t first = dot ? 0 : 1;   // the first argument after the receiver
                    auto id = recv ? Is<Ident>(StripRef(recv)) : nullptr;
                    if (id && id->vdef) {
                        arr = Target(id->vdef);
                        auto old = LenOf(arr);
                        auto one = Z3_mk_int64(c, 1, Z3_get_sort(c, old));
                        auto arg = [&]() { return call->args.size() > first ? To64(E(call->args[first]), call->args[first]) : nullptr; };
                        if (b == B_PUSH) newlen = Z3_mk_bvadd(c, old, one);
                        else if (b == B_POP) newlen = Z3_mk_bvsub(c, old, one);   // pop on empty aborts
                        else if (b == B_CLEAR) newlen = Z3_mk_int64(c, 0, Z3_get_sort(c, old));
                        else if (b == B_POP_N) { auto k = arg(); if (k) newlen = Z3_mk_bvsub(c, old, k); }
                        else { auto k = arg(); if (k) newlen = k; }
                    }
                }
                ForgetEffects();
                for (auto a : call->args)   // an argument passed by reference may be written
                    if (auto v = RootVar(a)) { st.vals.erase(v); st.lens.erase(v); }
                if (arr && newlen) st.lens[arr] = newlen;
                return Fresh(n->exprtype, "call");
            }
            // In a value position too, an inlined call's checks and an if's branches are
            // walked; the value itself is not modeled.
            case NK_InlineBlock:
                Exec(n);
                return Fresh(n->exprtype);
            case NK_IfExpr: {
                auto goes = true;
                auto v = IfValue(static_cast<IfExpr *>(n), goes);
                return v ? v : Fresh(n->exprtype);
            }
            case NK_Index: {
                auto ix = static_cast<Index *>(n);
                if (!Is<Ident>(ix->obj)) { Havoc(n); return Fresh(n->exprtype); }
                IndexCheck(ix);
                return Fresh(n->exprtype);   // element values are not modeled
            }
            default:
                Havoc(n);
                return Fresh(n->exprtype);
        }
    }
    static bool IsBvSortKind(Z3_context c, Z3_sort s) { return Z3_get_sort_kind(c, s) == Z3_BV_SORT; }
    bool IsBvSort(Z3_sort s) { return IsBvSortKind(c, s); }

    Z3_ast Bin(Binary *b) {
        if (b->op == T_ANDAND || b->op == T_OROR) {
            auto l = E(b->left), r = E(b->right);
            if (!IsBool(l) || !IsBool(r)) return nullptr;
            return b->op == T_ANDAND ? And(l, r) : Or(l, r);
        }
        return BinOp(b->op, E(b->left), E(b->right), Unsigned(b->left));
    }

    // A binary operator on values (u: the operands are unsigned).
    Z3_ast BinOp(TType op, Z3_ast l, Z3_ast r, bool u) {
        if (!l || !r) return nullptr;
        if (op == T_EQ || op == T_NEQ) {
            if (Z3_get_sort(c, l) != Z3_get_sort(c, r)) return nullptr;
            auto e = Z3_mk_eq(c, l, r);
            return op == T_EQ ? e : Z3_mk_not(c, e);
        }
        // A shift count may have any int type, and is masked to 0..width-1 (goose_spec §3).
        if ((op == T_SHL || op == T_SHR) && IsBv(l) && IsBv(r)) {
            auto w = Width(l), rw = Width(r);
            r = rw > w ? Z3_mk_extract(c, w - 1, 0, r) : rw < w ? Z3_mk_zero_ext(c, w - rw, r) : r;
            r = Z3_mk_bvand(c, r, Z3_mk_int64(c, w - 1, Z3_get_sort(c, l)));
        }
        if (!IsBv(l) || !IsBv(r) || Width(l) != Width(r)) return nullptr;
        switch (op) {
            case T_PLUS: return Z3_mk_bvadd(c, l, r);
            case T_MINUS: return Z3_mk_bvsub(c, l, r);
            case T_MUL: return Z3_mk_bvmul(c, l, r);
            case T_DIV: return u ? Z3_mk_bvudiv(c, l, r) : Z3_mk_bvsdiv(c, l, r);
            // Goose's % is Euclidean: the result is in [0, |r|), so smod by |r|
            case T_MOD: {
                if (u) return Z3_mk_bvurem(c, l, r);
                auto zero = Z3_mk_int64(c, 0, Z3_get_sort(c, r));
                auto absr = Z3_mk_ite(c, Z3_mk_bvslt(c, r, zero), Z3_mk_bvneg(c, r), r);
                return Z3_mk_bvsmod(c, l, absr);
            }
            case T_BITAND: return Z3_mk_bvand(c, l, r);
            case T_BITOR: return Z3_mk_bvor(c, l, r);
            case T_XOR: return Z3_mk_bvxor(c, l, r);
            case T_SHL: return Z3_mk_bvshl(c, l, r);
            case T_SHR: return u ? Z3_mk_bvlshr(c, l, r) : Z3_mk_bvashr(c, l, r);
            case T_LT: return u ? Z3_mk_bvult(c, l, r) : Z3_mk_bvslt(c, l, r);
            case T_LTEQ: return u ? Z3_mk_bvule(c, l, r) : Z3_mk_bvsle(c, l, r);
            case T_GT: return u ? Z3_mk_bvugt(c, l, r) : Z3_mk_bvsgt(c, l, r);
            case T_GTEQ: return u ? Z3_mk_bvuge(c, l, r) : Z3_mk_bvsge(c, l, r);
            default: return nullptr;
        }
    }

    // Forget every variable a subtree may write, and every length: the state is then
    // whatever any run of the subtree could leave.
    void Havoc(Node *n) {
        function<void(Node *)> walk = [&](Node *x) {
            if (!x) return;
            Step();
            if (auto a = Is<Assign>(x)) { if (auto v = RootVar(a->lval)) { st.vals.erase(v); st.lens.erase(v); } }
            if (auto id = Is<IncDec>(x)) { if (auto v = RootVar(id->lval)) st.vals.erase(v); }
            if (auto d = Is<VarDecl>(x)) for (auto v : d->defs) if (v) st.vals.erase(v);
            if (Is<Call>(x)) ForgetEffects();
            x->Children(walk);
        };
        walk(n);
        st.lens.clear();
    }

    // ---- statements: false when the path ends here

    bool Exec(Node *n) {
        if (!n) return true;
        Step();
        switch (n->nkind) {
            case NK_Block: {
                auto b = static_cast<Block *>(n);
                for (auto s : b->stmts) if (!Exec(s)) return false;
                if (b->tail) E(b->tail);
                return true;
            }
            case NK_VarDecl: {
                auto d = static_cast<VarDecl *>(n);
                if (d->byref && d->defs.size() == 1 && d->inits.size() == 1) {
                    auto id = Is<Ident>(StripRef(d->inits[0]));
                    if (id && id->vdef && d->defs[0]) { st.alias[d->defs[0]] = id->vdef; return true; }
                }
                // Each initializer once (evaluating one twice doubles the work per level of
                // nesting); `let a, b = f()` gives no modeled values.
                vector<Z3_ast> vals;
                for (auto init : d->inits) vals.push_back(E(init));
                for (size_t i = 0; i < d->defs.size(); i++) {
                    auto v = d->defs[i];
                    if (!v) continue;
                    auto val = d->inits.size() == d->defs.size() ? vals[i] : nullptr;
                    if (val) st.vals[v] = val; else st.vals.erase(v);
                    // an array literal's length: [a, b] or [v; n]
                    auto al = d->inits.size() == d->defs.size() ? Is<ArrayLit>(d->inits[i]) : nullptr;
                    if (al && !al->capexpr) {
                        auto n64 = al->fillcount ? To64(E(al->fillcount), al->fillcount)
                                                 : Z3_mk_int64(c, (int64_t)al->elems.size(), Z3_mk_bv_sort(c, 64));
                        if (n64) st.lens[v] = n64; else st.lens.erase(v);
                    } else {
                        st.lens.erase(v);
                    }
                }
                return true;
            }
            case NK_Assign: {
                auto a = static_cast<Assign *>(n);
                auto rhs = E(a->rhs);
                auto id = Is<Ident>(a->lval);
                auto v = RootVar(a->lval);
                if (!v) return true;
                // xs[i] = ...: the index is judged; an element write leaves xs's length alone.
                if (auto ix = Is<Index>(a->lval); ix && Is<Ident>(ix->obj) && !a->pointee) {
                    IndexCheck(ix);
                    st.vals.erase(v);
                    return true;
                }
                if (!id || a->pointee) { st.vals.erase(v); st.lens.erase(v); return true; }
                Z3_ast val = nullptr;
                if (a->op == T_ASSIGN) val = rhs;
                else if (rhs) {
                    auto cur = E(a->lval);
                    static const map<TType, TType> base = {
                        {T_PLUSEQ, T_PLUS}, {T_MINUSEQ, T_MINUS}, {T_MULEQ, T_MUL}, {T_DIVEQ, T_DIV},
                        {T_MODEQ, T_MOD}, {T_ANDEQ, T_BITAND}, {T_OREQ, T_BITOR}, {T_XOREQ, T_XOR},
                        {T_SHLEQ, T_SHL}, {T_SHREQ, T_SHR}};
                    auto bo = base.find(a->op);
                    if (cur && bo != base.end()) val = BinOp(bo->second, cur, rhs, Unsigned(a->lval));
                }
                if (val) st.vals[v] = val; else st.vals.erase(v);
                return true;
            }
            case NK_IncDec: {
                auto d = static_cast<IncDec *>(n);
                auto v = RootVar(d->lval);
                auto cur = Is<Ident>(d->lval) ? E(d->lval) : nullptr;
                if (v && cur && IsBv(cur)) {
                    auto one = Z3_mk_int64(c, 1, Z3_get_sort(c, cur));
                    st.vals[v] = d->op == T_INC ? Z3_mk_bvadd(c, cur, one) : Z3_mk_bvsub(c, cur, one);
                } else if (v) st.vals.erase(v);
                return true;
            }
            case NK_IfExpr: return If(static_cast<IfExpr *>(n));
            case NK_Return: {
                for (auto v : static_cast<Return *>(n)->vals) E(v);
                return false;
            }
            case NK_Break: case NK_Continue: return false;
            case NK_Call: {
                auto call = static_cast<Call *>(n);
                if (call->builtin == B_ABORT || call->builtin == B_EXIT) return false;
                if (call->builtin == B_ASSERT && call->args.size() == 1) {
                    auto a = E(call->args[0]);
                    if (IsBool(a)) st.pc.push_back(a);
                    return true;
                }
                E(n);
                return true;
            }
            case NK_InlineBlock: {
                // An inlined call: its checks are judged on its body, where they stand; a
                // `return` there leaves only the copy, so afterwards the state is the one
                // before it with everything the copy writes unknown.
                auto saved = st;
                Exec(static_cast<InlineBlock *>(n)->body);
                st = saved;
                Havoc(n);
                return true;
            }
            case NK_While: case NK_LoopExpr: case NK_ForLoop: return Loop(n);
            default:
                E(n);
                return true;
        }
    }

    // A loop: one pass over the body from a state where everything it writes is unknown
    // covers every iteration; afterwards that is unknown again. What the loop itself says is
    // kept: a for's counter lies in its range (bounds read once, before the loop), the index
    // of `for x, i in xs` in 0..xs.len, a while's condition holds in its body, and after a
    // while with no break its negation.
    bool Loop(Node *n) {
        auto f = Is<ForLoop>(n);
        auto w = Is<While>(n);
        Z3_ast lo = nullptr, hi = nullptr, arrlen = nullptr;
        if (f && f->vdef && f->iterkind == IK_RANGE) {
            if (auto r = Is<RangeExpr>(f->iter)) { lo = E(r->lo); hi = E(r->hi); }
        } else if (f && f->vdef && f->iterkind == IK_COUNT) {
            hi = E(f->iter);
            if (IsBv(hi)) lo = Z3_mk_int64(c, 0, Z3_get_sort(c, hi));
        } else if (f && f->idxdef) {
            if (auto id = Is<Ident>(f->iter); id && id->vdef) arrlen = LenOf(Target(id->vdef));
        }
        // The invariants: the checks the parser put first in the body.
        Block *loopbody = w ? w->body : f ? f->body : static_cast<LoopExpr *>(n)->body;
        vector<IfExpr *> invs;
        for (auto st0 : loopbody->stmts) {
            auto ie = Is<IfExpr>(st0);
            if (!ie || ie->contract != 3) break;
            invs.push_back(ie);
        }
        vector<int> entry(invs.size(), 3);
        vector<string> models(invs.size());
        if (!invs.empty()) {
            // On entry: the state before the loop, a for's counter at its first value.
            auto keep = st;
            if (f && f->vdef && lo) st.vals[f->vdef] = lo;
            for (size_t k = 0; k < invs.size(); k++) {
                auto p = E(invs[k]->cond);
                entry[k] = IsBool(p) ? Query(p, &models[k]) : 3;
            }
            st = keep;
        }
        Havoc(n);
        if (f && f->vdef) st.vals.erase(f->vdef);
        if (f && f->idxdef) st.vals.erase(f->idxdef);
        auto saved = st;
        Node *body = nullptr;
        if (w) {
            auto cond = E(w->cond);
            if (IsBool(cond)) st.pc.push_back(cond);
            body = w->body;
        } else if (auto l = Is<LoopExpr>(n)) {
            body = l->body;
        } else {
            body = f->body;
            if (IsBv(lo) && IsBv(hi) && Width(lo) == Width(hi)) {
                auto i = E(f->vdef ? MakeIdent(f->vdef) : nullptr);
                if (IsBv(i) && Width(i) == Width(lo)) {
                    auto u = IsIntT(f->vdef->type) && IsUnsigned(f->vdef->type->intstorage);
                    st.pc.push_back(u ? Z3_mk_bvule(c, lo, i) : Z3_mk_bvsle(c, lo, i));
                    st.pc.push_back(u ? Z3_mk_bvult(c, i, hi) : Z3_mk_bvslt(c, i, hi));
                }
            }
            if (arrlen) {
                auto i = E(MakeIdent(f->idxdef));
                if (IsBv(i) && Width(i) == 64) {
                    st.pc.push_back(Z3_mk_bvult(c, i, arrlen));
                    st.pc.push_back(Z3_mk_bvsge(c, i, Z3_mk_int64(c, 0, Z3_get_sort(c, i))));
                }
            }
        }
        auto counter = f && f->vdef ? E(MakeIdent(f->vdef)) : nullptr;
        auto goes = Exec(body);
        // Kept by the body: after one pass (the counter one further), each still holds.
        // A `continue` ends paths this walk does not follow back, so it is not proved then.
        vector<int> kept(invs.size(), 3);
        if (!invs.empty() && goes && !HasContinue(body)) {
            if (f && f->vdef && IsBv(counter))
                st.vals[f->vdef] = Z3_mk_bvadd(c, counter, Z3_mk_int64(c, 1, Z3_get_sort(c, counter)));
            for (size_t k = 0; k < invs.size(); k++) {
                auto p = E(invs[k]->cond);
                string m;
                kept[k] = IsBool(p) ? Query(p, &m) : 3;
                if (models[k].empty()) models[k] = m;
            }
        }
        st = saved;
        Havoc(n);
        auto nobreak = !HasBreak(body);
        if (w && nobreak) {
            auto cond = E(w->cond);
            if (IsBool(cond)) st.pc.push_back(Z3_mk_not(c, cond));
        }
        // After the loop a proved invariant still holds, a for's counter at its end. Read
        // before the verdicts: a proved check's condition becomes `true`.
        if (f && f->vdef && hi) st.vals[f->vdef] = hi;
        for (size_t k = 0; k < invs.size(); k++)
            if (entry[k] == 0 && kept[k] == 0 && nobreak) {
                auto p = E(invs[k]->cond);
                if (IsBool(p)) st.pc.push_back(p);
            }
        for (size_t k = 0; k < invs.size(); k++) {
            auto ok = entry[k] == 0 && kept[k] == 0;
            Verdict(invs[k], ok ? 0 : max(entry[k], kept[k]), models[k],
                    ok || max(entry[k], kept[k]) != 1 ? nullptr : entry[k] != 0 ? "kept (not proved on entry)" : "kept (not proved kept by the body)");
        }
        return true;
    }

    static bool HasContinue(Node *n) {
        auto found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (Is<Continue>(x)) { found = true; return; }
            x->Children(walk);
        };
        walk(n);
        return found;
    }

    // An Ident reading v, for evaluating a variable the AST binds without one (a loop's counter).
    Node *MakeIdent(VarDef *v) {
        auto id = ast.New<Ident>(v->line, v->name);
        id->vdef = v;
        id->exprtype = v->type;
        return id;
    }

    static bool HasBreak(Node *n) {
        auto found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (Is<Break>(x)) { found = true; return; }
            x->Children(walk);
        };
        walk(n);
        return found;
    }

    bool If(IfExpr *ife) {
        auto goes = true;
        IfValue(ife, goes);
        return goes;
    }

    // A branch of an if: false when its path ends; v gets its value (null if none).
    bool Branch(Node *b, Z3_ast &v) {
        v = nullptr;
        if (!b) return true;
        if (auto blk = Is<Block>(b)) {
            for (auto s : blk->stmts) if (!Exec(s)) return false;
            v = blk->tail ? E(blk->tail) : nullptr;
            return true;
        }
        if (auto ei = Is<IfExpr>(b)) {
            auto goes = true;
            v = IfValue(ei, goes);
            return goes;
        }
        v = E(b);
        return true;
    }

    // An if, as a statement or a value: both branches walked, the states merged, and the
    // value ite(cond, then, else) where both branches have one.
    Z3_ast IfValue(IfExpr *ife, bool &goes) {
        goes = true;
        auto cond = E(ife->cond);
        if (ife->contract == 3) {   // an invariant at its loop's head: Loop judges it
            if (IsBool(cond)) st.pc.push_back(cond);
            return nullptr;
        }
        if (ife->contract) {
            Judge(ife, cond);
            if (IsBool(cond)) st.pc.push_back(cond);   // the program aborts otherwise
            return nullptr;
        }
        auto before = st;
        if (IsBool(cond)) st.pc.push_back(cond);
        Z3_ast tv = nullptr, ev = nullptr;
        auto thengoes = Branch(ife->thenb, tv);
        auto thenst = st;
        st = before;
        if (IsBool(cond)) st.pc.push_back(Z3_mk_not(c, cond));
        auto elsegoes = Branch(ife->elseb, ev);
        if (!thengoes && !elsegoes) { goes = false; return nullptr; }
        if (!thengoes) return ev;              // the else state goes on
        if (!elsegoes) { st = thenst; return tv; }
        // Both go on: a variable keeps a value only where both branches know it.
        State m;
        m.pc = before.pc;
        for (auto &[v, x] : thenst.vals) {
            auto it = st.vals.find(v);
            if (it == st.vals.end()) continue;
            if (x == it->second) m.vals[v] = x;
            else if (IsBool(cond) && Z3_get_sort(c, x) == Z3_get_sort(c, it->second))
                m.vals[v] = Z3_mk_ite(c, cond, x, it->second);
        }
        for (auto &[v, l] : thenst.lens) {
            auto it = st.lens.find(v);
            if (it != st.lens.end() && it->second == l) m.lens[v] = l;
        }
        for (auto &[v, a] : thenst.alias) {
            auto it = st.alias.find(v);
            if (it != st.alias.end() && it->second == a) m.alias[v] = a;
        }
        st = m;
        if (tv && ev && IsBool(cond) && Z3_get_sort(c, tv) == Z3_get_sort(c, ev))
            return tv == ev ? tv : Z3_mk_ite(c, cond, tv, ev);
        return nullptr;
    }

    // A bounds check BCE kept: proved from the path's facts (requires, invariants, loop
    // ranges), codegen drops it, and a loop without kept checks can vectorize
    // (research_simd_parallel.md). Kept, it holds after: the program aborts otherwise.
    int idxtotal = 0, idxproved = 0;
    map<pair<int, int>, pair<int, int>> idxlines;   // (file, line) -> (proved, kept), for z3: annotations
    void IndexCheck(Index *ix) {
        auto i = To64(E(ix->idx), ix->idx);
        auto t = ix->obj->exprtype;
        if (ix->nobc || !IsBv(i) || !t || (t->kind != TY_ARRAY && t->kind != TY_SLICE)) return;
        auto len = LenOf(Target(static_cast<Ident *>(ix->obj)->vdef));
        auto in = And(Z3_mk_bvsge(c, i, Z3_mk_int64(c, 0, Z3_get_sort(c, i))), Z3_mk_bvslt(c, i, len));
        if (!dry) {
            idxtotal++;
            auto ok = Query(in, nullptr) == 0;
            if (ok) { ix->nobc = true; idxproved++; }
            auto &l = ix->Origin()->line;
            auto &o = idxlines[{ l.fileidx, l.line }];
            (ok ? o.first : o.second)++;
        }
        st.pc.push_back(in);
    }

    // Does the path condition imply cond? 0 proved, 1 not (model: one the abstraction
    // allows), 2 unknown (rlimit).
    int Query(Z3_ast cond, string *model) {
        auto s = Z3_mk_solver(c);
        Z3_solver_inc_ref(c, s);
        auto p = Z3_mk_params(c);
        Z3_params_inc_ref(c, p);
        Z3_params_set_uint(c, p, Z3_mk_string_symbol(c, "rlimit"), rlimit);
        Z3_solver_set_params(c, s, p);
        for (auto a : st.pc) Z3_solver_assert(c, s, a);
        Z3_solver_assert(c, s, Z3_mk_not(c, cond));
        auto r = Z3_solver_check(c, s);
        if (r == Z3_L_TRUE && model) {
            auto m = Z3_solver_get_model(c, s);
            Z3_model_inc_ref(c, m);
            *model = Z3_model_to_string(c, m);
            Z3_model_dec_ref(c, m);
        }
        Z3_params_dec_ref(c, p);
        Z3_solver_dec_ref(c, s);
        return r == Z3_L_FALSE ? 0 : r == Z3_L_TRUE ? 1 : 2;
    }

    // Record a check's outcome: proved drops it (its condition becomes true).
    void Verdict(IfExpr *ife, int r, const string &model, const char *why = nullptr) {
        if (dry) {
            if (r == 1) dry->insert(ife);
            return;
        }
        total++;
        const char *what = ife->contract == 1 ? "requires" : ife->contract == 2 ? "ensures" : "invariant";
        if (r == 0) {
            proven++;
            auto v = Vacuous(ife);
            auto t = ast.New<BoolLit>(ife->cond->line, true);
            t->exprtype = ife->cond->exprtype;
            ife->cond = t;
            Note(ife, true);
            if (v != 2) vacuous++;
            auto &l = ife->Origin()->line;
            vacuity[{ l.fileidx, l.line }][v]++;
            Report(ife, what, v == 0 ? "proved vacuously: the clause holds for any values"
                            : v == 1 ? "proved vacuously: the check is unreachable" : "proved", nullptr);
            return;
        }
        (r == 1 ? refuted : unknown)++;
        Note(ife, false);
        auto verdict = why ? why : r == 1 ? "kept (not proved)" : r == 2 ? "kept (unknown: rlimit)" : "kept (not modeled)";
        Report(ife, what, verdict, model.empty() ? nullptr : model.c_str());
    }

    // Is the clause implied by the path condition? Proven: the check's condition becomes true.
    void Judge(IfExpr *ife, Z3_ast cond) {
        string model;
        Verdict(ife, IsBool(cond) ? Query(cond, &model) : 3, model);
    }

    // A proof that says nothing (design note 1.6, V1): the check point is unreachable, or the
    // clause holds for any values of what it names, read before the body gave them values.
    // 0: holds for any values, 1: unreachable, 2: not vacuous (the index into `vacuity`).
    int Vacuous(IfExpr *ife) {
        if (Query(Z3_mk_false(c), nullptr) == 0) return 1;
        auto keep = st;
        st = State {};
        auto q = E(ife->cond);
        auto r = IsBool(q) ? Query(q, nullptr) : 1;
        st = keep;
        return r == 0 ? 0 : 2;
    }

    void Note(IfExpr *ife, bool ok) {
        auto &l = ife->Origin()->line;
        auto &o = lineout[{ l.fileidx, l.line }];
        (ok ? o.first : o.second)++;
    }

    // `// contract:proved` on a clause's line: no copy of its check is kept (each proved here,
    // or folded away by the optimizer); `// contract:kept`: every copy is kept. The number of
    // failures. Like the bce annotations, these describe -O1.
    int VerifyAnnotations() {
        auto fails = 0;
        for (size_t fi = 0; fi < ast.sources.size(); fi++) {
            auto &src = *ast.sources[fi].second;
            auto line = 1;
            size_t pos = 0;
            while (pos <= src.size()) {
                auto eol = src.find('\n', pos);
                auto sv = string_view(src).substr(pos, (eol == string::npos ? src.size() : eol) - pos);
                auto want = sv.find("contract:proved") != string_view::npos ? 1
                          : sv.find("contract:kept") != string_view::npos ? 2
                          : sv.find("contract:vacuous") != string_view::npos ? 3 : 0;
                if (want) {
                    auto it = lineout.find({ (int)fi, line });
                    auto pr = it == lineout.end() ? 0 : it->second.first;
                    auto kp = it == lineout.end() ? 0 : it->second.second;
                    // proved: no copy kept (proved here, or folded away by the optimizer) and no
                    // clause vacuous; vacuous: no copy kept, and the clause holds for any values
                    // or every proved copy is unreachable
                    auto vi = vacuity.find({ (int)fi, line });
                    auto vac = vi != vacuity.end() &&
                               (vi->second[0] > 0 || (vi->second[1] > 0 && vi->second[2] == 0));
                    if (want == 2 ? !(kp > 0 && pr == 0) : kp != 0 || vac != (want == 3)) {
                        fprintf(stderr, "contracts-test: %s:%d: annotated %s, but %d proved%s / %d kept\n",
                                ast.sources[fi].first.c_str(), line,
                                want == 1 ? "contract:proved" : want == 2 ? "contract:kept" : "contract:vacuous",
                                pr, vac ? " (vacuously)" : "", kp);
                        fails++;
                    }
                }
                // `// z3:elide`: every bounds check BCE kept on the line is proved here; `// z3:keep`:
                // every one is kept.
                auto zwant = sv.find("z3:elide") != string_view::npos ? 1
                           : sv.find("z3:keep") != string_view::npos ? 2 : 0;
                if (zwant) {
                    auto it = idxlines.find({ (int)fi, line });
                    auto pr = it == idxlines.end() ? 0 : it->second.first;
                    auto kp = it == idxlines.end() ? 0 : it->second.second;
                    if (zwant == 1 ? pr == 0 || kp != 0 : kp == 0 || pr != 0) {
                        fprintf(stderr, "contracts-test: %s:%d: annotated %s, but %d proved / %d kept\n",
                                ast.sources[fi].first.c_str(), line, zwant == 1 ? "z3:elide" : "z3:keep",
                                pr, kp);
                        fails++;
                    }
                }
                // `// mutants:killed`: every mutant on the line is killed; `// mutants:survive`:
                // at least one survives. Only checked when the mutants were made.
                // `// mutants:broken` on a clause: some mutant makes it fail; `// mutants:unbroken`: none.
                auto bwant = sv.find("mutants:broken") != string_view::npos ? 1
                           : sv.find("mutants:unbroken") != string_view::npos ? 2 : 0;
                if (bwant && !mutants.empty()) {
                    auto it = breaks.find({ (int)fi, line });
                    auto n = it == breaks.end() ? -1 : it->second;
                    if (n < 0 || (bwant == 1) != (n > 0)) {
                        fprintf(stderr, "contracts-test: %s:%d: annotated %s, but %d mutant(s) break it\n",
                                ast.sources[fi].first.c_str(), line,
                                bwant == 1 ? "mutants:broken" : "mutants:unbroken", n);
                        fails++;
                    }
                }
                auto mwant = sv.find("mutants:killed") != string_view::npos ? 1
                           : sv.find("mutants:survive") != string_view::npos ? 2 : 0;
                if (mwant && !mutants.empty()) {
                    int k = 0, s = 0;
                    for (auto &m : mutants)
                        if (m.file == (int)fi && m.line == line) (m.killed ? k : s)++;
                    if (mwant == 1 ? s != 0 || k == 0 : s == 0) {
                        fprintf(stderr, "contracts-test: %s:%d: annotated %s, but %d killed / %d survived\n",
                                ast.sources[fi].first.c_str(), line,
                                mwant == 1 ? "mutants:killed" : "mutants:survive", k, s);
                        fails++;
                    }
                }
                if (eol == string::npos) break;
                pos = eol + 1;
                line++;
            }
        }
        return fails;
    }

    void Report(IfExpr *ife, const char *what, const char *verdict, const char *model) {
        if (!report) return;
        auto &l = ife->Origin()->line;
        auto file = l.fileidx < (int)ast.sources.size() ? ast.sources[l.fileidx].first.c_str() : "?";
        fprintf(out, "contract %s:%d: %s %s", file, l.line, what, verdict);
        if (model) {
            string m = model;
            for (auto &ch : m) if (ch == '\n') ch = ' ';
            // a model of the abstraction: a real failure where nothing was made unknown
            fprintf(out, ", the model allows %s", m.c_str());
        }
        fprintf(out, "\n");
    }
};

}  // namespace goose
#endif
