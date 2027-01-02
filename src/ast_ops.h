// Goose compiler — declarations for out-of-line AST helpers defined in
// dump.h and clone.h, plus template walkers used across translation units.
#pragma once

namespace goose {

inline bool IndexInRangeByType(Index *ix) {
    auto at = ix->obj->exprtype;
    if (at && IsPlainRef(at)) at = at->ref->sub;
    if (!at || !IsArrayKind(at, A_FIXED) || at->arr->size <= 0) return false;
    auto n = at->arr->size;
    if (auto lit = Is<IntLit>(ix->idx)) return !lit->uns && lit->val >= 0 && lit->val < n;
    auto it = ix->idx->exprtype;
    if (!it || !IsIntT(it)) return false;
    auto [lo, hi] = IntRange(it->intstorage);
    return lo >= 0 && hi < n;
}

// The variable whose storage an lvalue or `&` operand lies in.
inline VarDef *RootVarOf(Node *n) {
    for (;;) {
        if (auto id = Is<Ident>(n)) return id->vdef;
        if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
        if (auto d = Is<Dot>(n); d && d->IsField()) { n = d->obj; continue; }
        if (auto sl = Is<SliceExpr>(n)) { n = sl->obj; continue; }
        return nullptr;
    }
}

// Whether v is a local or parameter owned by fn (or a lexical child nested inside fn).
inline bool VarInFn(FnSpec *fn, VarDef *v) {
    if (v->isglobal) return false;
    for (auto s = v->ownerspec; s; s = s->lexparent)
        if (s == fn) return true;
    return false;
}

inline thread_local bool dumpwritten = false;

enum IterKind { IK_RANGE, IK_COUNT, IK_ARRAY, IK_SLICE };

inline bool ImplicitInt(IntStorage from, IntStorage to) {
    if (from == IS_VARINT || to == IS_VARINT) return false;
    if (from == to) return true;
    if (IntBits(from) >= IntBits(to)) return false;
    return IsUnsigned(to) ? IsUnsigned(from) : true;
}

void EscapeString(string &s, string_view v, char quote);
void DumpDocs(Ast &ast, string &s);

struct ExpansionArg {
    int binding = 0;
    Node *value = nullptr;
    TypeExpr *type = nullptr;
    TypeExpr *owner = nullptr;
    string_view field;
    string_view variant;
};

struct ExpansionClone {
    static constexpr size_t MAXNODES = 100000;
    vector<ExpansionArg> args;
    map<SFunction *, SFunction *> functions;
    string_view trace;
    size_t *size = nullptr;
    function<void(Line, const string &)> error;
    const ExpansionArg *Find(int id) const {
        for (auto &a : args) if (a.binding == id) return &a;
        return nullptr;
    }
};

struct NamedResultStop {
    const VarDef *local = nullptr;
    string why;
    Node *at = nullptr;
};

void CloneNodes(Ast &ast, const vector<Node *> &src, vector<Node *> &dst);
MatchArm CloneArm(Ast &ast, const MatchArm &arm);
void ArmChildren(const vector<MatchArm> &arms, NodeVisitor f);
bool HasYield(const Node *n);
void RunChildren(Node *n, NodeVisitor f);
int CountNodes(Node *n);
bool ReturnsTo(Node *n, SFunction *sf);
bool MayReachLocal(Node *n, const VarDef *v);
const VarDef *NamedResultOf(Block *fnbody, SFunction *target, size_t nrets, size_t resultidx,
                            NamedResultStop *ns = nullptr, bool all_returns = false);
string RequirementText(const Requirement &r, const vector<Node *> *args = nullptr,
                       const function<string(string_view)> &rename = {});

// The variables one checked node names or binds: an identifier's, a
// declaration's, a `for`'s bindings, a match arm's payload, a function
// value's parameters. Walking the tree is the caller's business.
template<typename F> void NodeVars(Node *n, F f) {
    if (auto id = Is<Ident>(n)) f(id->vdef);
    if (auto vd = Is<VarDecl>(n)) for (auto d : vd->defs) f(d);
    if (auto fl = Is<ForLoop>(n)) { f(fl->vdef); f(fl->idxdef); }
    if (auto me = Is<MatchExpr>(n); me && !me->lowered) for (auto &arm : me->arms) {
        f(arm.binder);
        for (auto c : arm.captures) f(c);
    }
    if (auto c = Is<Call>(n)) for (auto p : c->fvparams) f(p);
}

template<typename F> void NodeNamedArrays(Node *n, set<TypeExpr *> &seen, F f) {
    auto type = [&](TypeExpr *t) { NamedArraysIn(t, seen, f); };
    type(n->exprtype);
    NodeVars(n, [&](VarDef *v) { if (v) type(v->type); });
    if (auto c = Is<Call>(n)) for (auto t : c->rettypes) type(t);
    // A cast checks against its concrete target (AsCast::totype): in a
    // generic body the written type is the parameter's name, and the slot
    // the result lands in (exprtype) may be a wider plain integer.
    if (auto c = Is<AsCast>(n)) type(c->totype ? c->totype : c->type);
}

}  // namespace goose
