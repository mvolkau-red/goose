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
//    writes is unknown, and that is forgotten again after it; a call that is not inlined and
//    whose callee has clauses is modular (below), any other call forgets globals;
//  - a check is assumed to hold after it (the program aborts otherwise).
// Modular calls (docs/design/research_contracts_roadmap.md, R2): at a call that stayed a call,
// the callee's `requires` is judged in the caller (counted, and when every call of the callee
// proves it the callee's own check is dropped), its `ensures` is assumed with `result` bound
// to the call's value, and only what the callee may write (BCE's effect summaries) is
// forgotten. The clauses are read as formulas before the optimizer runs (Snapshot), when each
// is still the clause as written. Assuming `ensures` at a recursive call is sound for partial
// correctness, which is all that dropping a check needs: a run that never returns reaches no
// later check.
// Z3 runs with a resource limit (rlimit), not a timeout: the same input gives the same
// answer on every machine, and an exhausted limit is "unknown", which keeps the check.

#ifdef GOOSE_Z3
#include <z3.h>
#if defined(_MSC_VER)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif
#include <atomic>
#include <filesystem>
#include <thread>

namespace goose {

struct ContractProver {
    Ast &ast;
    Z3_context c;
    unsigned rlimit;
    bool report;
    FILE *out;
    int total = 0, proven = 0, refuted = 0, unknown = 0, vacuous = 0;
    int lawtotal = 0, lawproven = 0, lawfailed = 0;
    const BceSummary *bce = nullptr;   // effect summaries and call-site counts, set before Run
    int sitetotal = 0, siteproven = 0;   // requires judged at calls that are not inlined
    // Per clause line: copies proved for any values, copies proved unreachable, copies proved
    // where reachable. One unreachable copy is a branch folding made dead, not a weak clause.
    map<pair<int, int>, array<int, 3>> vacuity;
    // Per clause line (file, line): (copies proved, copies kept), for --contracts-test.
    map<pair<int, int>, pair<int, int>> lineout;

    // Quantifier-free element value hull (`lo <= a[k] <= hi` for all `0 <= k < len`):
    // populated for `const` global integer ArrayLits (`const_global_tables`) and
    // full `0..len` loops (`st.arr_hulls`, key `{var, -1}` for plain arrays or `{var, fieldidx}` for struct fields).
    struct ArrayValHull {
        bool is_uns = false;
        int bits = 0;
        int64_t lo = 0, hi = 0;
        uint64_t ulo = 0, uhi = 0;
        int64_t len = 0;
    };
    static bool IsTightArrHull(const ArrayValHull &h) {
        if (h.bits < 8 || h.bits > 64) return false;
        if (h.is_uns) {
            uint64_t umax = h.bits == 64 ? UINT64_MAX : ((1ull << h.bits) - 1ull);
            return h.ulo <= h.uhi && (h.ulo > 0 || h.uhi < umax);
        }
        int64_t smin = h.bits == 64 ? INT64_MIN : -(1ll << (h.bits - 1));
        int64_t smax = h.bits == 64 ? INT64_MAX : ((1ll << (h.bits - 1)) - 1ll);
        return h.lo <= h.hi && (h.lo > smin || h.hi < smax);
    }
    static bool JoinArrHull(const ArrayValHull &a, const ArrayValHull &b, ArrayValHull &out) {
        if (a.is_uns != b.is_uns || a.bits != b.bits) return false;
        out = a;
        out.len = 0;
        if (a.is_uns) {
            out.ulo = min(a.ulo, b.ulo);
            out.uhi = max(a.uhi, b.uhi);
        } else {
            out.lo = min(a.lo, b.lo);
            out.hi = max(a.hi, b.hi);
        }
        return IsTightArrHull(out);
    }

    // The symbolic state of the path being walked.
    struct State {
        map<VarDef *, Z3_ast> vals;            // known values of scalar variables
        map<VarDef *, Z3_ast> lens;            // known lengths of array variables
        map<pair<VarDef *, int>, Z3_ast> fields; // known scalar fields of struct variables
        map<pair<VarDef *, int>, Z3_ast> flens;  // known lengths of struct array/slice fields
        map<VarDef *, Z3_ast> arrs;            // QF_ABV array models (bv64 -> elem sort)
        map<pair<VarDef *, int>, Z3_ast> farrs;  // QF_ABV array models for struct fields
        map<pair<VarDef *, int>, ArrayValHull> arr_hulls; // quantifier-free element hulls ({v,-1} or {v,fidx})
        map<VarDef *, VarDef *> alias;         // `let r .= x` / `.= &x`: r reads x
        map<VarDef *, Z3_ast> u128s;           // cached exact BV128 AST for U128 vars (avoids concat/extract)
        vector<Z3_ast> pc;                     // the path condition, as conjuncts
        map<size_t, pair<int, int>> pc_lines;  // pc idx -> {fileidx, line} (for cold Vacuous==1 unsat-core blame)
        map<size_t, pair<int, int>> unproved_assert_pc_ids; // pc idx -> (fileidx, line) of unproved assert(P)
        bool pruned_by_abort = false;          // path terminated by reachable assert(false)/abort/exit
        pair<int, int> prune_loc = { 0, 0 };
        int8_t pc_reach = -1;                  // -1: unprobed, 0: UNSAT (unreachable), 1: SAT, 2: unknown
        size_t pc_reach_len = 0;               // st.pc.size() when pc_reach was recorded
        bool has_uf = false;                   // CP-138a: per-state UF tracking (never poisons QF_BV globally)
    };
    void EraseFieldsOf(VarDef *v) {
        st.u128s.erase(v);
        for (auto it = st.fields.lower_bound({ v, 0 }); it != st.fields.end() && it->first.first == v;)
            it = st.fields.erase(it);
        for (auto it = st.flens.lower_bound({ v, 0 }); it != st.flens.end() && it->first.first == v;)
            it = st.flens.erase(it);
        for (auto it = st.farrs.lower_bound({ v, 0 }); it != st.farrs.end() && it->first.first == v;)
            it = st.farrs.erase(it);
        for (auto it = st.arr_hulls.lower_bound({ v, 0 }); it != st.arr_hulls.end() && it->first.first == v;)
            it = st.arr_hulls.erase(it);
    }
    void EraseVar(VarDef *v) {
        if (!v) return;
        st.vals.erase(v);
        st.lens.erase(v);
        st.arrs.erase(v);
        st.arr_hulls.erase({ v, -1 });
        st.u128s.erase(v);
        EraseFieldsOf(v);
    }
    static bool ContainsRefOrSlice(TypeExpr *t, unordered_set<const void *> &seen) {
        if (!t) return true;
        switch (t->kind) {
            case TY_INT: case TY_FLT: case TY_BOOL: case TY_VOID: case TY_FN: return false;
            case TY_REF: case TY_SLICE: return true;
            case TY_ARRAY: return t->arr ? ContainsRefOrSlice(t->arr->sub, seen) : true;
            case TY_STRUCT:
                if (!t->struc || !t->struc->inst) return true;
                if (!seen.insert(t->struc->inst).second) return false;
                for (auto ft : t->struc->inst->ftypes)
                    if (ContainsRefOrSlice(ft, seen)) return true;
                return false;
            case TY_ENUM:
                if (!t->enu || !t->enu->inst) return true;
                if (!seen.insert(t->enu->inst).second) return false;
                for (auto &vf : t->enu->inst->vftypes)
                    for (auto ft : vf)
                        if (ContainsRefOrSlice(ft, seen)) return true;
                return false;
            case TY_VARIANT:
                return t->var && t->var->adt ? ContainsRefOrSlice(t->var->adt, seen) : true;
            default: return true;
        }
    }
    static bool ContainsRefOrSlice(TypeExpr *t) {
        unordered_set<const void *> seen;
        return ContainsRefOrSlice(t, seen);
    }
    bool IsOwnedLocal(VarDef *v) const {
        return v && !v->isparam && !v->isglobal && v->ownerspec == cur && !v->captured &&
               v->type && !ContainsRefOrSlice(v->type);
    }
    bool IsPlainScalarOwnedLocal(VarDef *v) const {
        return IsOwnedLocal(v) && !v->addrtaken && !v->ref.byteview && !v->contentbyteview &&
               (v->type->kind == TY_INT || v->type->kind == TY_BOOL || v->type->kind == TY_FLT);
    }
    // Conservative root-class disjointness using FnSpec::roots / views, `distinct` params (CP-192a E3),
    // and non-byte-view typed storage disjointness (matching upstream TypeCheck::ApartByType).
    static TypeExpr *FlatPointeeOf(TypeExpr *t) {
        if (!t) return nullptr;
        if (t->kind == TY_SLICE && t->sub && !ContainsRefOrSlice(t->sub)) return t->sub;
        if (t->kind == TY_REF && t->ref && t->ref->sub && !ContainsRefOrSlice(t->ref->sub)) return t->ref->sub;
        return nullptr;
    }
    static bool IsByteElem(TypeExpr *t) {
        return t && t->kind == TY_INT && (t->intstorage == IS_U8 || t->intstorage == IS_I8);
    }
    static bool IsNonByteScalar(TypeExpr *t) {
        if (!t) return false;
        if (t->kind == TY_INT) return !IsByteElem(t);
        return t->kind == TY_FLT || t->kind == TY_BOOL;
    }
    static bool ApartByFlatType(TypeExpr *ta, TypeExpr *tb) {
        auto ea = FlatPointeeOf(ta), eb = FlatPointeeOf(tb);
        if (!IsNonByteScalar(ea) || !IsNonByteScalar(eb)) return false;
        if (ea->kind != eb->kind) return true;
        if (ea->kind == TY_INT) return ea->intstorage != eb->intstorage;
        if (ea->kind == TY_FLT) return ea->fltstorage != eb->fltstorage;
        return false;
    }
    bool MayAlias(VarDef *a, VarDef *b) const {
        if (!a || !b) return true;
        if (a == b) return true;
        if (IsOwnedLocal(a) && (IsOwnedLocal(b) || (b->isparam && !b->isvar) || b->isglobal)) return false;
        if (IsOwnedLocal(b) && ((a->isparam && !a->isvar) || a->isglobal)) return false;
        if (cur && cur->sf && !cur->sf->isexport) {
            auto ia = ParamIndex(cur, a), ib = ParamIndex(cur, b);
            // CP-192a E3: trust declared `distinct` strictly between two non-rebound parameters (§7.1).
            if (ia >= 0 && ib >= 0 && !a->isvar && !b->isvar &&
                (((size_t)ia < cur->sf->params.size() && cur->sf->params[(size_t)ia].isdistinct) ||
                 ((size_t)ib < cur->sf->params.size() && cur->sf->params[(size_t)ib].isdistinct)))
                return false;
            // CP-192a E3: typed storage disjointness for non-byte-view flat slices/refs (subobject-safe).
            if (!a->ref.byteview && !b->ref.byteview && !a->contentbyteview && !b->contentbyteview &&
                ApartByFlatType(a->type, b->type))
                return false;
            if (ia >= 0 && ib >= 0 && !a->isvar && !b->isvar &&
                FlatPointeeOf(a->type) && FlatPointeeOf(b->type) &&
                ia < (int)cur->roots.size() && ib < (int)cur->roots.size()) {
                auto &ra = cur->roots[ia], &rb = cur->roots[ib];
                if (ra.exact && rb.exact && ra.concrete && rb.concrete &&
                    !ra.unknown && !rb.unknown && ra.ownerparam < 0 && rb.ownerparam < 0 &&
                    ra.cls > 0 && rb.cls > 0 && ra.cls != rb.cls) {
                    if (ia < (int)cur->views.size() && cur->views[ia].cls > 0) return true;
                    if (ib < (int)cur->views.size() && cur->views[ib].cls > 0) return true;
                    return false;
                }
            }
        }
        return true;
    }
    void EraseAliasing(VarDef *v) {
        if (!v) return;
        vector<VarDef *> to_erase = { v };
        auto collect = [&](VarDef *w) {
            if (w && w != v && MayAlias(v, w)) to_erase.push_back(w);
        };
        for (auto &[w, _] : st.vals) collect(w);
        for (auto &[w, _] : st.lens) collect(w);
        for (auto &[w, _] : st.arrs) collect(w);
        for (auto &[w, _] : st.u128s) collect(w);
        for (auto &[k, _] : st.fields) collect(k.first);
        for (auto &[k, _] : st.flens) collect(k.first);
        for (auto &[k, _] : st.farrs) collect(k.first);
        for (auto &[k, _] : st.arr_hulls) collect(k.first);
        for (auto w : to_erase) EraseVar(w);
    }
    void EraseAliasingOthers(VarDef *v) {
        if (!v) return;
        vector<VarDef *> to_erase;
        auto collect = [&](VarDef *w) {
            if (w && w != v && MayAlias(v, w)) to_erase.push_back(w);
        };
        for (auto &[w, _] : st.vals) collect(w);
        for (auto &[w, _] : st.lens) collect(w);
        for (auto &[w, _] : st.arrs) collect(w);
        for (auto &[w, _] : st.u128s) collect(w);
        for (auto &[k, _] : st.fields) collect(k.first);
        for (auto &[k, _] : st.flens) collect(k.first);
        for (auto &[k, _] : st.farrs) collect(k.first);
        for (auto &[k, _] : st.arr_hulls) collect(k.first);
        for (auto w : to_erase) EraseVar(w);
    }
    void EraseArrAliasing(VarDef *v) {
        if (!v) return;
        for (auto it = st.arrs.begin(); it != st.arrs.end(); )
            it = (it->first != v && MayAlias(v, it->first)) ? st.arrs.erase(it) : std::next(it);
        for (auto it = st.farrs.begin(); it != st.farrs.end(); )
            it = MayAlias(v, it->first.first) ? st.farrs.erase(it) : std::next(it);
        for (auto it = st.arr_hulls.begin(); it != st.arr_hulls.end(); )
            it = MayAlias(v, it->first.first) ? st.arr_hulls.erase(it) : std::next(it);
    }
    State st;
    // Purity verdicts (purity.h): a call of a pure function is an uninterpreted function of its
    // arguments, the same value for the same arguments, and forgets nothing.
    Purity *pure = nullptr;
    map<FnSpec *, Z3_func_decl> ufs;
    map<VarDef *, Z3_ast> const_globals;
    map<VarDef *, ArrayValHull> const_global_tables;

    string cache_dir;
    string z3_ver;
    Z3_symbol rlimit_sym;
    Z3_symbol core_min_sym;
    Z3_symbol qf_bv_sym;
    Z3_symbol qf_aufbv_sym;
    bool spec_audit = false;
    bool collect_claims = false;
    bool enable_fn_cache = false;
    bool require_proved = false;
    bool want_failures = false;
    bool fast_escalated_only = false;
    bool check_refute_user = false;
    int check_refute_errors = 0;
    bool z3_stats = false;
    unsigned z3_quake = 0;
    string dump_smt_dir;
    int dump_smt_seq = 0;
    set<string> dumped_smt_hashes;
    void DumpSmtDocOnce(const string &smt2_doc, const string &hash_hex) {
        if (dump_smt_dir.empty() || dry || smt2_doc.empty()) return;
        if (!hash_hex.empty() && !dumped_smt_hashes.insert(hash_hex).second) return;
        std::error_code ec;
        filesystem::create_directories(filesystem::path(dump_smt_dir), ec);
        string fnm = (cur && cur->sf) ? string(cur->sf->name) : string("vc");
        for (auto &ch : fnm) if (!(isalnum((unsigned char)ch) || ch == '_')) ch = '_';
        string spath = cat(dump_smt_dir, "/vc_", ++dump_smt_seq, "_", fnm, ".smt2");
        if (FILE *fp = fopen(spath.c_str(), "wb")) {
            fwrite(smt2_doc.data(), 1, smt2_doc.size(), fp);
            fclose(fp);
        }
    }
    bool worker_readonly_ast = false;
    vector<IfExpr *> pending_elide_ifs;
    vector<Node *> pending_nobc, pending_nochk;
    unordered_set<IfExpr *> local_elided_ifs;
    unordered_set<Node *> local_nobc, local_nochk;
    vector<Diagnostic> deferred_diags;
    int decreases_failed = 0;
    int inconsistent_recursive = 0;
    int liskov_violations = 0;
    int mut_zero_site_fns = 0;
    const Unary *mutate_skip_unary = nullptr;
    const IfExpr *mutate_flip_if = nullptr;
    unordered_map<IfExpr *, Node *> orig_contract_cond; // pre-elision contract conds for hardened_spec_lock_blake3
    vector<string> partial_recursive_fns;
    string cur_decreases_arg;
    Z3_ast cur_decreases_entry = nullptr;
    bool cur_decreases_unsigned = false;
    struct Z3Claim {
        string kind;
        int file = -1, line = 0;
        int pc_total = 0;
        vector<int> core_ids;
        string smt_hash;
    };
    vector<Z3Claim> z3_claims;
    int unused_assumptions_total = 0;
    int admitted_by_assert = 0;
    int rlimit_headroom_warns = 0;
    int z3fn_hits = 0, z3fn_misses = 0, z3fn_uncacheable = 0, z3fn_precheck = 0;
    int quake_total = 0, quake_passed = 0, quake_flaky = 0;
    uint64_t prev_ctx_rlimit = 0;
    struct FnZ3Stat {
        string name;
        int file = -1, line = 0;
        int queries = 0;
        uint64_t total_rl = 0, max_rl = 0;
        bool warned = false;
    };
    map<FnSpec *, FnZ3Stat> fn_z3_stats;
    struct StructVal {
        StructInst *si = nullptr;
        map<int, Z3_ast> fields;
        map<int, Z3_ast> flens;
        Z3_ast bv128 = nullptr;
    };
    Node *last_snode = nullptr;
    StructVal last_sval;
    map<FnSpec *, int> fuel_depth;
    set<FnSpec *> opaque_proved;
    bool assume_entry_req = false;

    static bool IsZ3Opaque(FnSpec *sp) {
        return sp && sp->sf && HasNote(sp->sf->notes, "z3::opaque");
    }
    static string Z3DecreasesArg(FnSpec *sp) {
        if (!sp || !sp->sf) return "";
        for (auto &n : sp->sf->notes) {
            if (n.name != "z3::decreases" && !(n.ns == "z3" && n.name == "decreases")) continue;
            string arg = n.args;
            while (!arg.empty() && (arg.front() == ' ' || arg.front() == '\t' || arg.front() == '(')) arg.erase(arg.begin());
            while (!arg.empty() && (arg.back() == ' ' || arg.back() == '\t' || arg.back() == ')')) arg.pop_back();
            if (!arg.empty()) return arg;
        }
        return "";
    }
    void MarkContractProved(IfExpr *ife) {
        if (!ife || !ife->cond) return;
        if (worker_readonly_ast) {
            if (local_elided_ifs.insert(ife).second) pending_elide_ifs.push_back(ife);
            return;
        }
        orig_contract_cond.emplace(ife, ife->cond);
        auto t = ast.New<BoolLit>(ife->cond->line, true);
        t->exprtype = ife->cond->exprtype;
        ife->cond = t;
    }
    bool IsNoBc(Node *n, bool flag) const {
        return flag || (worker_readonly_ast && local_nobc.count(n) > 0);
    }
    bool IsNoChk(Node *n, bool flag) const {
        return flag || (worker_readonly_ast && local_nochk.count(n) > 0);
    }
    void MarkNoBc(Node *n, bool &flag) {
        if (worker_readonly_ast) {
            if (n && local_nobc.insert(n).second) pending_nobc.push_back(n);
            return;
        }
        flag = true;
    }
    void MarkNoChk(Node *n, bool &flag) {
        if (worker_readonly_ast) {
            if (n && local_nochk.insert(n).second) pending_nochk.push_back(n);
            return;
        }
        flag = true;
    }
    static int Z3FuelOf(FnSpec *sp, int def_val = -1) {
        if (!sp || !sp->sf) return def_val;
        for (auto &n : sp->sf->notes) {
            if (n.name != "z3::fuel") continue;
            string arg = n.args;
            while (!arg.empty() && (arg.front() == ' ' || arg.front() == '(')) arg.erase(arg.begin());
            while (!arg.empty() && (arg.back() == ' ' || arg.back() == ')')) arg.pop_back();
            if (!arg.empty()) {
                char *end = nullptr;
                long long v = strtoll(arg.c_str(), &end, 10);
                if (end && end != arg.c_str() && *end == 0)
                    return (int)max<long long>(0, min<long long>(16, v));
            }
        }
        return def_val;
    }
    static StructInst *StructInstOf(TypeExpr *t) {
        if (!t) return nullptr;
        if (t->kind == TY_REF && t->ref) t = t->ref->sub;
        if (t && t->kind == TY_STRUCT && t->struc && t->struc->inst && t->struc->inst->st)
            return t->struc->inst;
        return nullptr;
    }
    static bool IsU128Inst(StructInst *si) {
        return si && si->st && si->st->name == "U128" &&
               si->st->fields.size() == 2 && si->ftypes.size() == 2 &&
               si->st->fields[0].name == "lo" && si->st->fields[1].name == "hi" &&
               IsIntT(si->ftypes[0]) && IsIntT(si->ftypes[1]) &&
               si->ftypes[0]->intstorage == IS_U64 && si->ftypes[1]->intstorage == IS_U64;
    }
    void PreSeedPodStruct(StructInst *si, VarDef *v) {
        if (si && v && si->st->fields.size() <= 16) PreSeedStructFields(si, v);
    }
    bool CaptureStructVal(VarDef *v, StructVal &out) {
        if (!v) return false;
        auto tv = Target(v);
        auto si = StructInstOf(tv->type);
        if (!si || si->st->fields.size() > 16) return false;
        PreSeedStructFields(si, tv);
        out = StructVal {};
        out.si = si;
        for (auto it = st.fields.lower_bound({ tv, 0 }); it != st.fields.end() && it->first.first == tv; ++it)
            out.fields[it->first.second] = it->second;
        for (auto it = st.flens.lower_bound({ tv, 0 }); it != st.flens.end() && it->first.first == tv; ++it)
            out.flens[it->first.second] = it->second;
        if (auto uit = st.u128s.find(tv); uit != st.u128s.end()) out.bv128 = uit->second;
        return !out.fields.empty() || !out.flens.empty() || out.bv128 != nullptr;
    }
    void BindStructVal(VarDef *v, const StructVal &sv) {
        if (!v || !sv.si) return;
        for (auto &[fi, fv] : sv.fields) st.fields[{ v, fi }] = fv;
        for (auto &[fi, fl] : sv.flens) st.flens[{ v, fi }] = fl;
        if (sv.bv128) st.u128s[v] = sv.bv128;
        else st.u128s.erase(v);
    }
    bool EvalStructExpr(Node *n, StructVal &out) {
        if (!n) return false;
        if (auto id = Is<Ident>(StripRef(n)); id && id->vdef)
            return CaptureStructVal(id->vdef, out);
        E(n);
        if (last_snode == n && last_sval.si) {
            out = last_sval;
            return true;
        }
        return false;
    }

    static bool EnsureZ3DllLoaded() {
#if defined(_MSC_VER)
        static int ok = -1;
        if (ok < 0) ok = (LoadLibraryA("libz3.dll") != NULL) ? 1 : 0;
        return ok != 0;
#else
        return true;
#endif
    }

    ContractProver(Ast &_ast, unsigned _rlimit, bool _report, FILE *_out)
        : ast(_ast), rlimit(_rlimit), report(_report), out(_out) {
        if (!EnsureZ3DllLoaded())
            throw CompileError { "Z3 failed to initialize (ensure libz3.dll / libz3.so is on PATH or beside goose, or pass --no-z3)" };
        auto cfg = Z3_mk_config();
        if (!cfg) throw CompileError { "Z3 failed to initialize (ensure libz3.dll / libz3.so is on PATH or beside goose, or pass --no-z3)" };
        c = Z3_mk_context(cfg);   // terms live as long as the context
        Z3_del_config(cfg);
        if (!c) throw CompileError { "Z3 context creation failed (ensure libz3.dll / libz3.so is valid, or pass --no-z3)" };
        cache_dir = cas::Z3CacheEnabled() ? cas::BaseDir() : string();
        z3_ver = Z3_get_full_version();
        rlimit_sym = Z3_mk_string_symbol(c, "rlimit");
        core_min_sym = Z3_mk_string_symbol(c, "core.minimize");
        qf_bv_sym = Z3_mk_string_symbol(c, "QF_BV");
        qf_aufbv_sym = Z3_mk_string_symbol(c, "QF_AUFBV");
        for (auto g : ast.globals) {
            if (!g || !g->isconst || g->defs.size() != 1 || g->inits.size() != 1) continue;
            auto vd = g->defs[0];
            if (!vd) continue;
            if (auto al = Is<ArrayLit>(g->inits[0]); al && !al->capexpr &&
                vd->type && vd->type->kind == TY_ARRAY && vd->type->arr && vd->type->arr->sub &&
                IsIntT(vd->type->arr->sub)) {
                auto es = vd->type->arr->sub->intstorage;
                bool uns = IsUnsigned(es);
                ArrayValHull h;
                h.is_uns = uns;
                h.bits = IntBits(es);
                bool ok = !al->elems.empty() &&
                          (vd->type->arr->akind != A_FIXED || vd->type->arr->size <= 0 ||
                           (int64_t)al->elems.size() == vd->type->arr->size);
                for (size_t ei = 0; ei < al->elems.size() && ok; ei++) {
                    int64_t sv = 0;
                    uint64_t uv = 0;
                    if (auto il = Is<IntLit>(al->elems[ei])) {
                        uint64_t raw = (uint64_t)il->val;
                        if (!uns && raw > (uint64_t)INT64_MAX) { ok = false; break; }
                        uv = raw; sv = il->val;
                    } else if (auto un = Is<Unary>(al->elems[ei]); !uns && un && un->op == T_MINUS) {
                        if (auto il2 = Is<IntLit>(un->child); il2 && (uint64_t)il2->val <= (1ull << 63)) {
                            sv = (int64_t)(0ull - (uint64_t)il2->val);
                        } else { ok = false; break; }
                    } else { ok = false; break; }
                    if (uns) {
                        if (ei == 0 || uv < h.ulo) h.ulo = uv;
                        if (ei == 0 || uv > h.uhi) h.uhi = uv;
                    } else {
                        if (ei == 0 || sv < h.lo) h.lo = sv;
                        if (ei == 0 || sv > h.hi) h.hi = sv;
                    }
                }
                if (ok) {
                    h.len = vd->type->arr->size > 0 ? vd->type->arr->size : (int64_t)al->elems.size();
                    const_global_tables[vd] = h;
                }
                continue;
            }
            auto srt = SortOf(vd->type);
            if (!srt) continue;
            if (auto il = Is<IntLit>(g->inits[0]))
                const_globals[vd] = IsUnsigned(vd->type->intstorage)
                    ? Z3_mk_unsigned_int64(c, il->val, srt)
                    : Z3_mk_int64(c, (int64_t)il->val, srt);
            else if (auto bl = Is<BoolLit>(g->inits[0]))
                const_globals[vd] = bl->val ? Z3_mk_true(c) : Z3_mk_false(c);
        }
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
    int bounds_mode = 0;   // 0: off, 1: --z3-bounds (all), 2: --z3-bounds=hot (loopdepth >= 1)
    struct Mutant { int file, line; string what; bool killed; };
    vector<Mutant> mutants;
    struct VerdictItem { int file, line, col; string rule_id, level, msg; };
    vector<VerdictItem> vitems;
    // Step 42-0 (G3/G4): post-Z3 checkfree discharge, caller-discharged checkfree requires,
    // and agent-first structured counterexample diagnostics.
    set<const Node *> cf_fail_nodes;
    int checkfree_req_errors = 0;
    vector<pair<FnSpec *, IfExpr *>> cf_entry_checks;
    set<FnSpec *> cf_global_called;
    struct FailureDiag {
        int file = -1, line = 1, col = 1;
        string fn_qname, kind, clause, reason_code, callee_qname, repair_hint;
        map<string, string> bindings;
    };
    vector<FailureDiag> failures;
    map<Z3_ast, string> opaque_ast_origin;
    map<Z3_func_decl, string> opaque_uf_origin;
    map<VarDef *, string> opaque_havoc_vars;
    bool in_vacuous = false;
    pair<size_t, string> heaviest_callee;
    string FindOpaqueOriginInAst(Z3_ast root) const {
        if (!root || (opaque_ast_origin.empty() && opaque_uf_origin.empty())) return "";
        set<Z3_ast> vis;
        string found;
        function<void(Z3_ast)> walk = [&](Z3_ast a) {
            if (!a || !found.empty() || !vis.insert(a).second) return;
            if (auto it = opaque_ast_origin.find(a); it != opaque_ast_origin.end()) {
                found = it->second;
                return;
            }
            if (Z3_get_ast_kind(c, a) != Z3_APP_AST) return;
            auto app = Z3_to_app(c, a);
            if (!opaque_uf_origin.empty()) {
                auto fd = Z3_get_app_decl(c, app);
                if (auto it = opaque_uf_origin.find(fd); it != opaque_uf_origin.end()) {
                    found = it->second;
                    return;
                }
            }
            unsigned n = Z3_get_app_num_args(c, app);
            for (unsigned i = 0; i < n && found.empty(); i++) walk(Z3_get_app_arg(c, app, i));
        };
        walk(root);
        return found;
    }
    map<int, map<int, string>> file_badges;   // fileidx -> line -> short LSP inlay badge
    vector<tuple<int, int, string, bool>> *spec_badge_log = nullptr;
    void NoteBadge(int fi, int line, const string &badge, bool overwrite_warn = false) {
        if (fi < 0 || line <= 0) return;
        auto &cur_b = file_badges[fi][line];
        if (cur_b.empty() || overwrite_warn) cur_b = badge;
        if (spec_badge_log) spec_badge_log->push_back({ fi, line, badge, overwrite_warn });
    }
    bool WantBoundNode(const Node *n) const {
        if (cf_fail_nodes.count(n) > 0) return true;
        if (bounds_mode == 2) return bce && bce->hotnodes.count(n) > 0;
        return true;
    }
    static bool AllowsPartialRecursive(const SFunction *sf) {
        return sf && (HasNote(sf->notes, "allow::partial_recursive") || HasNote(sf->notes, "allow_partial_recursive"));
    }
    static bool AllowsLossyF2I(const SFunction *sf) {
        return sf && (HasNote(sf->notes, "allow::lossy_f2i") || HasNote(sf->notes, "allow_lossy_f2i"));
    }
    void ReportCheckRefuteError(const Line &ln, const string &msg) {
        if (dry) return;
        check_refute_errors++;
        Diagnostic d;
        d.where = { ln.fileidx, ln.line, ln.col, ln.line, ln.col };
        d.message = msg;
        if (ln.fileidx >= 0 && ln.fileidx < (int)ast.sources.size() && ast.sources[ln.fileidx].second)
            d.text = RenderDiagnostic(d, ast.sources[ln.fileidx].first, *ast.sources[ln.fileidx].second);
        else d.text = msg;
        if (worker_readonly_ast) deferred_diags.push_back(std::move(d));
        else ast.Report(d);
    }
    void ReportCheckfreeReqError(const Line &ln, const string &msg) {
        if (dry) return;
        checkfree_req_errors++;
        vitems.push_back({ ln.fileidx, ln.line, ln.col, "goose/checkfree/requires", "error", msg });
        NoteBadge(ln.fileidx, ln.line, "⚠ checkfree requires", true);
        Diagnostic d;
        d.where = { ln.fileidx, ln.line, ln.col, ln.line, ln.col };
        d.message = msg;
        if (ln.fileidx >= 0 && ln.fileidx < (int)ast.sources.size())
            d.text = RenderDiagnostic(d, ast.sources[ln.fileidx].first, *ast.sources[ln.fileidx].second);
        else d.text = msg;
        if (worker_readonly_ast) deferred_diags.push_back(std::move(d));
        else ast.Report(d);
    }
    static string ExprSnippet(Node *n) {
        if (!n) return "";
        string s;
        dumpwritten = true;
        n->Dump(s, 0);
        dumpwritten = false;
        for (auto &ch : s) if (ch == '\n' || ch == '\r') ch = ' ';
        if (s.size() > 160) s = s.substr(0, 157) + "...";
        return s;
    }
    static bool HasFloatOrNonLinear(Node *n) {
        if (!n) return false;
        if (n->exprtype && n->exprtype->kind == TY_FLT) return true;
        if (auto b = Is<Binary>(n); b && (b->op == T_MUL || b->op == T_DIV || b->op == T_MOD)) {
            if (!Is<IntLit>(b->left) && !Is<IntLit>(b->right)) return true;
        }
        bool found = false;
        n->Children([&](Node *ch) { if (!found && HasFloatOrNonLinear(ch)) found = true; });
        return found;
    }
    void RecordFailureDiag(const Line &ln, const string &kind, Node *clause_node, int r,
                           const map<string, string> &binds, const string &callee_override = "",
                           Z3_ast clause_ast = nullptr) {
        if (dry || r == 0) return;
        FailureDiag fd;
        fd.file = ln.fileidx;
        fd.line = ln.line;
        fd.col = ln.col;
        fd.fn_qname = (cur && cur->sf) ? string(cur->sf->qname) : string();
        fd.kind = kind;
        fd.clause = ExprSnippet(clause_node);
        fd.bindings = binds;
        if (r == 2) {
            fd.reason_code = "RLIMIT_SPLIT_OR_OPAQUE";
            fd.callee_qname = !callee_override.empty() ? callee_override : heaviest_callee.second;
            fd.repair_hint = fd.callee_qname.empty()
                ? "split helper or annotate heavy pure helper with @z3::opaque + ensures"
                : cat("mark ", fd.callee_qname, " with @z3::opaque and explicit ensures, or split the function");
        } else if (r == 3) {
            fd.reason_code = "UNMODELED_FLOAT_OR_NONLINEAR";
            fd.callee_qname = callee_override;
            fd.repair_hint = (clause_node && HasFloatOrNonLinear(clause_node))
                ? "replace floating-point/non-linear expression with integer/bitvector bounds or move check to runtime"
                : "clause uses unmodeled construct; isolate behind a typed integer precondition";
        } else {
            string blamed_opaque = callee_override.empty() ? FindOpaqueOriginInAst(clause_ast) : string();
            if (!callee_override.empty()) {
                fd.reason_code = "OPAQUE_CALLEE_MISSING_ENSURES";
                fd.callee_qname = callee_override;
                fd.repair_hint = cat("strengthen ensures on ", callee_override, " or add a caller requires");
            } else if (!blamed_opaque.empty()) {
                fd.reason_code = "OPAQUE_CALLEE_MISSING_ENSURES";
                fd.callee_qname = blamed_opaque;
                fd.repair_hint = cat("add ensures postcondition to @z3::opaque callee ", fd.callee_qname);
            } else {
                fd.reason_code = "MISSING_REQUIRES";
                fd.repair_hint = "add or strengthen function requires precondition or local guard";
            }
        }
        failures.push_back(std::move(fd));
    }

    set<IfExpr *> DryRun(Node *body) {
        set<IfExpr *> refuted;
        dry = &refuted;
        auto saved_rl = rlimit;
        if (rlimit > 250000u) rlimit = 250000u;
        st = State {};
        steps = 0;
        inl = 0;
        try { Exec(body); } catch (OutOfBudget &) {}
        rlimit = saved_rl;
        dry = nullptr;
        return refuted;
    }

    static TType Flip(TType op) {
        switch (op) {
            case T_LT: return T_LTEQ;   case T_LTEQ: return T_LT;
            case T_GT: return T_GTEQ;   case T_GTEQ: return T_GT;
            case T_EQ: return T_NEQ;    case T_NEQ: return T_EQ;
            case T_PLUS: return T_MINUS; case T_MINUS: return T_PLUS;
            case T_MUL: return T_PLUS;  case T_DIV: return T_MUL;  case T_MOD: return T_PLUS;
            case T_BITAND: return T_BITOR; case T_BITOR: return T_BITAND; case T_XOR: return T_BITOR;
            case T_SHL: return T_SHR;   case T_SHR: return T_SHL;
            case T_ANDAND: return T_OROR; case T_OROR: return T_ANDAND;
            default: return op;
        }
    }

    // Mutants of the specializations whose own function has clauses (at -O0 each is its own
    // body); sites inside the clauses' checks are not mutated.
    void Mutate() {
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->live || !sp->body || !sp->sf) continue;
            bool is_std = ast.StdlibFile(sp->sf->line.fileidx);
            bool has_body_spec = !sp->sf->ensures_.empty();
            if (!has_body_spec && !is_std) {
                function<void(Node *)> scan_linv = [&](Node *x) {
                    if (!x || has_body_spec) return;
                    if (auto i = Is<IfExpr>(x); i && (i->contract == 2 || i->contract == 3)) { has_body_spec = true; return; }
                    x->Children(scan_linv);
                };
                scan_linv(sp->body);
            }
            if (!has_body_spec) continue;
            vector<Node *> sites;
            struct Del { Node *s; Block *blk; size_t at; };
            vector<Del> dels;   // statements a mutant deletes: a call, an assignment, a ++ or --
            function<void(Node *)> walk = [&](Node *x) {
                if (!x) return;
                if (auto i = Is<IfExpr>(x); i && i->contract) return;
                if (auto cl = Is<Call>(x); cl && cl->req != nullptr) return;
                if (auto blk = Is<Block>(x))
                    for (size_t k = 0; k < blk->stmts.size(); k++) {
                        auto st0 = blk->stmts[k];
                        auto cl = Is<Call>(st0);
                        if ((cl && cl->builtin != B_ABORT && cl->builtin != B_EXIT && cl->builtin != B_ASSERT) ||
                            Is<Assign>(st0) || Is<IncDec>(st0))
                            dels.push_back({ st0, blk, k });
                    }
                if (auto b = Is<Binary>(x); b && Flip(b->op) != b->op) sites.push_back(x);
                if (Is<IntLit>(x) || Is<BoolLit>(x)) sites.push_back(x);
                if (auto u = Is<Unary>(x); u && (u->op == T_NOT || u->op == T_BITNOT || u->op == T_MINUS))
                    sites.push_back(x);
                if (auto i = Is<IfExpr>(x); i && !i->contract && !i->lowered) {
                    auto cb = Is<Binary>(i->cond);
                    if (!cb || Flip(cb->op) == cb->op) sites.push_back(x);
                }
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
            if (!sites.empty() || !dels.empty()) clauses(sp->body);
            else if (!is_std) {
                mut_zero_site_fns++;
                auto &fl = sp->sf->line;
                vitems.push_back({ fl.fileidx, fl.line, fl.col, "goose/mutant/zero-sites", "warning",
                                   cat("contracted fn `", sp->sf->qname, "` has 0 mutable sites for --contracts-mutate") });
                if (report) {
                    auto file = fl.fileidx >= 0 && fl.fileidx < (int)ast.sources.size() ? ast.sources[fl.fileidx].first.c_str() : "?";
                    fprintf(out, "mutant %s:%d:%d: warning: contracted fn `%.*s` has 0 mutable sites\n",
                            file, fl.line, fl.col, (int)sp->sf->qname.size(), sp->sf->qname.data());
                }
                continue;
            }
            auto base = DryRun(sp->body);
            // One mutant: the clause failures it caused that the body did not have, reported per clause.
            auto judge = [&](Node *s, const string &what, const set<IfExpr *> &got) {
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
                    fprintf(out, "mutant %s:%d:%d: %s %s%s\n", file, l.line, l.col, what.c_str(),
                            killed ? "killed" : "survived", lines.c_str());
                }
            };
            for (auto s : sites) {
                string what;
                set<IfExpr *> got;
                if (auto b = Is<Binary>(s)) {
                    auto old = b->op;
                    b->op = Flip(old);
                    what = cat(TName(old), " to ", TName(b->op));
                    got = DryRun(sp->body);
                    b->op = old;
                } else if (auto lit = Is<IntLit>(s)) {
                    auto oldval = lit->val;
                    lit->val = oldval + 1;
                    what = cat(to_string(oldval), " to ", to_string(oldval + 1));
                    got = DryRun(sp->body);
                    lit->val = oldval;
                } else if (auto bl = Is<BoolLit>(s)) {
                    auto oldval = bl->val;
                    bl->val = !oldval;
                    what = oldval ? "true to false" : "false to true";
                    got = DryRun(sp->body);
                    bl->val = oldval;
                } else if (auto u = Is<Unary>(s)) {
                    mutate_skip_unary = u;
                    what = cat("drop unary ", TName(u->op));
                    got = DryRun(sp->body);
                    mutate_skip_unary = nullptr;
                } else if (auto ife = Is<IfExpr>(s)) {
                    mutate_flip_if = ife;
                    what = "invert if condition";
                    got = DryRun(sp->body);
                    mutate_flip_if = nullptr;
                }
                judge(s, what, got);
            }
            for (auto &d : dels) {
                d.blk->stmts.erase(d.blk->stmts.begin() + d.at);
                auto got = DryRun(sp->body);
                d.blk->stmts.insert(d.blk->stmts.begin() + d.at, d.s);
                judge(d.s, Is<Call>(d.s) ? "delete call" : Is<Assign>(d.s) ? "delete assignment" : "delete increment", got);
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

    // ---- modular calls

    using CK = tuple<int, int, int>;   // a clause's place: file, line, column
    static CK KeyOf(Node *i) { auto &l = i->Origin()->line; return { l.fileidx, l.line, l.col }; }

    // A function's clauses as formulas over placeholder constants: S1 for the state at entry
    // (parameters, globals, array lengths; every `old` snapshot is already a formula over
    // those), S2 for the state at return. A call substitutes the placeholders.
    struct Contract {
        struct Req { CK key; Z3_ast f; };
        struct Ens { Z3_ast f; VarDef *rv; };   // rv: the `result` variable of the return it was read at
        vector<Req> req;
        vector<Ens> ens;
        map<VarDef *, Z3_ast> v1, v2, l1, l2;   // value / length placeholders, at entry / at return
        map<pair<VarDef *, int>, Z3_ast> f1, f2, fl1, fl2; // POD struct field / flen placeholders
        vector<Z3_ast> c1, c2;                  // every constant either evaluation made
        set<VarDef *> olds;                     // the `old` snapshot variables (their v1 is a formula)
        set<VarDef *> unstable;                 // parameters the body may write
        int selfcalls = 0;                      // calls to itself before the optimizer (a tail-call loop has fewer)
        bool has_uf = false;                    // CP-138a: true if any req/ens formula uses a UF
    };
    map<FnSpec *, Contract> contracts;
    vector<Z3_ast> *freshlog = nullptr;   // while reading clauses: where the constants made go
    bool snapping = false;

    static bool HasClauses(FnSpec *sp) {
        return sp && sp->sf && !sp->isfunval && !sp->lexparent &&
               (sp->body || sp->sf->isextern) &&
               (!sp->sf->requires_.empty() || !sp->sf->ensures_.empty() ||
                sp->sf->clause != nullptr || !sp->promises.empty());
    }
    static bool AnyClauses(Ast &ast) {
        for (auto sp : ast.fnspecs) {
            if (!HasClauses(sp)) continue;
            // Stdlib upstream `clause`/`promises` alone do not wake Z3 on contract-free programs;
            // when Z3 is active, `Snapshot()` still snapshots them via `HasClauses(sp)`.
            if (!sp->sf->requires_.empty() || !sp->sf->ensures_.empty() ||
                !ast.StdlibFile(sp->sf->line.fileidx))
                return true;
        }
        return false;
    }

    void TranslateContractsTo(ContractProver &w) const {
        auto tr = [&](Z3_ast a) -> Z3_ast { return a ? Z3_translate(c, a, w.c) : nullptr; };
        w.contracts.clear();
        for (const auto &[sp, k] : contracts) {
            Contract nk;
            nk.req.reserve(k.req.size());
            for (const auto &r : k.req) nk.req.push_back({ r.key, tr(r.f) });
            nk.ens.reserve(k.ens.size());
            for (const auto &e : k.ens) nk.ens.push_back({ tr(e.f), e.rv });
            for (const auto &[vd, a] : k.v1) nk.v1[vd] = tr(a);
            for (const auto &[vd, a] : k.v2) nk.v2[vd] = tr(a);
            for (const auto &[vd, a] : k.l1) nk.l1[vd] = tr(a);
            for (const auto &[vd, a] : k.l2) nk.l2[vd] = tr(a);
            for (const auto &[kf, a] : k.f1) nk.f1[kf] = tr(a);
            for (const auto &[kf, a] : k.f2) nk.f2[kf] = tr(a);
            for (const auto &[kf, a] : k.fl1) nk.fl1[kf] = tr(a);
            for (const auto &[kf, a] : k.fl2) nk.fl2[kf] = tr(a);
            nk.c1.reserve(k.c1.size());
            for (auto a : k.c1) nk.c1.push_back(tr(a));
            nk.c2.reserve(k.c2.size());
            for (auto a : k.c2) nk.c2.push_back(tr(a));
            nk.olds = k.olds;
            nk.unstable = k.unstable;
            nk.selfcalls = k.selfcalls;
            nk.has_uf = k.has_uf;
            w.contracts.emplace(sp, std::move(nk));
        }
    }

    // Reads the clauses of every function that has some, on the typechecked bodies before the
    // optimizer rewrites them. Also snapshots pre-Opt/pre-Z3 semantic AST hashes for LSP CAS badges.
    void Snapshot() {
        ast.SnapshotPreOptFnHashes();
        for (auto sp : ast.fnspecs) {
            if (!HasClauses(sp)) continue;
            auto &k = contracts[sp];
            set<IfExpr *> sink;   // index checks in a clause are read, not judged
            dry = &sink;
            snapping = true;
            try {
                ReadClauses(sp, k);
            } catch (OutOfBudget &) {
                contracts.erase(sp);
            }
            snapping = false;
            dry = nullptr;
            freshlog = nullptr;
        }
        st = State {};
    }

    // A clause names only the parameters, `result`, `old` snapshots and globals: any other
    // name (a local the clause happened to see) leaves the clause unread.
    static bool OnlyNames(Node *cond, const set<VarDef *> &ok) {
        auto good = true;
        function<void(Node *)> walk = [&](Node *x) {
            if (!x || !good) return;
            if (auto id = Is<Ident>(x); id && id->vdef && !id->vdef->isglobal && !ok.count(id->vdef)) good = false;
            x->Children(walk);
        };
        walk(cond);
        return good;
    }

    void ReadClauses(FnSpec *sp, Contract &k) {
        set<VarDef *> names(sp->params.begin(), sp->params.end());
        st = State {};
        steps = 0;
        freshlog = &k.c1;
        if (sp->sf->isextern) {
            for (auto p : sp->params) {
                if (!p || !p->type) continue;
                if (auto si = StructInstOf(p->type)) PreSeedPodStruct(si, p);
            }
            for (auto q : sp->ext_requires) {
                auto &l = q->Origin()->line;
                Z3_ast f = OnlyNames(q, names) ? E(q) : nullptr;
                k.req.push_back({ { l.fileidx, l.line, l.col }, IsBool(f) ? f : nullptr });
            }
            k.v1 = st.vals;
            k.l1 = st.lens;
            k.f1 = st.fields;
            k.fl1 = st.flens;
            st = State {};
            freshlog = &k.c2;
            for (auto p : sp->params) {
                if (!p || !p->type) continue;
                if (auto si = StructInstOf(p->type)) PreSeedPodStruct(si, p);
            }
            if (sp->ext_result) {
                if (auto si = StructInstOf(sp->ext_result->type)) PreSeedPodStruct(si, sp->ext_result);
            }
            auto ok = names;
            if (sp->ext_result) ok.insert(sp->ext_result);
            for (auto q : sp->ext_ensures) {
                if (!OnlyNames(q, ok)) continue;
                if (auto f = E(q); IsBool(f)) k.ens.push_back({ f, sp->ext_result });
            }
            k.v2 = st.vals;
            k.l2 = st.lens;
            k.f2 = st.fields;
            k.fl2 = st.flens;
            for (auto p : sp->params)
                if (p && p->type && p->type->kind == TY_REF) k.unstable.insert(p);
            return;
        }
        auto preseed_params = [&]() {
            for (auto p : sp->params) {
                if (!p || !p->type) continue;
                auto pt = p->type;
                if (pt->kind == TY_REF && pt->ref) pt = pt->ref->sub;
                if (pt && SortOf(pt)) ValOf(p);
                if (pt && (pt->kind == TY_SLICE || pt->kind == TY_ARRAY)) {
                    LenOf(p);
                    TypeExpr *et = pt->kind == TY_SLICE ? pt->sub : (pt->arr ? pt->arr->sub : nullptr);
                    if (auto es = SortOf(et)) ArrayOf(p, es);
                }
                if (auto si = StructInstOf(p->type)) PreSeedPodStruct(si, p);
            }
        };
        preseed_params();
        vector<Z3_ast> clause_conjs;
        CK clause_ck {};
        bool clause_has_unmodeled = false;
        for (auto s0 : sp->body->stmts) {
            if (auto d = Is<VarDecl>(s0); d && d->synthetic_header) continue;
            if (auto i = Is<IfExpr>(s0); i && i->contract == 1) {
                if (OnlyNames(i->cond, names)) {
                    auto f = E(i->cond);
                    if (IsBool(f)) k.req.push_back({ KeyOf(i), f });
                    else if (sp->sf && sp->sf->checkfree) k.req.push_back({ KeyOf(i), nullptr });
                } else if (sp->sf && sp->sf->checkfree) {
                    k.req.push_back({ KeyOf(i), nullptr });
                }
                continue;
            }
            if (auto cl = Is<Call>(s0); cl && cl->builtin == B_ASSERT && cl->req != nullptr && cl->args.size() == 1) {
                if (clause_conjs.empty() && !clause_has_unmodeled) clause_ck = KeyOf(cl);
                if (OnlyNames(cl->args[0], names)) {
                    auto f = E(cl->args[0]);
                    if (IsBool(f)) clause_conjs.push_back(f);
                    else clause_has_unmodeled = true;
                } else {
                    clause_has_unmodeled = true;
                }
                continue;
            }
            if (auto d = Is<VarDecl>(s0); d && d->defs.size() == 1 && d->inits.size() == 1 && d->defs[0] &&
                                          d->defs[0]->name.substr(0, 5) == "__old") {
                k.olds.insert(d->defs[0]);
                names.insert(d->defs[0]);
                StructVal osv;
                if (StructInstOf(d->defs[0]->type) && EvalStructExpr(d->inits[0], osv)) BindStructVal(d->defs[0], osv);
                else if (auto v = E(d->inits[0])) st.vals[d->defs[0]] = v;
                continue;
            }
            break;
        }
        if (clause_has_unmodeled) {
            if (sp->sf && (sp->sf->checkfree || sp->sf->abortfree)) k.req.push_back({ clause_ck, nullptr });
        } else if (!clause_conjs.empty()) {
            Z3_ast all = clause_conjs.size() == 1
                             ? clause_conjs[0]
                             : Z3_mk_and(c, (unsigned)clause_conjs.size(), clause_conjs.data());
            k.req.push_back({ clause_ck, all });
        }
        k.v1 = st.vals;
        k.l1 = st.lens;
        k.f1 = st.fields;
        k.fl1 = st.flens;
        if (st.has_uf) k.has_uf = true;
        st = State {};
        freshlog = &k.c2;
        preseed_params();
        for (auto o : k.olds) {
            if (auto it = k.v1.find(o); it != k.v1.end()) st.vals[o] = it->second;
            for (auto it = k.f1.lower_bound({ o, 0 }); it != k.f1.end() && it->first.first == o; ++it)
                st.fields[it->first] = it->second;
            for (auto it = k.fl1.lower_bound({ o, 0 }); it != k.fl1.end() && it->first.first == o; ++it)
                st.flens[it->first] = it->second;
        }
        set<CK> seen;
        auto nonvoid = !sp->rets.empty();
        function<void(Node *)> ends = [&](Node *x) {
            if (!x || Is<FnDecl>(x) || Is<FunVal>(x)) return;
            if (auto b = Is<Block>(x)) {
                VarDef *rv = nullptr;
                if (nonvoid && !b->stmts.empty())
                    if (auto d = Is<VarDecl>(b->stmts[0]); d && d->defs.size() == 1 && d->defs[0] && d->defs[0]->name == "result")
                        rv = d->defs[0];
                if (rv) {
                    if (auto rsi = StructInstOf(rv->type)) PreSeedPodStruct(rsi, rv);
                }
                for (auto s0 : b->stmts) {
                    auto i = Is<IfExpr>(s0);
                    if (!i || i->contract != 2 || seen.count(KeyOf(i)) || (nonvoid && !rv)) continue;
                    auto ok = names;
                    if (rv) ok.insert(rv);
                    if (!OnlyNames(i->cond, ok)) continue;
                    if (auto f = E(i->cond); IsBool(f)) {
                        k.ens.push_back({ f, rv });
                        seen.insert(KeyOf(i));
                    }
                }
            }
            x->Children(ends);
        };
        ends(sp->body);
        if (!sp->promises.empty() && sp->rets.size() <= 1) {
            VarDef *rv = (!sp->results.empty() && sp->results[0]) ? sp->results[0] : nullptr;
            auto ok = names;
            if (rv) ok.insert(rv);
            for (auto &pr : sp->promises) {
                if (!pr.cond || !OnlyNames(pr.cond, ok)) continue;
                if (auto f = E(pr.cond); IsBool(f)) k.ens.push_back({ f, rv });
            }
        }
        k.v2 = st.vals;
        k.l2 = st.lens;
        k.f2 = st.fields;
        k.fl2 = st.flens;
        if (st.has_uf) k.has_uf = true;
        // What the body may write of its parameters: a clause sees the value at return, which
        // is the argument only where the body leaves the parameter alone.
        function<void(Node *)> writes = [&](Node *x) {
            if (!x) return;
            auto mark = [&](Node *place) { if (auto v = RootVar(place); v && v->isparam) k.unstable.insert(v); };
            if (auto a = Is<Assign>(x)) mark(a->lval);
            if (auto d = Is<IncDec>(x)) mark(d->lval);
            if (auto u = Is<Unary>(x); u && u->op == T_BITAND) mark(u->child);
            if (auto d = Is<VarDecl>(x); d && d->byref) for (auto init : d->inits) mark(init);
            if (auto cl = Is<Call>(x)) {
                if (cl->spec == sp) k.selfcalls++;
                if (cl->builtin != B_TUPLE_CTOR) {
                    auto b = cl->builtin;
                    bool mut_builtin = (b >= 0 && b != B_LEN && b != B_CAP && b != B_ASSERT &&
                                        b != B_LIKELY && b != B_UNLIKELY && b != B_SELECT &&
                                        b != B_CT_MASK && b != B_CT_SELECT &&
                                        b != B_CPU_PAUSE && b != B_PREFETCH_READ && b != B_PREFETCH_WRITE);
                    if (auto dot = Is<Dot>(cl->callee); dot && dot->obj) {
                        if (mut_builtin || (dot->obj->exprtype && ContainsRefOrSlice(dot->obj->exprtype)) ||
                            (b < 0 && (!pure || !cl->spec || !pure->IsPure(cl->spec))))
                            mark(dot->obj);
                    }
                    for (auto a : cl->ArgNodes()) {
                        auto u = Is<Unary>(a);
                        bool by_addr = u && u->op == T_BITAND;
                        if (by_addr || mut_builtin || (a && a->exprtype && ContainsRefOrSlice(a->exprtype)))
                            mark(a);
                    }
                }
            }
            x->Children(writes);
        };
        writes(sp->body);
    }

    // Is the call modular: a direct call of a function with clauses, whose effects are known?
    struct Site { Contract *k; const BceEffects *ef; vector<Node *> an; };
    map<FnSpec *, bool> trusted;
    map<FnSpec *, int8_t> rec_consistent; // 0: unchecked, 1: SAT, -1: UNSAT (contradictory ensures)
    map<pair<FnSpec *, FnSpec *>, bool> reach_cache;
    bool CanReachSpec(FnSpec *from, FnSpec *target) {
        if (!from || !target) return false;
        if (from == target) return true;
        auto key = make_pair(from, target);
        if (auto it = reach_cache.find(key); it != reach_cache.end()) return it->second;
        vector<FnSpec *> work = { from };
        set<FnSpec *> vis = { from };
        bool hit = false;
        while (!work.empty() && !hit) {
            auto s = work.back();
            work.pop_back();
            if (!s || !s->body) continue;
            function<void(Node *)> scan = [&](Node *x) {
                if (!x || hit) return;
                if (auto cl = Is<Call>(x); cl && cl->builtin < 0) {
                    auto add_c = [&](FnSpec *cal) {
                        if (!cal) return;
                        if (cal == target) { hit = true; return; }
                        if (vis.insert(cal).second) work.push_back(cal);
                    };
                    add_c(cl->spec);
                    for (auto d : cl->dispatch) add_c(d);
                }
                RunChildren(x, scan);
            };
            scan(s->body);
        }
        return reach_cache[key] = hit;
    }
    bool CheckRecursiveConsistency(FnSpec *sp, Contract &k) {
        if (!sp || k.ens.empty()) return true;
        auto it = rec_consistent.find(sp);
        if (it != rec_consistent.end()) return it->second > 0;
        auto s = Z3_mk_solver_for_logic(c, qf_aufbv_sym);
        Z3_solver_inc_ref(c, s);
        auto p = Z3_mk_params(c);
        Z3_params_inc_ref(c, p);
        Z3_params_set_uint(c, p, rlimit_sym, min(rlimit, 200000u));
        Z3_solver_set_params(c, s, p);
        for (auto &rq : k.req) if (rq.f) Z3_solver_assert(c, s, rq.f);
        for (auto &en : k.ens) if (en.f) Z3_solver_assert(c, s, en.f);
        for (auto &[v, ph1] : k.v1) {
            if (!v || k.unstable.count(v) || k.olds.count(v)) continue;
            if (auto it2 = k.v2.find(v); it2 != k.v2.end() && SameSort(ph1, it2->second))
                Z3_solver_assert(c, s, Z3_mk_eq(c, ph1, it2->second));
        }
        auto r = Z3_solver_check(c, s);
        Z3_params_dec_ref(c, p);
        Z3_solver_dec_ref(c, s);
        bool ok = (r != Z3_L_FALSE);
        rec_consistent[sp] = ok ? 1 : -1;
        return ok;
    }
    Z3_ast EvalDecreasesAtom(string_view tok, FnSpec *sp, const vector<Z3_ast> *av,
                             const vector<Z3_ast> *entrylen, const vector<StructVal> *asv,
                             const vector<Node *> *an_nodes, bool &is_uns, bool &is_nonneg_lit) {
        is_nonneg_lit = false;
        while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1);
        while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1);
        if (tok.empty()) return nullptr;
        if ((tok[0] >= '0' && tok[0] <= '9') || (tok[0] == '-' && tok.size() > 1 && tok[1] >= '0' && tok[1] <= '9')) {
            string s(tok);
            char *end = nullptr;
            long long v = strtoll(s.c_str(), &end, 10);
            if (end && *end == 0) {
                is_uns = false;
                is_nonneg_lit = (v >= 0);
                return Z3_mk_int64(c, v, Z3_mk_bv_sort(c, 64));
            }
        }
        auto dot = tok.find('.');
        string_view base = dot == string_view::npos ? tok : tok.substr(0, dot);
        string_view memb = dot == string_view::npos ? string_view() : tok.substr(dot + 1);
        for (size_t j = 0; j < sp->params.size(); j++) {
            auto pm = sp->params[j];
            if (!pm || pm->name != base) continue;
            auto pt = pm->type;
            if (pt && pt->kind == TY_REF && pt->ref) pt = pt->ref->sub;
            if (memb.empty()) {
                if (!pt || !IsIntT(pt)) return nullptr;
                is_uns = IsUnsigned(pt->intstorage);
                if (av) return j < av->size() && IsBv((*av)[j]) ? (*av)[j] : nullptr;
                return ValOf(pm);
            }
            if (memb == "len") {
                is_uns = false;
                if (entrylen) {
                    if (j < entrylen->size() && IsBv((*entrylen)[j])) return (*entrylen)[j];
                    if (an_nodes && j < an_nodes->size()) {
                        auto le = LenOfExpr((*an_nodes)[j]);
                        if (IsBv(le)) return le;
                    }
                    return nullptr;
                }
                return LenOf(pm);
            }
            if (auto si = StructInstOf(pm->type)) {
                for (int fi = 0; fi < (int)si->st->fields.size() && fi < (int)si->ftypes.size(); fi++) {
                    if (si->st->fields[fi].name == memb && IsIntT(si->ftypes[fi])) {
                        is_uns = IsUnsigned(si->ftypes[fi]->intstorage);
                        if (asv && j < asv->size()) {
                            auto it = (*asv)[j].fields.find(fi);
                            return it != (*asv)[j].fields.end() && IsBv(it->second) ? it->second : nullptr;
                        }
                        return FieldOf(pm, fi, si->ftypes[fi]);
                    }
                }
            }
            return nullptr;
        }
        return nullptr;
    }
    Z3_ast EvalDecreasesExpr(string_view expr, FnSpec *sp, const vector<Z3_ast> *av,
                             const vector<Z3_ast> *entrylen, const vector<StructVal> *asv,
                             const vector<Node *> *an_nodes, bool &is_uns) {
        while (!expr.empty() && (expr.front() == ' ' || expr.front() == '\t')) expr.remove_prefix(1);
        while (!expr.empty() && (expr.back() == ' ' || expr.back() == '\t')) expr.remove_suffix(1);
        if (expr.size() >= 2 && expr.front() == '(' && expr.back() == ')') {
            int d = 0;
            bool wraps = true;
            for (size_t i = 0; i + 1 < expr.size(); i++) {
                if (expr[i] == '(') d++;
                else if (expr[i] == ')') { d--; if (d == 0) { wraps = false; break; } }
            }
            if (wraps) return EvalDecreasesExpr(expr.substr(1, expr.size() - 2), sp, av, entrylen, asv, an_nodes, is_uns);
        }
        int depth = 0;
        for (size_t i = expr.size(); i-- > 1;) {
            if (expr[i] == ')') depth++;
            else if (expr[i] == '(') depth--;
            else if (depth == 0 && (expr[i] == '-' || expr[i] == '+')) {
                char op = expr[i];
                bool lu = false, ru = false, ll = false, rl = false;
                auto lsub = expr.substr(0, i), rsub = expr.substr(i + 1);
                auto lv = EvalDecreasesAtom(lsub, sp, av, entrylen, asv, an_nodes, lu, ll);
                if (!lv) lv = EvalDecreasesExpr(lsub, sp, av, entrylen, asv, an_nodes, lu);
                auto rv = EvalDecreasesAtom(rsub, sp, av, entrylen, asv, an_nodes, ru, rl);
                if (!rv) rv = EvalDecreasesExpr(rsub, sp, av, entrylen, asv, an_nodes, ru);
                if (!IsBv(lv) || !IsBv(rv)) return nullptr;
                unsigned lw = Width(lv), rw = Width(rv);
                if (lw < rw) lv = lu ? Z3_mk_zero_ext(c, rw - lw, lv) : Z3_mk_sign_ext(c, rw - lw, lv);
                else if (rw < lw) rv = (ru || rl) ? Z3_mk_zero_ext(c, lw - rw, rv) : Z3_mk_sign_ext(c, lw - rw, rv);
                is_uns = (lu && (ru || rl)) || (ru && ll);
                return op == '-' ? Z3_mk_bvsub(c, lv, rv) : Z3_mk_bvadd(c, lv, rv);
            }
        }
        bool dummy_lit = false;
        return EvalDecreasesAtom(expr, sp, av, entrylen, asv, an_nodes, is_uns, dummy_lit);
    }
    bool Trusted(FnSpec *sp, Contract &k) {
        if (sp->sf && sp->sf->isextern) return true;
        auto it = trusted.find(sp);
        if (it != trusted.end()) return it->second;
        auto n = 0;
        function<void(Node *)> walk = [&](Node *x) {
            if (!x) return;
            if (auto cl = Is<Call>(x); cl && cl->spec == sp) n++;
            x->Children(walk);
        };
        walk(sp->body);
        return trusted[sp] = n == k.selfcalls;   // fewer: the optimizer turned a tail call into a loop
    }
    bool SiteOf(Call *call, Site &s) {
        auto sp = call->spec;
        if (!bce || !sp || call->builtin >= 0 || !call->dispatch.empty() || !call->fvremap.empty() || call->trailing)
            return false;
        auto kit = contracts.find(sp);
        auto eit = bce->effects.find(sp);
        if (kit == contracts.end() || eit == bce->effects.end() || !Trusted(sp, kit->second)) return false;
        s.k = &kit->second;
        s.ef = &eit->second;
        s.an = call->ValueArgNodes();
        return s.an.size() == sp->params.size();
    }

    // `54A-Z3-DBC-CHECK-DEEP`: Closed-set dynamic dispatch (`Call::dispatch`) unioned `bce.effects`
    // and sound modular DbC reasoning (contravariant all-arms `requires` + covariant disjunctive `ensures`).
    bool UnionDispatchEffects(Call *call, BceEffects &out_ef, vector<Node *> &out_an) {
        if (!bce || !call || call->builtin >= 0 || call->dispatch.empty() || !call->fvremap.empty() || call->trailing)
            return false;
        out_an = call->ValueArgNodes();
        out_ef = BceEffects {};
        for (auto d : call->dispatch) {
            if (!d || !d->sf || d->params.size() != out_an.size()) return false;
            auto eit = bce->effects.find(d);
            if (eit == bce->effects.end()) return false;
            out_ef.Merge(eit->second);
        }
        return true;
    }

    Z3_ast DispatchCall(Call *call, const BceEffects &union_ef, const vector<Node *> &an) {
        vector<Z3_ast> av;
        vector<VarDef *> root;
        vector<StructVal> asv(an.size());
        for (size_t j = 0; j < an.size(); j++) {
            auto a = an[j];
            av.push_back(E(a));
            auto id = Is<Ident>(StripRef(a));
            auto rv = id && id->vdef ? Target(id->vdef) : nullptr;
            root.push_back(rv);
            if (rv && StructInstOf(rv->type)) CaptureStructVal(rv, asv[j]);
            else if (last_snode == a && last_sval.si) asv[j] = last_sval;
        }
        VerifySealedCallArgs(call);
        vector<Z3_ast> entrylen(an.size(), nullptr);
        for (size_t j = 0; j < an.size(); j++)
            if (root[j]) entrylen[j] = LenOf(root[j]);

        // Phase 1 (Pre-call): discharge EVERY unique reachable dispatch arm's requires (contravariant soundness).
        vector<FnSpec *> unique_arms;
        set<FnSpec *> seen_arms;
        for (auto d : call->dispatch)
            if (d && seen_arms.insert(d).second) unique_arms.push_back(d);
        struct ArmPrep {
            FnSpec *sp = nullptr;
            Contract *k = nullptr;
            bool ok_for_ens = false;
            bool tainted = false;
            pair<int, int> taint_loc = { 0, 0 };
            vector<Z3_ast> from, to;
            set<Z3_ast> mapped;
        };
        vector<ArmPrep> preps(unique_arms.size());
        for (size_t di = 0; di < unique_arms.size(); di++) {
            auto sp = unique_arms[di];
            auto &ap = preps[di];
            ap.sp = sp;
            auto kit = contracts.find(sp);
            if (kit == contracts.end() || !Trusted(sp, kit->second)) {
                if (!dry && sp->sf && sp->sf->checkfree && !sp->sf->requires_.empty()) {
                    ReportCheckfreeReqError(call->line,
                        cat("call to checkfree fn `", sp->sf->qname,
                            "` fails to discharge requires (unmodeled contract)"));
                }
                continue;
            }
            auto &k = kit->second;
            ap.k = &k;
            auto add = [&](Z3_ast ph, Z3_ast val) {
                if (!ap.mapped.insert(ph).second) return;
                ap.from.push_back(ph);
                ap.to.push_back(val ? val : FreshLike(ph));
            };
            for (auto &[v, ph] : k.v1) {
                if (k.olds.count(v)) continue;
                auto j = ParamIndex(sp, v);
                add(ph, j >= 0 ? (SameSort(av[j], ph) ? av[j] : nullptr) : v->isglobal ? ValOf(v) : nullptr);
            }
            for (auto &[v, ph] : k.l1) {
                auto j = ParamIndex(sp, v);
                Z3_ast val = j >= 0 ? entrylen[j] : v->isglobal ? LenOf(Target(v)) : nullptr;
                add(ph, val ? val : FreshLen());
            }
            for (auto &[vf, ph] : k.f1) {
                auto [v, fi] = vf;
                if (k.olds.count(v)) continue;
                auto j = ParamIndex(sp, v);
                Z3_ast val = nullptr;
                if (j >= 0) {
                    auto it = asv[j].fields.find(fi);
                    if (it != asv[j].fields.end() && SameSort(it->second, ph)) val = it->second;
                } else if (v->isglobal) {
                    auto si = StructInstOf(v->type);
                    if (si && fi >= 0 && fi < (int)si->ftypes.size())
                        val = FieldOf(Target(v), fi, si->ftypes[fi]);
                }
                add(ph, val);
            }
            for (auto &[vf, ph] : k.fl1) {
                auto [v, fi] = vf;
                if (k.olds.count(v)) continue;
                auto j = ParamIndex(sp, v);
                Z3_ast val = nullptr;
                if (j >= 0) {
                    auto it = asv[j].flens.find(fi);
                    if (it != asv[j].flens.end()) val = it->second;
                } else if (v->isglobal) {
                    val = FieldLenOf(Target(v), fi);
                }
                add(ph, val ? val : FreshLen());
            }
            for (auto ph : k.c1) add(ph, nullptr);
            auto subst = [&](Z3_ast f) {
                return ap.from.empty() ? f : Z3_substitute(c, f, (unsigned)ap.from.size(), ap.from.data(), ap.to.data());
            };
            bool all_req_ok = true;
            for (size_t ri = 0; ri < k.req.size(); ri++) {
                auto &r = k.req[ri];
                auto f = r.f ? subst(r.f) : nullptr;
                bool ok = f != nullptr;
                bool req_admitted = false;
                if (!dry) ok = JudgeSite(call, sp, r.key, f, &req_admitted, (int)ri);
                else if (sp->sf->isextern) ok = (f && Query(f, nullptr) == 0);
                if (req_admitted) {
                    ap.tainted = true;
                    if (!st.unproved_assert_pc_ids.empty()) ap.taint_loc = st.unproved_assert_pc_ids.begin()->second;
                }
                if (!ok) all_req_ok = false;
            }
            bool is_rec = (sp == cur) || (cur && CanReachSpec(sp, cur));
            bool rec_bad = false;
            if (is_rec) {
                if (!dry && cur && cur->sf) partial_recursive_fns.push_back(string(cur->sf->qname));
                if (!CheckRecursiveConsistency(sp, k)) rec_bad = true;
            }
            if (IsZ3Opaque(sp) && !opaque_proved.count(sp)) {
                ap.tainted = true;
                if (sp->sf) ap.taint_loc = { sp->sf->line.fileidx, sp->sf->line.line };
            }
            ap.ok_for_ens = !rec_bad && (!sp->sf->isextern || all_req_ok) && !k.ens.empty();
            if (k.has_uf) st.has_uf = true;
        }

        // Phase 2: forget everything written by ANY arm using unioned `bce.effects` + per-arm mutable slice havoc!
        Site union_site;
        union_site.k = nullptr;
        union_site.ef = &union_ef;
        union_site.an = an;
        ForgetByEffects(union_site, nullptr, unique_arms.data(), unique_arms.size());

        // Phase 3: shared post-call result & ref-param symbols + disjunctive OR_d(arm_ens_d)!
        auto res = Fresh(call->exprtype, "dcall");
        Z3_ast reslen = nullptr;
        StructVal rsv;
        rsv.si = StructInstOf(call->exprtype);
        set<VarDef *> written;
        for (auto v : union_ef.vars) written.insert(v);
        for (auto v : union_ef.intvars) written.insert(v);
        auto wrote = [&](int j) { return union_ef.params.count(j) || union_ef.intparams.count(j); };
        for (size_t j = 0; j < an.size(); j++) if (wrote((int)j) && root[j]) written.insert(root[j]);
        set<VarDef *> dup_written_roots;
        for (size_t i = 0; i < an.size(); i++) {
            if (!root[i] || !ContainsRefOrSlice(an[i]->exprtype)) continue;
            for (size_t j = i + 1; j < an.size(); j++) {
                if (!root[j] || !ContainsRefOrSlice(an[j]->exprtype)) continue;
                if ((root[i] == root[j] || MayAlias(root[i], root[j])) && (wrote((int)i) || wrote((int)j))) {
                    dup_written_roots.insert(root[i]);
                    dup_written_roots.insert(root[j]);
                }
            }
        }
        vector<Z3_ast> post_param_val(an.size(), nullptr), post_param_len(an.size(), nullptr);
        for (size_t j = 0; j < an.size(); j++) {
            if (wrote((int)j) && root[j] && !dup_written_roots.count(root[j])) {
                if (auto pv = Fresh(root[j]->type, "dpost")) {
                    post_param_val[j] = pv;
                    st.vals[root[j]] = pv;
                }
                post_param_len[j] = FreshLen();
                st.lens[root[j]] = post_param_len[j];
            }
        }

        Z3_ast disj_ens = nullptr;
        bool any_tainted = false;
        pair<int, int> any_taint_loc = { 0, 0 };
        bool any_unconstrained = !dup_written_roots.empty();
        for (auto &ap : preps) {
            if (any_unconstrained) break;
            if (!ap.ok_for_ens || !ap.k) {
                any_unconstrained = true;
                break;
            }
            if (ap.tainted) { any_tainted = true; any_taint_loc = ap.taint_loc; }
            auto &k = *ap.k;
            auto sp = ap.sp;
            auto add = [&](Z3_ast ph, Z3_ast val) {
                if (!ap.mapped.insert(ph).second) return;
                ap.from.push_back(ph);
                ap.to.push_back(val ? val : FreshLike(ph));
            };
            for (auto &e : k.ens) {
                if (!e.rv) continue;
                if (auto it = k.v2.find(e.rv); it != k.v2.end()) add(it->second, res);
                if (auto it = k.l2.find(e.rv); it != k.l2.end()) {
                    if (!reslen) reslen = FreshLen();
                    add(it->second, reslen);
                }
                if (rsv.si) {
                    for (auto it = k.f2.lower_bound({ e.rv, 0 }); it != k.f2.end() && it->first.first == e.rv; ++it) {
                        int fi = it->first.second;
                        auto &rf = rsv.fields[fi];
                        if (!rf) rf = FreshLike(it->second);
                        add(it->second, rf);
                    }
                    for (auto it = k.fl2.lower_bound({ e.rv, 0 }); it != k.fl2.end() && it->first.first == e.rv; ++it) {
                        int fi = it->first.second;
                        auto &rfl = rsv.flens[fi];
                        if (!rfl) rfl = FreshLen();
                        add(it->second, rfl);
                    }
                }
            }
            auto stable = [&](int j) {
                auto t = sp->params[j]->type;
                if (t && (t->kind == TY_INT || t->kind == TY_BOOL ||
                          (t->kind == TY_STRUCT && !ContainsRefOrSlice(t)))) return true;
                return root[j] && !root[j]->isglobal && !written.count(root[j]) && !dup_written_roots.count(root[j]);
            };
            for (auto &[v, ph] : k.v2) {
                if (k.olds.count(v)) continue;
                auto j = ParamIndex(sp, v);
                Z3_ast val = nullptr;
                if (j >= 0) {
                    if (wrote(j)) val = (post_param_val[j] && SameSort(post_param_val[j], ph)) ? post_param_val[j] : nullptr;
                    else if (!k.unstable.count(v) && stable(j) && SameSort(av[j], ph)) val = av[j];
                } else if (v->isglobal) val = ValOf(v);
                add(ph, val);
            }
            for (auto &[v, ph] : k.l2) {
                auto j = ParamIndex(sp, v);
                Z3_ast val = nullptr;
                if (j >= 0) {
                    if (wrote(j)) val = post_param_len[j];
                    else if (!k.unstable.count(v) && stable(j)) val = entrylen[j];
                } else if (v->isglobal) val = LenOf(Target(v));
                add(ph, val ? val : FreshLen());
            }
            for (auto &[vf, ph] : k.f2) {
                auto [v, fi] = vf;
                if (k.olds.count(v)) continue;
                auto j = ParamIndex(sp, v);
                Z3_ast val = nullptr;
                if (j >= 0) {
                    if (!k.unstable.count(v) && stable(j)) {
                        auto it = asv[j].fields.find(fi);
                        if (it != asv[j].fields.end() && SameSort(it->second, ph)) val = it->second;
                    } else if (root[j] && !dup_written_roots.count(root[j])) {
                        auto si = StructInstOf(root[j]->type);
                        if (si && fi >= 0 && fi < (int)si->ftypes.size())
                            val = FieldOf(root[j], fi, si->ftypes[fi]);
                    }
                } else if (v->isglobal) {
                    auto si = StructInstOf(v->type);
                    if (si && fi >= 0 && fi < (int)si->ftypes.size())
                        val = FieldOf(Target(v), fi, si->ftypes[fi]);
                }
                add(ph, val);
            }
            for (auto &[vf, ph] : k.fl2) {
                auto [v, fi] = vf;
                if (k.olds.count(v)) continue;
                auto j = ParamIndex(sp, v);
                Z3_ast val = nullptr;
                if (j >= 0) {
                    if (!k.unstable.count(v) && stable(j)) {
                        auto it = asv[j].flens.find(fi);
                        if (it != asv[j].flens.end()) val = it->second;
                    } else if (root[j] && !dup_written_roots.count(root[j])) {
                        val = FieldLenOf(root[j], fi);
                    }
                } else if (v->isglobal) {
                    val = FieldLenOf(Target(v), fi);
                }
                add(ph, val ? val : FreshLen());
            }
            for (auto ph : k.c2) add(ph, nullptr);
            auto subst = [&](Z3_ast f) {
                return ap.from.empty() ? f : Z3_substitute(c, f, (unsigned)ap.from.size(), ap.from.data(), ap.to.data());
            };
            Z3_ast arm_conj = Z3_mk_true(c);
            for (auto &e : k.ens) {
                auto sf_e = subst(e.f);
                if (IsBool(sf_e)) arm_conj = And(arm_conj, sf_e);
            }
            disj_ens = disj_ens ? Or(disj_ens, arm_conj) : arm_conj;
        }
        for (auto rv : dup_written_roots) EraseAliasing(rv);
        if (!any_unconstrained && IsBool(disj_ens))
            PushPcWithExplicitTaint(disj_ens, any_tainted, any_taint_loc);
        for (size_t j = 0; j < an.size(); j++)
            if (wrote((int)j) && root[j])
                if (auto si = SealedInvInst(root[j]->type)) AssumeStructInv(si, root[j]);
        lastcall = call;
        lastlen = reslen;
        if (rsv.si && (!rsv.fields.empty() || !rsv.flens.empty())) {
            last_snode = call;
            last_sval = std::move(rsv);
        }
        return res;
    }

    // Closed-set Liskov behavioral subtyping verification for dispatch families with a base enum arm
    // (`TY_ENUM`) and specialized variant arm(s) (`TY_VARIANT`):
    //   - Precondition contravariance: `req_base => req_sub`
    //   - Postcondition covariance:    `(req_base /\ ens_sub) => ens_base`
    void CheckDispatchLiskov() {
        if (dry) return;
        set<pair<FnSpec *, FnSpec *>> checked_pairs;
        auto strip_ref_t = [](TypeExpr *t) -> TypeExpr * {
            return (t && t->kind == TY_REF && t->ref) ? t->ref->sub : t;
        };
        function<bool(TypeExpr *, TypeExpr *)> same_non_var_type = [&](TypeExpr *a, TypeExpr *b) -> bool {
            a = strip_ref_t(a); b = strip_ref_t(b);
            if (!a || !b) return a == b;
            if (a->kind != b->kind) return false;
            switch (a->kind) {
                case TY_INT: return a->intstorage == b->intstorage;
                case TY_FLT: return a->fltstorage == b->fltstorage;
                case TY_STRUCT: return a->struc && b->struc && a->struc->inst && b->struc->inst && a->struc->inst == b->struc->inst;
                case TY_ENUM: return a->enu && b->enu &&
                    ((a->enu->inst && b->enu->inst) ? (a->enu->inst == b->enu->inst) : (a->enu->en == b->enu->en));
                case TY_VARIANT: return a->var && b->var && a->var->variant && a->var->variant == b->var->variant && same_non_var_type(a->var->adt, b->var->adt);
                case TY_SLICE: return same_non_var_type(a->sub, b->sub);
                case TY_ARRAY: return a->arr && b->arr && a->arr->akind == b->arr->akind && a->arr->size == b->arr->size && same_non_var_type(a->arr->sub, b->arr->sub);
                default: return true;
            }
        };
        auto is_base_of = [&](FnSpec *base, FnSpec *sub) -> bool {
            if (!base || !sub || base == sub || base->params.size() != sub->params.size()) return false;
            bool any_specialized = false;
            for (size_t j = 0; j < base->params.size(); j++) {
                auto bt = strip_ref_t(base->params[j]->type);
                auto st_t = strip_ref_t(sub->params[j]->type);
                if (!bt || !st_t) return false;
                if (bt->kind == TY_ENUM && st_t->kind == TY_VARIANT &&
                    st_t->var && st_t->var->adt && st_t->var->adt->kind == TY_ENUM &&
                    bt->enu && st_t->var->adt->enu &&
                    ((bt->enu->inst && st_t->var->adt->enu->inst)
                         ? (bt->enu->inst == st_t->var->adt->enu->inst)
                         : (bt->enu->en == st_t->var->adt->enu->en))) {
                    any_specialized = true;
                } else if (!same_non_var_type(bt, st_t)) {
                    return false;
                }
            }
            return any_specialized;
        };
        auto verify_pair = [&](FnSpec *base, FnSpec *sub) {
            if (!checked_pairs.insert({ base, sub }).second) return;
            Contract empty_k;
            auto bit = contracts.find(base);
            auto sit = contracts.find(sub);
            if (bit == contracts.end() && sit == contracts.end()) return;
            auto &kb = bit != contracts.end() ? bit->second : empty_k;
            auto &ks = sit != contracts.end() ? sit->second : empty_k;
            if (kb.req.empty() && kb.ens.empty() && ks.req.empty()) return;

            auto saved_st = st;
            auto saved_cur = cur;
            cur = sub;
            st = State {};
            size_t np = base->params.size();
            vector<Z3_ast> pvals(np, nullptr), plens(np, nullptr);
            vector<Z3_ast> post_pvals(np, nullptr), post_plens(np, nullptr);
            vector<bool> param_mut(np, false);
            for (size_t j = 0; j < np; j++) {
                auto raw_bt = base->params[j]->type;
                auto bt = strip_ref_t(raw_bt);
                auto st_t = strip_ref_t(sub->params[j]->type);
                bool is_const_ref = raw_bt && raw_bt->kind == TY_REF &&
                                    (raw_bt->cq || (raw_bt->ref && raw_bt->ref->sub && raw_bt->ref->sub->cq));
                param_mut[j] = raw_bt &&
                               ((raw_bt->kind == TY_REF && !is_const_ref) ||
                                (raw_bt->kind != TY_REF && raw_bt->kind != TY_SLICE && ContainsRefOrSlice(raw_bt)));
                if (bt && st_t && same_non_var_type(bt, st_t) && SortOf(bt)) {
                    pvals[j] = Fresh(bt, "liskov_p");
                    post_pvals[j] = param_mut[j] ? Fresh(bt, "liskov_p2") : pvals[j];
                }
                plens[j] = FreshLen();
                post_plens[j] = param_mut[j] ? FreshLen() : plens[j];
            }
            TypeExpr *rt = (!base->rets.empty() ? base->rets[0] : nullptr);
            Z3_ast shared_res = rt ? Fresh(rt, "liskov_res") : nullptr;
            Z3_ast shared_reslen = FreshLen();
            map<int, Z3_ast> res_f, res_fl;
            map<pair<int, int>, Z3_ast> pf1, pfl1, pf2, pfl2;
            map<VarDef *, Z3_ast> g_v1, g_l1, g_v2, g_l2;
            map<pair<VarDef *, int>, Z3_ast> g_f1, g_fl1, g_f2, g_fl2;
            auto get_shared = [&](auto &tbl, auto key, Z3_ast ph, bool is_len) -> Z3_ast {
                auto &slot = tbl[key];
                if (!slot) slot = is_len ? FreshLen() : FreshLike(ph);
                return SameSort(slot, ph) ? slot : nullptr;
            };

            auto inst_contract = [&](FnSpec *sp, const Contract &k, Z3_ast &req_out, Z3_ast &ens_out) {
                vector<Z3_ast> from, to;
                set<Z3_ast> mapped;
                auto add = [&](Z3_ast ph, Z3_ast val) {
                    if (!mapped.insert(ph).second) return;
                    from.push_back(ph);
                    to.push_back(val ? val : FreshLike(ph));
                };
                for (auto &[v, ph] : k.v1) {
                    if (k.olds.count(v)) continue;
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = (j >= 0 && (size_t)j < np && SameSort(pvals[j], ph)) ? pvals[j]
                               : v->isglobal ? get_shared(g_v1, v, ph, false) : nullptr;
                    add(ph, val);
                }
                for (auto &[v, ph] : k.l1) {
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = (j >= 0 && (size_t)j < np) ? plens[j]
                               : v->isglobal ? get_shared(g_l1, v, ph, true) : FreshLen();
                    add(ph, val);
                }
                for (auto &[vf, ph] : k.f1) {
                    auto [v, fi] = vf;
                    if (k.olds.count(v)) continue;
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = (j >= 0 && (size_t)j < np) ? get_shared(pf1, pair<int, int>{ j, fi }, ph, false)
                               : v->isglobal ? get_shared(g_f1, pair<VarDef *, int>{ v, fi }, ph, false) : nullptr;
                    add(ph, val);
                }
                for (auto &[vf, ph] : k.fl1) {
                    auto [v, fi] = vf;
                    if (k.olds.count(v)) continue;
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = (j >= 0 && (size_t)j < np) ? get_shared(pfl1, pair<int, int>{ j, fi }, ph, true)
                               : v->isglobal ? get_shared(g_fl1, pair<VarDef *, int>{ v, fi }, ph, true) : FreshLen();
                    add(ph, val);
                }
                for (auto ph : k.c1) add(ph, nullptr);
                for (auto &e : k.ens) {
                    if (!e.rv) continue;
                    if (auto it = k.v2.find(e.rv); it != k.v2.end())
                        add(it->second, SameSort(shared_res, it->second) ? shared_res : nullptr);
                    if (auto it = k.l2.find(e.rv); it != k.l2.end())
                        add(it->second, shared_reslen);
                    for (auto it = k.f2.lower_bound({ e.rv, 0 }); it != k.f2.end() && it->first.first == e.rv; ++it)
                        add(it->second, get_shared(res_f, it->first.second, it->second, false));
                    for (auto it = k.fl2.lower_bound({ e.rv, 0 }); it != k.fl2.end() && it->first.first == e.rv; ++it)
                        add(it->second, get_shared(res_fl, it->first.second, it->second, true));
                }
                for (auto &[v, ph] : k.v2) {
                    if (k.olds.count(v)) continue;
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = nullptr;
                    if (j >= 0 && (size_t)j < np) {
                        Z3_ast pv = param_mut[j] ? post_pvals[j] : (k.unstable.count(v) ? nullptr : pvals[j]);
                        if (pv && SameSort(pv, ph)) val = pv;
                    } else if (v->isglobal) {
                        val = get_shared(g_v2, v, ph, false);
                    }
                    add(ph, val);
                }
                for (auto &[v, ph] : k.l2) {
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = (j >= 0 && (size_t)j < np)
                               ? (param_mut[j] ? post_plens[j] : (k.unstable.count(v) ? FreshLen() : plens[j]))
                               : v->isglobal ? get_shared(g_l2, v, ph, true) : FreshLen();
                    add(ph, val);
                }
                for (auto &[vf, ph] : k.f2) {
                    auto [v, fi] = vf;
                    if (k.olds.count(v)) continue;
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = nullptr;
                    if (j >= 0 && (size_t)j < np) {
                        if (param_mut[j]) val = get_shared(pf2, pair<int, int>{ j, fi }, ph, false);
                        else if (!k.unstable.count(v)) val = get_shared(pf1, pair<int, int>{ j, fi }, ph, false);
                    } else if (v->isglobal) {
                        val = get_shared(g_f2, pair<VarDef *, int>{ v, fi }, ph, false);
                    }
                    add(ph, val);
                }
                for (auto &[vf, ph] : k.fl2) {
                    auto [v, fi] = vf;
                    if (k.olds.count(v)) continue;
                    auto j = ParamIndex(sp, v);
                    Z3_ast val = nullptr;
                    if (j >= 0 && (size_t)j < np) {
                        if (param_mut[j]) val = get_shared(pfl2, pair<int, int>{ j, fi }, ph, true);
                        else if (!k.unstable.count(v)) val = get_shared(pfl1, pair<int, int>{ j, fi }, ph, true);
                    } else if (v->isglobal) {
                        val = get_shared(g_fl2, pair<VarDef *, int>{ v, fi }, ph, true);
                    }
                    add(ph, val ? val : FreshLen());
                }
                for (auto ph : k.c2) add(ph, nullptr);
                auto subst = [&](Z3_ast f) {
                    return from.empty() ? f : Z3_substitute(c, f, (unsigned)from.size(), from.data(), to.data());
                };
                req_out = Z3_mk_true(c);
                for (auto &r : k.req) {
                    if (!r.f) { req_out = nullptr; break; }
                    req_out = And(req_out, subst(r.f));
                }
                ens_out = Z3_mk_true(c);
                for (auto &e : k.ens) {
                    if (!e.f) { ens_out = nullptr; break; }
                    ens_out = And(ens_out, subst(e.f));
                }
            };

            Z3_ast b_req = nullptr, b_ens = nullptr, s_req = nullptr, s_ens = nullptr;
            inst_contract(base, kb, b_req, b_ens);
            inst_contract(sub, ks, s_req, s_ens);
            auto &sl = sub->sf ? sub->sf->line : base->sf->line;

            // 1. Precondition contravariance: `b_req => s_req`.
            if (!ks.req.empty()) {
                st = State {};
                if (IsBool(b_req)) st.pc.push_back(b_req);
                string model;
                int rr = IsBool(s_req) ? Query(s_req, &model) : 3;
                if (rr != 0) {
                    liskov_violations++;
                    string msg = cat("Liskov precondition violation: specialized arm `",
                                     sub->sf ? sub->sf->qname : string("?"),
                                     "` strengthens requires over base `",
                                     base->sf ? base->sf->qname : string("?"), "`");
                    vitems.push_back({ sl.fileidx, sl.line, sl.col, "goose/dbc/liskov-violation", "error", msg });
                    NoteBadge(sl.fileidx, sl.line, "⚠ liskov", true);
                    RecordFailureDiag(sl, "liskov_requires", nullptr, rr, {}, base->sf ? string(base->sf->qname) : string());
                    if (check_refute_user) ReportCheckRefuteError(sl, msg);
                }
            }
            // 2. Postcondition covariance: `(b_req /\ s_ens) => b_ens`.
            if (!kb.ens.empty()) {
                st = State {};
                if (IsBool(b_req)) st.pc.push_back(b_req);
                if (IsBool(s_ens)) st.pc.push_back(s_ens);
                string model;
                int rr = IsBool(b_ens) ? Query(b_ens, &model) : 3;
                if (rr != 0) {
                    liskov_violations++;
                    string msg = cat("Liskov postcondition violation: specialized arm `",
                                     sub->sf ? sub->sf->qname : string("?"),
                                     "` weakens ensures below base `",
                                     base->sf ? base->sf->qname : string("?"), "`");
                    vitems.push_back({ sl.fileidx, sl.line, sl.col, "goose/dbc/liskov-violation", "error", msg });
                    NoteBadge(sl.fileidx, sl.line, "⚠ liskov", true);
                    RecordFailureDiag(sl, "liskov_ensures", nullptr, rr, {}, base->sf ? string(base->sf->qname) : string());
                    if (check_refute_user) ReportCheckRefuteError(sl, msg);
                }
            }
            st = std::move(saved_st);
            cur = saved_cur;
        };

        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->live || !sp->body) continue;
            function<void(Node *)> walk = [&](Node *x) {
                if (!x) return;
                if (auto cl = Is<Call>(x); cl && cl->dispatch.size() >= 2) {
                    for (auto b_arm : cl->dispatch)
                        for (auto s_arm : cl->dispatch)
                            if (is_base_of(b_arm, s_arm)) verify_pair(b_arm, s_arm);
                }
                x->Children(walk);
            };
            walk(sp->body);
        }
        // Also check same-name base+variant families directly (even if inlined at -O2!) so
        // Liskov violations are never masked by constant-arg inlining.
        for (auto b_arm : ast.fnspecs) {
            if (!b_arm || !b_arm->sf) continue;
            for (auto s_arm : ast.fnspecs) {
                if (!s_arm || !s_arm->sf || s_arm == b_arm) continue;
                if (!contracts.count(b_arm) && !contracts.count(s_arm)) continue;
                if (s_arm->sf->qname == b_arm->sf->qname && is_base_of(b_arm, s_arm))
                    verify_pair(b_arm, s_arm);
            }
        }
    }

    // Forget what the callee may write: the globals and outer variables of its summary, the
    // arguments passed for the parameters it writes; everything for an opaque summary.
    void ForgetByEffects(Site &s, FnSpec *sp = nullptr, FnSpec *const *dispatch_arms = nullptr, size_t dispatch_n = 0) {
        auto &ef = *s.ef;
        auto all = ef.opaque || ef.intopaque;
        for (auto j : ef.params) all = all || j >= (int)s.an.size();
        for (auto j : ef.intparams) all = all || j >= (int)s.an.size();
        auto forget = [&](VarDef *v) { if (v) EraseAliasing(Target(v)); };
        if (all) {
            ForgetEffects();
            auto clear_local = false;
            for (auto a : s.an) {
                if (auto rv = RootVar(a)) forget(rv);
                else if (a && ContainsRefOrSlice(a->exprtype)) clear_local = true;
            }
            if (clear_local) {
                st.vals.clear();
                st.fields.clear();
                st.arrs.clear();
                st.farrs.clear();
                st.arr_hulls.clear();
                st.u128s.clear();
            }
            return;
        }
        for (auto v : ef.vars) forget(v);
        for (auto v : ef.intvars) forget(v);
        for (auto j : ef.params) forget(RootVar(s.an[j]));
        for (auto j : ef.intparams) forget(RootVar(s.an[j]));
        // Non-pure extern/callee may mutate elements through non-const slice/holder args.
        // CP-192a E3: trust FnSpec::classwrites for non-recursive non-extern non-opaque Goose callees
        // so parameters whose class root (and view class, if any) is never written avoid spurious array havocing.
        auto havoc_spec_args = [&](FnSpec *dsp) {
            if (!dsp || !dsp->sf || dsp->sf->ispure) return;
            for (size_t j = 0; j < s.an.size() && j < dsp->argtypes.size(); j++) {
                auto pt = dsp->argtypes[j];
                if (!pt || pt->cq) continue;
                if (ParamUnwrittenByClass(dsp, j)) continue;
                auto rv = RootVar(s.an[j]);
                bool mut_slice = pt->kind == TY_SLICE && (!pt->sub || !pt->sub->cq);
                if (mut_slice) {
                    if (rv) {
                        auto tv = Target(rv);
                        st.arrs.erase(tv);
                        EraseArrAliasing(tv);
                    } else {
                        st.arrs.clear();
                        st.farrs.clear();
                        st.arr_hulls.clear();
                    }
                } else if (pt->kind != TY_INT && pt->kind != TY_BOOL && pt->kind != TY_FLT && ContainsRefOrSlice(pt)) {
                    if (rv) {
                        EraseAliasing(Target(rv));
                    } else {
                        st.vals.clear();
                        st.fields.clear();
                        st.lens.clear();
                        st.flens.clear();
                        st.arrs.clear();
                        st.farrs.clear();
                        st.arr_hulls.clear();
                        st.u128s.clear();
                    }
                }
            }
        };
        if (sp) havoc_spec_args(sp);
        if (dispatch_arms && dispatch_n > 0) {
            set<FnSpec *> seen_d;
            for (size_t di = 0; di < dispatch_n; di++)
                if (dispatch_arms[di] && seen_d.insert(dispatch_arms[di]).second) havoc_spec_args(dispatch_arms[di]);
        }
    }

    static bool ParamUnwrittenByClass(FnSpec *sp, size_t j) {
        if (!sp || !sp->sf || sp->sf->isextern || !sp->body || sp->opaque || sp->sf->isrec ||
            sp->incycle || (sp->effects & E_EXTERN))
            return false;
        if (j >= sp->roots.size() || !sp->roots[j].exact || sp->roots[j].cls <= 0 ||
            (size_t)sp->roots[j].cls >= sp->classroots.size())
            return false;
        if (j < sp->views.size() && sp->views[j].cls > 0) return false;
        VarDef *cr = sp->classroots[(size_t)sp->roots[j].cls];
        if (!cr) return false;
        auto hits = [&](const set<VarDef *> &ws) {
            for (auto w : ws) {
                auto r = w;
                while (r && r->componentowner) r = r->componentowner;
                if (r == cr) return true;
            }
            return false;
        };
        return !hits(sp->classwrites) && !hits(sp->classloadwrites);
    }

    static int ParamIndex(FnSpec *sp, VarDef *v) {
        for (size_t j = 0; j < sp->params.size(); j++) if (sp->params[j] == v) return (int)j;
        return -1;
    }
    Z3_ast FreshLike(Z3_ast ph) { return Z3_mk_fresh_const(c, "m", Z3_get_sort(c, ph)); }
    Z3_ast FreshLen() {
        auto l = Z3_mk_fresh_const(c, "len", Z3_mk_bv_sort(c, 64));
        st.pc.push_back(Z3_mk_bvule(c, l, Z3_mk_int64(c, (int64_t)1 << 48, Z3_get_sort(c, l))));
        return l;
    }
    Z3_ast ValOf(VarDef *v) {
        auto it = st.vals.find(v);
        if (it != st.vals.end()) return it->second;
        if (auto cit = const_globals.find(v); cit != const_globals.end()) return cit->second;
        auto f = Fresh(v->type, string(v->name).c_str());   // first read: any value
        if (f) {
            st.vals[v] = f;
            if (auto oit = opaque_havoc_vars.find(v); oit != opaque_havoc_vars.end()) {
                opaque_ast_origin[f] = oit->second;
                opaque_havoc_vars.erase(oit);
            }
        }
        return f;
    }
    bool SameSort(Z3_ast a, Z3_ast b) { return a && b && Z3_get_sort(c, a) == Z3_get_sort(c, b); }

    // Requires judged at a call of a function with clauses (as a check in the caller), its
    // ensures assumed.
    Z3_ast lastlen = nullptr;   // the length the last modular call's result has, for `let a = f(..)`
    Call *lastcall = nullptr;
    map<pair<FnSpec *, CK>, set<Call *>> siteok;   // the calls that proved a callee's requires clause
    set<pair<FnSpec *, CK>> sitebad;               // the clauses some call did not prove
    struct SiteOutcome {
        Call *call = nullptr;
        FnSpec *callee = nullptr;
        int req_idx = -1;
        CK key {};
        bool ok = false;
    };
    vector<SiteOutcome> spec_site_outcomes;

    Z3_ast ModularCall(Call *call, Site &s) {
        auto sp = call->spec;
        bool is_op_call = sp && sp->sf && IsZ3Opaque(sp);
        string op_qn = is_op_call ? string(sp->sf->qname) : string();
        if (sp && sp->sf && !is_op_call && sp->body && sp->body->stmts.size() > heaviest_callee.first)
            heaviest_callee = { sp->body->stmts.size(), string(sp->sf->qname) };
        auto &k = *s.k;
        auto &ef = *s.ef;
        auto &an = s.an;
        vector<Z3_ast> av;
        vector<VarDef *> root;   // the variable an argument is, where it is one (`x`, `&x`)
        vector<StructVal> asv(an.size());
        for (size_t j = 0; j < an.size(); j++) {
            auto a = an[j];
            av.push_back(E(a));
            auto id = Is<Ident>(StripRef(a));
            auto rv = id && id->vdef ? Target(id->vdef) : nullptr;
            root.push_back(rv);
            if (rv && StructInstOf(rv->type)) CaptureStructVal(rv, asv[j]);
            else if (last_snode == a && last_sval.si) asv[j] = last_sval;
        }
        VerifySealedCallArgs(call);
        vector<Z3_ast> from, to;
        set<Z3_ast> mapped;
        auto add = [&](Z3_ast ph, Z3_ast val) {
            if (!mapped.insert(ph).second) return;
            from.push_back(ph);
            to.push_back(val ? val : FreshLike(ph));
        };
        auto subst = [&](Z3_ast f) { return Z3_substitute(c, f, (unsigned)from.size(), from.data(), to.data()); };
        // At entry: the arguments, the globals as they are now.
        vector<Z3_ast> entrylen(an.size(), nullptr);
        for (auto &[v, ph] : k.v1) {
            if (k.olds.count(v)) continue;
            auto j = ParamIndex(sp, v);
            add(ph, j >= 0 ? (SameSort(av[j], ph) ? av[j] : nullptr) : v->isglobal ? ValOf(v) : nullptr);
        }
        for (auto &[v, ph] : k.l1) {
            auto j = ParamIndex(sp, v);
            Z3_ast val = j >= 0 ? (root[j] ? LenOf(root[j]) : nullptr) : v->isglobal ? LenOf(Target(v)) : nullptr;
            if (j >= 0) entrylen[j] = val;
            add(ph, val ? val : FreshLen());
        }
        for (auto &[vf, ph] : k.f1) {
            auto [v, fi] = vf;
            if (k.olds.count(v)) continue;
            auto j = ParamIndex(sp, v);
            Z3_ast val = nullptr;
            if (j >= 0) {
                auto it = asv[j].fields.find(fi);
                if (it != asv[j].fields.end() && SameSort(it->second, ph)) val = it->second;
            } else if (v->isglobal) {
                auto si = StructInstOf(v->type);
                if (si && fi >= 0 && fi < (int)si->ftypes.size())
                    val = FieldOf(Target(v), fi, si->ftypes[fi]);
            }
            add(ph, val);
        }
        for (auto &[vf, ph] : k.fl1) {
            auto [v, fi] = vf;
            if (k.olds.count(v)) continue;
            auto j = ParamIndex(sp, v);
            Z3_ast val = nullptr;
            if (j >= 0) {
                auto it = asv[j].flens.find(fi);
                if (it != asv[j].flens.end()) val = it->second;
            } else if (v->isglobal) {
                val = FieldLenOf(Target(v), fi);
            }
            add(ph, val ? val : FreshLen());
        }
        // Also capture entry lengths for parameters whose `.len` is named only in `ensures`.
        for (auto &[v, ph] : k.l2) {
            auto j = ParamIndex(sp, v);
            if (j >= 0 && !entrylen[j] && root[j]) entrylen[j] = LenOf(root[j]);
        }
        for (auto ph : k.c1) add(ph, nullptr);   // anything else a clause read is unknown
        auto all_req_ok = true;
        bool any_req_admitted = false;
        pair<int, int> req_admit_loc = { 0, 0 };
        for (size_t ri = 0; ri < k.req.size(); ri++) {
            auto &r = k.req[ri];
            auto f = r.f ? subst(r.f) : nullptr;
            auto ok = f != nullptr;
            bool req_admitted = false;
            if (!dry) ok = JudgeSite(call, sp, r.key, f, &req_admitted, (int)ri);
            else {
                if (sp->sf->isextern) ok = (f && Query(f, nullptr) == 0);
                if (f && !st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(f))
                    req_admitted = true;
            }
            if (req_admitted) {
                any_req_admitted = true;
                if (!st.unproved_assert_pc_ids.empty()) req_admit_loc = st.unproved_assert_pc_ids.begin()->second;
            }
            if (!ok) all_req_ok = false;
            // An extern fn has no runtime requires check: never assume an unproved extern requires!
            if (f && (!sp->sf->isextern || ok))
                PushPcWithAdmitPropagation(f, req_admitted, req_admit_loc.first, req_admit_loc.second);
        }
        ForgetByEffects(s, sp);
        // At return: the callee's writes are fresh values the clauses constrain; what it leaves
        // alone, and a parameter it may only write locally, is as at entry or unknown.
        auto res = Fresh(call->exprtype, "call");
        if (is_op_call && res) opaque_ast_origin[res] = op_qn;
        Z3_ast reslen = nullptr;
        StructVal rsv;
        rsv.si = StructInstOf(call->exprtype);
        for (auto &e : k.ens) {
            if (!e.rv) continue;
            if (auto it = k.v2.find(e.rv); it != k.v2.end()) add(it->second, res);
            if (auto it = k.l2.find(e.rv); it != k.l2.end()) {
                if (!reslen) { reslen = FreshLen(); if (is_op_call && reslen) opaque_ast_origin[reslen] = op_qn; }
                add(it->second, reslen);
            }
            if (rsv.si) {
                for (auto it = k.f2.lower_bound({ e.rv, 0 }); it != k.f2.end() && it->first.first == e.rv; ++it) {
                    int fi = it->first.second;
                    auto &rf = rsv.fields[fi];
                    if (!rf) { rf = FreshLike(it->second); if (is_op_call && rf) opaque_ast_origin[rf] = op_qn; }
                    add(it->second, rf);
                }
                for (auto it = k.fl2.lower_bound({ e.rv, 0 }); it != k.fl2.end() && it->first.first == e.rv; ++it) {
                    int fi = it->first.second;
                    auto &rfl = rsv.flens[fi];
                    if (!rfl) { rfl = FreshLen(); if (is_op_call && rfl) opaque_ast_origin[rfl] = op_qn; }
                    add(it->second, rfl);
                }
            }
        }
        set<VarDef *> written;   // the variables the callee writes, apart from through a parameter it is the argument of
        for (auto v : ef.vars) written.insert(v);
        for (auto v : ef.intvars) written.insert(v);
        auto wrote = [&](int j) { return ef.params.count(j) || ef.intparams.count(j); };
        for (size_t j = 0; j < an.size(); j++) if (wrote((int)j) && root[j]) written.insert(root[j]);
        // S2: Detect duplicate/aliasing ref/slice actual roots (e.g. bad_alias(x, x)).
        set<VarDef *> dup_written_roots;
        for (size_t i = 0; i < an.size() && i < sp->params.size(); i++) {
            if (!root[i] || !sp->params[i]->type || !ContainsRefOrSlice(sp->params[i]->type)) continue;
            for (size_t j = i + 1; j < an.size() && j < sp->params.size(); j++) {
                if (!root[j] || !sp->params[j]->type || !ContainsRefOrSlice(sp->params[j]->type)) continue;
                if ((root[i] == root[j] || MayAlias(root[i], root[j])) && (wrote((int)i) || wrote((int)j))) {
                    dup_written_roots.insert(root[i]);
                    dup_written_roots.insert(root[j]);
                }
            }
        }
        // A by-value number or POD struct is a copy; anything else may be reached by the callee some other way.
        auto stable = [&](int j) {
            auto t = sp->params[j]->type;
            if (t && (t->kind == TY_INT || t->kind == TY_BOOL ||
                      (t->kind == TY_STRUCT && !ContainsRefOrSlice(t)))) return true;
            return root[j] && !root[j]->isglobal && !written.count(root[j]) && !dup_written_roots.count(root[j]);
        };
        for (auto &[v, ph] : k.v2) {
            if (k.olds.count(v)) continue;
            auto j = ParamIndex(sp, v);
            Z3_ast val = nullptr;
            if (j >= 0) {
                if (wrote(j)) {
                    val = FreshLike(ph);
                    if (is_op_call && val) opaque_ast_origin[val] = op_qn;
                    if (root[j] && !dup_written_roots.count(root[j]) && SameSort(val, ph)) st.vals[root[j]] = val;
                } else if (!k.unstable.count(v) && stable(j) && SameSort(av[j], ph)) {
                    val = av[j];
                }
            } else if (v->isglobal) {
                val = ValOf(v);
            }
            add(ph, val);
        }
        for (auto &[v, ph] : k.l2) {
            auto j = ParamIndex(sp, v);
            Z3_ast val = nullptr;
            if (j >= 0) {
                if (wrote(j)) {
                    val = FreshLen();
                    if (is_op_call && val) opaque_ast_origin[val] = op_qn;
                    if (root[j] && !dup_written_roots.count(root[j])) st.lens[root[j]] = val;
                } else if (!k.unstable.count(v) && stable(j)) {
                    val = entrylen[j];
                }
            } else if (v->isglobal) {
                val = LenOf(Target(v));
            }
            add(ph, val ? val : FreshLen());
        }
        for (auto &[vf, ph] : k.f2) {
            auto [v, fi] = vf;
            if (k.olds.count(v)) continue;
            auto j = ParamIndex(sp, v);
            Z3_ast val = nullptr;
            if (j >= 0) {
                if (wrote(j)) {
                    val = FreshLike(ph);
                    if (is_op_call && val) opaque_ast_origin[val] = op_qn;
                    if (root[j] && !dup_written_roots.count(root[j]) && SameSort(val, ph)) st.fields[{ root[j], fi }] = val;
                } else if (!k.unstable.count(v) && stable(j)) {
                    auto it = asv[j].fields.find(fi);
                    if (it != asv[j].fields.end() && SameSort(it->second, ph)) val = it->second;
                }
            } else if (v->isglobal) {
                auto si = StructInstOf(v->type);
                if (si && fi >= 0 && fi < (int)si->ftypes.size())
                    val = FieldOf(Target(v), fi, si->ftypes[fi]);
            }
            add(ph, val);
        }
        for (auto &[vf, ph] : k.fl2) {
            auto [v, fi] = vf;
            if (k.olds.count(v)) continue;
            auto j = ParamIndex(sp, v);
            Z3_ast val = nullptr;
            if (j >= 0) {
                if (wrote(j)) {
                    val = FreshLen();
                    if (is_op_call && val) opaque_ast_origin[val] = op_qn;
                    if (root[j] && !dup_written_roots.count(root[j])) st.flens[{ root[j], fi }] = val;
                } else if (!k.unstable.count(v) && stable(j)) {
                    auto it = asv[j].flens.find(fi);
                    if (it != asv[j].flens.end()) val = it->second;
                }
            } else if (v->isglobal) {
                val = FieldLenOf(Target(v), fi);
            }
            add(ph, val ? val : FreshLen());
        }
        for (auto rv : dup_written_roots) EraseAliasing(rv);
        for (auto ph : k.c2) add(ph, nullptr);
        // CP-026b: Soundness gate for direct AND mutual recursive calls.
        if (k.has_uf) st.has_uf = true;
        bool skip_rec_ens = !dup_written_roots.empty();
        bool is_rec_edge = (sp == cur) || (cur && CanReachSpec(sp, cur));
        if (is_rec_edge) {
            if (sp == cur && !cur_decreases_arg.empty()) {
                bool call_u = false;
                auto call_m = EvalDecreasesExpr(cur_decreases_arg, sp, &av, &entrylen, &asv, &an, call_u);
                Z3_ast dec_cond = nullptr;
                if (IsBv(cur_decreases_entry) && IsBv(call_m) && SameSort(cur_decreases_entry, call_m)) {
                    if (cur_decreases_unsigned) {
                        dec_cond = Z3_mk_bvult(c, call_m, cur_decreases_entry);
                    } else {
                        auto zero = Z3_mk_int64(c, 0, Z3_get_sort(c, call_m));
                        dec_cond = And(Z3_mk_bvsge(c, call_m, zero), Z3_mk_bvslt(c, call_m, cur_decreases_entry));
                    }
                }
                string dmodel;
                int dr = dec_cond ? Query(dec_cond, &dmodel) : 3;
                bool dadm = (dr == 0 && !dry && !st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(dec_cond));
                if (dr != 0 || dadm) {
                    skip_rec_ens = true;
                    if (!dry) {
                        decreases_failed++;
                        vitems.push_back({ call->line.fileidx, call->line.line, call->line.col,
                                           "goose/z3/decreases", "error",
                                           cat("@z3::decreases(", cur_decreases_arg, ") not proved at recursive call to ",
                                               sp->sf ? sp->sf->qname : string("?")) });
                        NoteBadge(call->line.fileidx, call->line.line, "⚠ decreases", true);
                    }
                }
            } else {
                if (sp != cur && !cur_decreases_arg.empty() && !dry) {
                    decreases_failed++;
                    vitems.push_back({ call->line.fileidx, call->line.line, call->line.col,
                                       "goose/z3/decreases", "error",
                                       cat("@z3::decreases cannot verify mutual recursion edge into ",
                                           sp->sf ? sp->sf->qname : string("?")) });
                }
                if (!dry && cur && cur->sf) partial_recursive_fns.push_back(string(cur->sf->qname));
                if (!CheckRecursiveConsistency(sp, k)) {
                    skip_rec_ens = true;
                    if (!dry && sp->sf) {
                        inconsistent_recursive++;
                        vitems.push_back({ call->line.fileidx, call->line.line, call->line.col,
                                           "goose/contract/inconsistent-recursive", "error",
                                           cat("recursive fn `", sp->sf->qname,
                                               "` has unsatisfiable requires && ensures; refusing partial-correctness assumption") });
                        NoteBadge(call->line.fileidx, call->line.line, "⚠ inconsistent", true);
                    }
                }
            }
        }
        // Extern fns have no runtime requires check: only assume ensures when every extern requires was proved.
        bool opq_unproved = IsZ3Opaque(sp) && !opaque_proved.count(sp);
        bool ens_tainted = any_req_admitted || opq_unproved;
        auto ens_loc = any_req_admitted ? req_admit_loc
                     : (opq_unproved && sp->sf ? pair<int, int>{ sp->sf->line.fileidx, sp->sf->line.line } : pair<int, int>{ 0, 0 });
        if (!skip_rec_ens && (!sp->sf->isextern || all_req_ok))
            for (auto &e : k.ens)
                PushPcWithExplicitTaint(subst(e.f), ens_tainted, ens_loc);
        for (size_t j = 0; j < an.size(); j++)
            if (wrote((int)j) && root[j])
                if (auto si = SealedInvInst(root[j]->type)) AssumeStructInv(si, root[j]);
        lastcall = call;
        lastlen = reslen;
        if (rsv.si && (!rsv.fields.empty() || !rsv.flens.empty())) {
            last_snode = call;
            last_sval = std::move(rsv);
        }
        return res;
    }

    // The outcome of one requires clause at one call. Returns true iff proved.
    bool JudgeSite(Call *call, FnSpec *sp, const CK &key, Z3_ast f, bool *admitted_out = nullptr, int req_idx = -1) {
        string model;
        map<string, string> binds;
        auto r = f ? Query(f, &model, nullptr, nullptr, true, &binds) : 3;
        bool admitted = false;
        if (r == 0 && !dry && !st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(f)) {
            admitted = true;
            admitted_by_assert++;
            auto admit_loc = st.unproved_assert_pc_ids.begin()->second;
            vitems.push_back({ call->line.fileidx, call->line.line, call->line.col,
                               "goose/contract/admitted-by-assert", "error",
                               cat("requires at call to ", sp->sf ? sp->sf->qname : string("?"),
                                   " relies on unproved assert at line ", admit_loc.second) });
            NoteBadge(call->line.fileidx, call->line.line, "⚠ admitted", true);
        }
        if (admitted_out) *admitted_out = admitted;
        sitetotal++;
        siteproven += r == 0;
        if (r == 0 && !admitted) siteok[{ sp, key }].insert(call);
        else sitebad.insert({ sp, key });
        if (!dry && req_idx >= 0) spec_site_outcomes.push_back({ call, sp, req_idx, key, (r == 0 && !admitted) });
        // Step 42-0 (G3): mandatory caller-discharged `requires` on `checkfree` callees!
        if (!dry && sp->sf && sp->sf->checkfree && (r != 0 || admitted)) {
            string why = admitted ? "relies on unproved assert"
                       : r == 3 ? "cannot be modeled by Z3 (e.g. float/non-linear)"
                       : r == 2 ? "could not be proved within Z3 rlimit"
                       : "not proved at call site";
            string flatm = model;
            for (auto &ch : flatm) if (ch == '\n') ch = ' ';
            ReportCheckfreeReqError(call->line,
                cat("call to checkfree fn `", sp->sf->qname, "` fails to discharge requires: ", why,
                    flatm.empty() ? "" : cat(" (", flatm, ")")));
            RecordFailureDiag(call->line, "checkfree_requires", nullptr, admitted ? 1 : r, binds, string(sp->sf->qname));
        } else if (r == 1 && check_refute_user && !dry && cur && cur->sf &&
                   !ast.StdlibFile(cur->sf->line.fileidx) && sp->sf &&
                   !ast.StdlibFile(sp->sf->line.fileidx) && IsBool(f) &&
                   Query(Z3_mk_not(c, f), nullptr) == 0) {
            string flatm = model;
            for (auto &ch : flatm) if (ch == '\n') ch = ' ';
            ReportCheckRefuteError(call->line, flatm.empty()
                ? cat("requires at call to `", sp->sf->qname, "` always violated by Z3")
                : cat("requires at call to `", sp->sf->qname, "` always violated by Z3 (", flatm, ")"));
        }
        // Extern fns have no body check, so caller-site requires outcomes feed verdict totals directly.
        if (sp->sf && sp->sf->isextern) {
            total++;
            if (r == 0) {
                proven++;
                if (!admitted) {
                    vitems.push_back({ call->line.fileidx, call->line.line, call->line.col,
                                       "goose/contract/proved", "note",
                                       cat("extern requires proved at call to ", sp->sf->qname) });
                    NoteBadge(call->line.fileidx, call->line.line, "✓ proved");
                }
            } else {
                (r == 1 ? refuted : unknown)++;
                RecordFailureDiag(call->line, "extern_requires", nullptr, r, binds, string(sp->sf->qname));
                string flatm = model;
                for (auto &ch : flatm) if (ch == '\n') ch = ' ';
                vitems.push_back({ call->line.fileidx, call->line.line, call->line.col,
                                   r == 2 ? "goose/contract/unknown" : "goose/contract/kept", "warning",
                                   cat("extern requires ", r == 3 ? "not modeled" : "not proved",
                                       " at call to ", sp->sf->qname,
                                       flatm.empty() ? "" : cat(": ", flatm)) });
                NoteBadge(call->line.fileidx, call->line.line, r == 2 ? "⚠ unknown" : "⚠ kept", true);
            }
        }
        if (report) {
            auto fi = get<0>(key);
            auto file = fi < (int)ast.sources.size() ? ast.sources[fi].first.c_str() : "?";
            fprintf(out, "contract %s:%d: requires %s at the call on line %d", file, get<1>(key),
                    r == 0 ? "proved" : r == 1 ? "kept (not proved)" : r == 2 ? "kept (unknown: rlimit)" : "kept (not modeled)",
                    call->line.line);
            if (r == 1 && !model.empty()) {
                for (auto &ch : model) if (ch == '\n') ch = ' ';
                fprintf(out, ", the model allows %s", model.c_str());
            }
            fprintf(out, "\n");
        }
        return r == 0;
    }

    // The own entry checks of functions that every call proves: held back until all bodies
    // have been walked, then dropped where each of the callee's calls proved them.
    struct Entry { FnSpec *sp; IfExpr *ife; int r; string model; };
    vector<Entry> entries;
    FnSpec *cur = nullptr;   // the specialization being walked
    vector<FnSpec *> active_specs;   // stack of enclosing specs (cur + active NK_InlineBlock specs)
    struct ActiveSpecGuard {
        vector<FnSpec *> &stk;
        bool pushed;
        ActiveSpecGuard(vector<FnSpec *> &s, FnSpec *sp) : stk(s), pushed(sp != nullptr) {
            if (pushed) stk.push_back(sp);
        }
        ~ActiveSpecGuard() { if (pushed) stk.pop_back(); }
    };
    unordered_map<FnSpec *, bool> post_contract_cache;
    int inl = 0;             // depth of inlined bodies in the walk (their checks are copies)

    bool FnHasPostContract(FnSpec *sp) {
        if (!sp || !sp->sf) return false;
        if (auto it = post_contract_cache.find(sp); it != post_contract_cache.end()) return it->second;
        bool has = !sp->sf->ensures_.empty() || !sp->promises.empty();
        if (!has && HasSealedInvariants(ast)) {
            for (auto rt : sp->rets)
                if (auto si = SealedInvInst(rt); si && MayMutateSealed(si->st, sp->sf)) { has = true; break; }
            if (!has) {
                for (auto p : sp->params)
                    if (p && p->type && p->type->kind == TY_REF && p->type->ref &&
                        !p->type->cq && (!p->type->ref->sub || !p->type->ref->sub->cq))
                        if (auto si = SealedInvInst(p->type); si && MayMutateSealed(si->st, sp->sf)) { has = true; break; }
            }
        }
        if (!has && sp->body) {
            function<void(Node *)> scan_inv = [&](Node *x) {
                if (has || !x || Is<InlineBlock>(x)) return;
                if (auto ie = Is<IfExpr>(x); ie && ie->contract == 3) { has = true; return; }
                x->Children(scan_inv);
            };
            scan_inv(sp->body);
        }
        return post_contract_cache[sp] = has;
    }

    bool ActiveHasPostContract() {
        for (auto sp : active_specs)
            if (FnHasPostContract(sp)) return true;
        return cur && FnHasPostContract(cur);
    }

    bool Closed(FnSpec *sp) {
        auto kit = contracts.find(sp);
        if (!bce || kit == contracts.end() || bce->opaquesites.count(sp)) return false;
        auto nit = bce->nsites.find(sp);
        return nit != bce->nsites.end() && nit->second > 0 && Trusted(sp, kit->second);
    }

    void Finish() {
        st = State {};
        for (auto &e : entries) {
            auto ok = false;
            if (Closed(e.sp)) {
                auto key = make_pair(e.sp, KeyOf(e.ife));
                auto it = siteok.find(key);
                ok = it != siteok.end() && !sitebad.count(key) && (int)it->second.size() == bce->nsites.at(e.sp);
            }
            Verdict(e.ife, ok ? 0 : e.r, e.model, nullptr, ok);
        }
        entries.clear();
        for (auto &[sp, ife] : cf_entry_checks) {
            bool can_elide = (checkfree_req_errors == 0 && bce && sp && sp->sf &&
                              !sp->sf->isexport && !bce->opaquesites.count(sp) &&
                              !cf_global_called.count(sp));
            if (can_elide) {
                auto nit = bce->nsites.find(sp);
                if (nit != bce->nsites.end() && nit->second > 0) {
                    auto key = make_pair(sp, KeyOf(ife));
                    auto it = siteok.find(key);
                    bool all_sites_ok = (it != siteok.end() && !sitebad.count(key) &&
                                         (int)it->second.size() == nit->second);
                    if (!all_sites_ok) {
                        can_elide = false;
                        ReportCheckfreeReqError(ife ? ife->Origin()->line : sp->sf->line,
                            cat("checkfree fn `", sp->sf->qname,
                                "` requires was not discharged at all ", nit->second, " call site(s)"));
                    }
                }
            }
            if (can_elide && ife && ife->cond) {
                MarkContractProved(ife);
            }
        }
        cf_entry_checks.clear();
    }

    static bool HasAlgebraicNotes(const Ast &ast) {
        for (auto sp : ast.fnspecs) {
            if (!sp->body || !sp->sf) continue;
            if (HasNote(sp->sf->notes, "associative") || HasNote(sp->sf->notes, "commutative") ||
                HasNote(sp->sf->notes, "monoid"))
                return true;
        }
        return false;
    }

    int pure_inline_depth = 0;

    Z3_ast EvalPureBlock(Block *blk, StructVal *ret_sv = nullptr) {
        if (!blk) return nullptr;
        for (auto s : blk->stmts) {
            if (auto r = Is<Return>(s)) {
                if (r->vals.size() != 1) return nullptr;
                if (ret_sv) {
                    EvalStructExpr(r->vals[0], *ret_sv);
                    return nullptr;
                }
                return E(r->vals[0]);
            }
            if (auto ife = Is<IfExpr>(s); ife && ife->elseb && !ife->contract && !ife->lowered) {
                auto cond = E(ife->cond);
                if (!IsBool(cond)) return nullptr;
                auto saved = st;
                StructVal tsv, fsv;
                auto tv = EvalPureBlock(ife->thenb, ret_sv ? &tsv : nullptr);
                bool child_uf = st.has_uf;
                st = saved;
                if (child_uf) st.has_uf = true;
                Z3_ast fv = nullptr;
                if (auto eb = Is<Block>(ife->elseb)) fv = EvalPureBlock(eb, ret_sv ? &fsv : nullptr);
                else if (ret_sv) EvalStructExpr(ife->elseb, fsv);
                else fv = E(ife->elseb);
                if (st.has_uf) child_uf = true;
                st = saved;
                if (child_uf) st.has_uf = true;
                if (ret_sv) {
                    if (tsv.si && fsv.si && tsv.si == fsv.si) {
                        ret_sv->si = tsv.si;
                        for (auto &[fi, a] : tsv.fields) {
                            auto it = fsv.fields.find(fi);
                            if (it != fsv.fields.end() && SameSort(a, it->second))
                                ret_sv->fields[fi] = a == it->second ? a : Z3_mk_ite(c, cond, a, it->second);
                        }
                        for (auto &[fi, a] : tsv.flens) {
                            auto it = fsv.flens.find(fi);
                            if (it != fsv.flens.end() && SameSort(a, it->second))
                                ret_sv->flens[fi] = a == it->second ? a : Z3_mk_ite(c, cond, a, it->second);
                        }
                    }
                    return nullptr;
                }
                if (tv && fv && Z3_get_sort(c, tv) == Z3_get_sort(c, fv))
                    return Z3_mk_ite(c, cond, tv, fv);
                return nullptr;
            }
            if (!Exec(s)) return nullptr;
        }
        if (blk->tail) {
            if (ret_sv) { EvalStructExpr(blk->tail, *ret_sv); return nullptr; }
            return E(blk->tail);
        }
        return nullptr;
    }

    Z3_ast EvalPureCall(FnSpec *sp, const vector<Z3_ast> &args,
                        const vector<StructVal> *sargs = nullptr, StructVal *ret_sv = nullptr) {
        if (!sp || !sp->body || sp->params.size() != args.size() || IsZ3Opaque(sp)) return nullptr;
        int f = Z3FuelOf(sp, -1);
        if (f == 0) return nullptr;
        int lim = f > 0 ? f : 6;
        if (fuel_depth[sp] >= lim || pure_inline_depth >= 16) return nullptr;
        for (size_t i = 0; i < args.size(); i++) {
            bool has_sv = sargs && i < sargs->size() && (*sargs)[i].si != nullptr;
            if (!args[i] && !has_sv) return nullptr;
        }
        auto saved_st = st;
        auto saved_dry = dry;
        auto saved_snapping = snapping;
        set<IfExpr *> sink;
        dry = &sink;
        snapping = false;
        st = State {};
        for (size_t i = 0; i < args.size(); i++) {
            if (args[i]) st.vals[sp->params[i]] = args[i];
            if (sargs && i < sargs->size() && (*sargs)[i].si) BindStructVal(sp->params[i], (*sargs)[i]);
        }
        pure_inline_depth++;
        fuel_depth[sp]++;
        Z3_ast res = nullptr;
        if (ret_sv) *ret_sv = StructVal {};
        try {
            res = EvalPureBlock(sp->body, ret_sv);
        } catch (OutOfBudget &) {
            res = nullptr;
            if (ret_sv) *ret_sv = StructVal {};
        }
        fuel_depth[sp]--;
        pure_inline_depth--;
        if (!st.pc.empty()) {
            res = nullptr;
            if (ret_sv) *ret_sv = StructVal {};
        }
        bool child_uf = st.has_uf;
        snapping = saved_snapping;
        dry = saved_dry;
        st = std::move(saved_st);
        if (child_uf && (res || (ret_sv && ret_sv->si))) st.has_uf = true;
        return res;
    }

    Z3_ast EvalPureBinary(FnSpec *sp, Z3_ast lhs, Z3_ast rhs) {
        return EvalPureCall(sp, { lhs, rhs });
    }

    void VerifyAlgebraicNotes(ast_hash::AstSemanticHasher *shared_hasher = nullptr) {
        unique_ptr<ast_hash::AstSemanticHasher> local_hasher;
        auto get_hasher = [&]() -> ast_hash::AstSemanticHasher & {
            if (shared_hasher) return *shared_hasher;
            if (!local_hasher) local_hasher = make_unique<ast_hash::AstSemanticHasher>(ast);
            return *local_hasher;
        };
        set<FnSpec *> checked_specs;
        for (auto sp : ast.fnspecs) {
            if (!sp->body || !sp->sf || !checked_specs.insert(sp).second) continue;
            if (!sp->live && ast.StdlibFile(sp->sf->line.fileidx)) continue;
            auto is_assoc = HasNote(sp->sf->notes, "associative");
            auto is_comm = HasNote(sp->sf->notes, "commutative");
            const struct Note *monoid_note = nullptr;
            for (auto &n : sp->sf->notes)
                if (n.name == "monoid") { monoid_note = &n; is_assoc = true; break; }
            if (!is_assoc && !is_comm && !monoid_note) continue;
            auto fail_law = [&](const string &msg, const char *rule = "goose/law/invalid") {
                lawfailed++;
                vitems.push_back({ sp->sf->line.fileidx, sp->sf->line.line, sp->sf->line.col,
                                   rule, "error", msg });
                NoteBadge(sp->sf->line.fileidx, sp->sf->line.line, "⚠ law failed", true);
                Diagnostic d;
                d.where = { sp->sf->line.fileidx, sp->sf->line.line, sp->sf->line.col,
                            sp->sf->line.line, sp->sf->line.col };
                d.message = msg;
                if (sp->sf->line.fileidx >= 0 && sp->sf->line.fileidx < (int)ast.sources.size())
                    d.text = RenderDiagnostic(d, ast.sources[sp->sf->line.fileidx].first,
                                              *ast.sources[sp->sf->line.fileidx].second);
                else d.text = msg;
                ast.Report(d);
            };
            if (!(pure && pure->IsPure(sp)) ||
                sp->params.size() != 2 || sp->rets.size() != 1 ||
                !SortOf(sp->params[0]->type) || !SortOf(sp->params[1]->type) || !SortOf(sp->rets[0]) ||
                SortOf(sp->params[0]->type) != SortOf(sp->params[1]->type) ||
                SortOf(sp->params[0]->type) != SortOf(sp->rets[0])) {
                lawtotal++;
                fail_law(cat("algebraic law note on `", sp->sf->qname, "` requires pure binary fn (T, T) -> T over scalar bitvector/bool"));
                continue;
            }
            // S6: Cross-axis trap conservation — refuse `@monoid`/`@associative`/`@commutative` on
            // bodies with surviving runtime traps (e.g. checked signed `+`/`-`/`*` overflow or narrowing).
            {
                bool has_trap = false;
                string trap_kind;
                set<FnSpec *> seen_law_traps;
                function<void(FnSpec *)> check_law_traps = [&](FnSpec *csp) {
                    if (!csp || !csp->body || !seen_law_traps.insert(csp).second) return;
                    ScanBodyTraps(csp->body,
                        [&](int, const char *kname, const Line &) {
                            if (!has_trap) { has_trap = true; trap_kind = kname; }
                        },
                        [](const Line &) {});
                    function<void(Node *)> w = [&](Node *x) {
                        if (!x || has_trap) return;
                        if (auto cl = Is<Call>(x); cl && cl->builtin < 0) {
                            if (cl->spec) check_law_traps(cl->spec);
                            for (auto ds : cl->dispatch) check_law_traps(ds);
                        }
                        RunChildren(x, w);
                    };
                    w(csp->body);
                };
                check_law_traps(sp);
                if (has_trap) {
                    lawtotal++;
                    const char *lkind = monoid_note ? "monoid" : is_assoc ? "associative" : "commutative";
                    fail_law(cat("@", lkind, " law failed for `", sp->sf->qname,
                                 "`: requires trap-free body (found surviving ", trap_kind,
                                 " trap; use unsigned/bitwise/min/max/saturating ops)"));
                    continue;
                }
            }
            string law_key;
            if (enable_fn_cache && !cache_dir.empty() && !report && dump_smt_dir.empty()) {
                Blake3 lkh;
                lkh.Update("z3law1\n");
                lkh.Update(CompilerSemHash()); lkh.UpdateByte(0);
                lkh.Update(z3_ver); lkh.UpdateByte(0);
                lkh.Update(cat(rlimit, "|", is_assoc ? 1 : 0, "|", is_comm ? 1 : 0, "|",
                               monoid_note ? monoid_note->args : string(), "\n"));
                lkh.Update(get_hasher().HashFnSpecModular(sp));
                lkh.UpdateByte('\n');
                if (!const_globals.empty() || !const_global_tables.empty()) {
                    vector<pair<string, string>> cg_entries;
                    cg_entries.reserve(const_globals.size() + const_global_tables.size());
                    for (auto &[vd, av] : const_globals)
                        if (vd && av) cg_entries.push_back({ string(vd->name), cat("G:", Z3_ast_to_string(c, av)) });
                    for (auto &[vd, h] : const_global_tables)
                        if (vd) cg_entries.push_back({ string(vd->name),
                            cat("T:", h.is_uns ? 1 : 0, ":", h.is_uns ? (int64_t)h.ulo : h.lo, ":",
                                h.is_uns ? (int64_t)h.uhi : h.hi, ":", h.len) });
                    std::sort(cg_entries.begin(), cg_entries.end());
                    for (auto &[nm, val] : cg_entries) {
                        lkh.Update(nm); lkh.UpdateByte('='); lkh.Update(val); lkh.UpdateByte(';');
                    }
                    lkh.UpdateByte('\n');
                }
                law_key = cas::KeyHex("z3law1", lkh.Hex());
                string lbuf;
                if (cas::Get(law_key, lbuf, "z3law") && lbuf.rfind("z3law 1\n", 0) == 0) {
                    size_t p = 8;
                    auto nl = lbuf.find('\n', p);
                    if (nl != string::npos) {
                        int dl_tot = 0, dl_prv = 0, dl_mon = 0, dl_comm = 0, dl_ass = 0;
                        long long dl_id = 0;
                        if (sscanf(lbuf.substr(p, nl - p).c_str(), "%d %d %d %lld %d %d",
                                   &dl_tot, &dl_prv, &dl_mon, &dl_id, &dl_comm, &dl_ass) == 6) {
                            lawtotal += dl_tot;
                            lawproven += dl_prv;
                            if (dl_mon) {
                                ast.proved_monoids[sp] = { (int64_t)dl_id, dl_comm != 0 };
                                ast.proved_assoc.insert(sp);
                            } else if (dl_ass) {
                                ast.proved_assoc.insert(sp);
                            }
                            p = nl + 1;
                            while (p < lbuf.size()) {
                                auto nl2 = lbuf.find('\n', p);
                                auto ln = nl2 == string::npos ? lbuf.substr(p) : lbuf.substr(p, nl2 - p);
                                p = nl2 == string::npos ? lbuf.size() : nl2 + 1;
                                if (ln.rfind("badge\t", 0) == 0) {
                                    NoteBadge(sp->sf->line.fileidx, sp->sf->line.line, ln.substr(6));
                                } else if (ln.rfind("vitem\t", 0) == 0) {
                                    auto tb = ln.find('\t', 6);
                                    if (tb != string::npos)
                                        vitems.push_back({ sp->sf->line.fileidx, sp->sf->line.line, sp->sf->line.col,
                                                           ln.substr(6, tb - 6), "note", ln.substr(tb + 1) });
                                }
                            }
                            z3fn_hits++;
                            continue;
                        }
                    }
                }
            }
            int b_ltot = lawtotal, b_lprv = lawproven, b_lf = lawfailed, b_ob = overbudget;
            size_t b_lvi = vitems.size();
            vector<string> law_badges;
            auto pt = sp->params[0]->type;
            bool monoid_ok = true;
            auto check_eq = [&](const char *kind, Z3_ast lhs, Z3_ast rhs) {
                lawtotal++;
                if (!lhs || !rhs || Z3_get_sort(c, lhs) != Z3_get_sort(c, rhs)) {
                    monoid_ok = false;
                    fail_law(cat("@", kind, " on `", sp->sf->qname, "` could not be symbolically evaluated by Z3"));
                    return;
                }
                st = State {};
                string model;
                auto r = Query(Z3_mk_eq(c, lhs, rhs), &model);
                if (r == 0) {
                    lawproven++;
                    vitems.push_back({ sp->sf->line.fileidx, sp->sf->line.line, sp->sf->line.col,
                                       cat("goose/law/", kind), "note",
                                       cat("@", kind, " proved for ", sp->sf->qname) });
                    string bt = monoid_note ? string("✓ monoid") : cat("✓ @", kind);
                    NoteBadge(sp->sf->line.fileidx, sp->sf->line.line, bt);
                    law_badges.push_back(std::move(bt));
                    if (report) fprintf(out, "law %s: @%s proved\n", string(sp->sf->qname).c_str(), kind);
                } else {
                    monoid_ok = false;
                    for (auto &ch : model) if (ch == '\n') ch = ' ';
                    auto msg = cat("@", kind, " law failed for `", sp->sf->qname, "`",
                                   model.empty() ? "" : cat(" (counterexample: ", model, ")"));
                    fail_law(msg, cat("goose/law/", kind).c_str());
                }
            };
            auto a = Fresh(pt, "law_a"), b = Fresh(pt, "law_b"), cv = Fresh(pt, "law_c");
            if (is_assoc) {
                auto ab = EvalPureBinary(sp, a, b);
                auto bc = EvalPureBinary(sp, b, cv);
                check_eq("associative", EvalPureBinary(sp, ab, cv), EvalPureBinary(sp, a, bc));
            }
            if (is_comm) {
                check_eq("commutative", EvalPureBinary(sp, a, b), EvalPureBinary(sp, b, a));
            }
            int64_t saved_id_val = 0;
            bool saved_comm_ok = false;
            if (monoid_note) {
                string arg = monoid_note->args;
                while (!arg.empty() && (arg.front() == ' ' || arg.front() == '(')) arg.erase(arg.begin());
                while (!arg.empty() && (arg.back() == ' ' || arg.back() == ')')) arg.pop_back();
                Z3_ast id_ast = nullptr;
                int64_t id_val = 0;
                auto srt = SortOf(pt);
                if (pt->kind == TY_BOOL) {
                    if (arg == "true") { id_ast = Z3_mk_true(c); id_val = 1; }
                    else if (arg == "false") { id_ast = Z3_mk_false(c); id_val = 0; }
                } else if (!arg.empty()) {
                    char *end = nullptr;
                    if (arg[0] == '-') {
                        auto iv = strtoll(arg.c_str(), &end, 0);
                        if (end && *end == 0) { id_ast = Z3_mk_int64(c, iv, srt); id_val = iv; }
                    } else {
                        auto uv = strtoull(arg.c_str(), &end, 0);
                        if (end && *end == 0) { id_ast = Z3_mk_unsigned_int64(c, uv, srt); id_val = (int64_t)uv; }
                    }
                }
                if (!id_ast) {
                    monoid_ok = false;
                    lawtotal++;
                    fail_law(cat("@monoid on `", sp->sf->qname, "` requires a scalar literal identity, got `", monoid_note->args, "`"));
                } else {
                    check_eq("monoid-left-id", EvalPureBinary(sp, id_ast, a), a);
                    check_eq("monoid-right-id", EvalPureBinary(sp, a, id_ast), a);
                    if (monoid_ok) {
                        auto ab = EvalPureBinary(sp, a, b), ba = EvalPureBinary(sp, b, a);
                        bool comm_ok = ab && ba && Query(Z3_mk_eq(c, ab, ba), nullptr) == 0;
                        ast.proved_monoids[sp] = { id_val, comm_ok };
                        ast.proved_assoc.insert(sp);
                        saved_id_val = id_val;
                        saved_comm_ok = comm_ok;
                    }
                }
            } else if (is_assoc && monoid_ok) {
                ast.proved_assoc.insert(sp);
            }
            if (!law_key.empty() && monoid_ok && lawfailed == b_lf && overbudget == b_ob) {
                z3fn_misses++;
                string payload = cat("z3law 1\n", lawtotal - b_ltot, " ", lawproven - b_lprv, " ",
                                     monoid_note ? 1 : 0, " ", (long long)saved_id_val, " ",
                                     saved_comm_ok ? 1 : 0, " ", is_assoc ? 1 : 0, "\n");
                for (auto &bt : law_badges) Append(payload, "badge\t", bt, "\n");
                for (size_t vi = b_lvi; vi < vitems.size(); vi++)
                    Append(payload, "vitem\t", vitems[vi].rule_id, "\t", vitems[vi].msg, "\n");
                cas::Put(law_key, payload, "z3law");
            } else if (!law_key.empty()) {
                z3fn_misses++;
            }
        }
    }

    // ---- Phase 29A: `sealed struct ... invariant P` helpers
    static bool HasSealedInvariants(Ast &a) {
        for (auto si : a.structinsts)
            if (si && si->st && si->st->issealed && !si->invariants.empty()) return true;
        return false;
    }

    static StructInst *SealedInvInst(TypeExpr *t) {
        if (!t) return nullptr;
        if (t->kind == TY_REF && t->ref) t = t->ref->sub;
        if (t && t->kind == TY_STRUCT && t->struc && t->struc->inst &&
            t->struc->inst->st && t->struc->inst->st->issealed && !t->struc->inst->invariants.empty())
            return t->struc->inst;
        return nullptr;
    }

    bool MayMutateSealed(const SStruct *st, const SFunction *sf, const Node *site = nullptr) const {
        if (!st || !st->issealed || !sf) return false;
        if (site) {
            int orig = ast.OriginFileOf(site->line.fileidx);
            if (orig != site->line.fileidx)
                return orig == st->line.fileidx && sf->line.fileidx == st->line.fileidx;
            return orig == st->line.fileidx || sf->trusted;
        }
        return sf->trusted || ast.OriginFileOf(sf->line.fileidx) == st->line.fileidx;
    }

    static StructLit *AsStructLit(Node *n) {
        if (!n) return nullptr;
        if (auto sl = Is<StructLit>(n)) return sl;
        if (auto c = Is<Call>(n); c && c->builtin == B_TUPLE_CTOR) return Is<StructLit>(c->defaultinit);
        return nullptr;
    }

    static bool SpUsesSealedInv(FnSpec *sp) {
        if (!sp) return false;
        for (auto p : sp->params) if (p && SealedInvInst(p->type)) return true;
        for (auto r : sp->rets) if (SealedInvInst(r)) return true;
        bool found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (SealedInvInst(x->exprtype)) { found = true; return; }
            if (auto vd = Is<VarDecl>(x)) {
                for (auto d : vd->defs) if (d && SealedInvInst(d->type)) { found = true; return; }
            }
            if (auto sl = AsStructLit(x); sl && sl->sinst && !sl->sinst->invariants.empty()) { found = true; return; }
            RunChildren(x, walk);
        };
        if (sp->body) walk(sp->body);
        return found;
    }

    void PreSeedStructFields(StructInst *si, VarDef *v) {
        if (!si || !v) return;
        auto tv = Target(v);
        for (size_t fi = 0; fi < si->st->fields.size() && fi < si->ftypes.size(); fi++) {
            auto &fld = si->st->fields[fi];
            auto ft = si->ftypes[fi];
            if (fld.ispad || !ft) continue;
            if (SortOf(ft)) FieldOf(tv, (int)fi, ft);
            else if (ft->kind == TY_SLICE || (ft->kind == TY_ARRAY && ft->arr->akind != A_FIXED))
                FieldLenOf(tv, (int)fi);
        }
    }

    Z3_ast EvalStructInv(StructInst *si, VarDef *v, Node *inv) {
        if (!si || !si->inv_self || !v || !inv) return nullptr;
        PreSeedStructFields(si, v);
        auto tv = Target(v);
        auto it = st.alias.find(si->inv_self);
        bool had = it != st.alias.end();
        VarDef *prev = had ? it->second : nullptr;
        st.alias[si->inv_self] = tv;
        auto res = EInv(inv);
        if (had) st.alias[si->inv_self] = prev;
        else st.alias.erase(si->inv_self);
        return res;
    }

    // Sealed struct instances whose invariant failed verification or has an unverified producer
    // (extern fn, global, or mutable outer container) must NEVER be assumed by callers.
    set<StructInst *> broken_sealed;
    bool sealed_precheck = false;

    void AssumeStructInv(StructInst *si, VarDef *v) {
        if (!si || !v || broken_sealed.count(si)) return;
        for (auto inv : si->invariants) {
            auto p = EvalStructInv(si, v, inv);
            if (IsBool(p)) {
                if (inv->line.line > 0) st.pc_lines[st.pc.size()] = { inv->line.fileidx, inv->line.line };
                st.pc.push_back(p);
            }
        }
    }

    void VerifyStructInv(Node *at, StructInst *si, VarDef *v, const char *ctx_label) {
        if ((dry && !sealed_precheck) || !si || si->invariants.empty() || !v) return;
        for (auto inv : si->invariants) {
            auto p = EvalStructInv(si, v, inv);
            string model;
            vector<int> core_ids;
            bool check_admit = !sealed_precheck && !dry && !st.unproved_assert_pc_ids.empty();
            auto r = IsBool(p) ? Query(p, sealed_precheck ? nullptr : &model,
                                       check_admit ? &core_ids : nullptr) : 3;
            if (sealed_precheck) {
                if (r != 0) broken_sealed.insert(si);
                continue;
            }
            total++;
            auto l = at ? at->Origin()->line : si->st->line;
            if (r == 0) {
                proven++;
                bool admitted = false;
                pair<int, int> admit_loc { -1, 0 };
                if (check_admit) {
                    for (int id : core_ids) {
                        if (id >= 0) {
                            auto ait = st.unproved_assert_pc_ids.find((size_t)id);
                            if (ait != st.unproved_assert_pc_ids.end()) {
                                admitted = true;
                                admit_loc = ait->second;
                                break;
                            }
                        }
                    }
                    if (admitted && ProvedWithoutUnprovedAsserts(p)) admitted = false;
                }
                if (admitted) {
                    admitted_by_assert++;
                    vitems.push_back({ l.fileidx, l.line, l.col,
                                       "goose/contract/admitted-by-assert", "error",
                                       cat("sealed struct ", si->st->qname, " invariant (", ctx_label,
                                           ") relies on unproved assert at line ", admit_loc.second) });
                    NoteBadge(l.fileidx, l.line, "⚠ admitted", true);
                } else {
                    vitems.push_back({ l.fileidx, l.line, l.col,
                                       "goose/invariant/proved", "note",
                                       cat("sealed struct ", si->st->qname, " invariant proved (", ctx_label, ")") });
                    NoteBadge(l.fileidx, l.line, "✓ proved", false);
                }
                if (report && out) {
                    auto file = l.fileidx < (int)ast.sources.size() ? ast.sources[l.fileidx].first.c_str() : "?";
                    fprintf(out, "%s:%d: sealed struct %s invariant: %s (%s)\n",
                            file, l.line, string(si->st->qname).c_str(),
                            admitted ? "proved (admitted by unproved assert)" : "proved", ctx_label);
                }
            } else {
                broken_sealed.insert(si);
                (r == 1 ? refuted : unknown)++;
                auto why = r == 1 ? "kept (not proved)" : r == 2 ? "kept (unknown: rlimit)" : "kept (not modeled)";
                string flatm = model;
                for (auto &ch : flatm) if (ch == '\n') ch = ' ';
                vitems.push_back({ l.fileidx, l.line, l.col,
                                   r == 2 ? "goose/invariant/unknown" : "goose/invariant/kept", "warning",
                                   flatm.empty() ? cat("sealed struct ", si->st->qname, " invariant ", why, " (", ctx_label, ")")
                                                 : cat("sealed struct ", si->st->qname, " invariant ", why, " (", ctx_label, "): ", flatm) });
                NoteBadge(l.fileidx, l.line, r == 2 ? "⚠ unknown" : "⚠ kept", true);
                if (r == 1 && check_refute_user && !dry &&
                    (!cur || !cur->sf || !ast.StdlibFile(cur->sf->line.fileidx))) {
                    ReportCheckRefuteError(l, flatm.empty()
                        ? cat("sealed struct `", si->st->qname, "` invariant refuted (", ctx_label, ")")
                        : cat("sealed struct `", si->st->qname, "` invariant refuted (", ctx_label, "): ", flatm));
                }
                if (report && out) {
                    auto file = l.fileidx < (int)ast.sources.size() ? ast.sources[l.fileidx].first.c_str() : "?";
                    fprintf(out, "%s:%d: sealed struct %s invariant: %s (%s)\n",
                            file, l.line, string(si->st->qname).c_str(), why, ctx_label);
                    if (!model.empty()) {
                        for (size_t i = 0; i < model.size(); ) {
                            auto j = model.find('\n', i);
                            if (j == string::npos) j = model.size();
                            fprintf(out, "    %.*s\n", (int)(j - i), model.data() + i);
                            i = j + 1;
                        }
                    }
                }
            }
        }
    }

    void PopulateStructLit(VarDef *v, StructLit *sl) {
        if (!v || !sl || !sl->sinst) return;
        auto bv64 = Z3_mk_bv_sort(c, 64);
        for (size_t fi = 0; fi < sl->sinst->st->fields.size(); fi++) {
            auto &fld = sl->sinst->st->fields[fi];
            if (fld.ispad) continue;
            auto finit = sl->InitFor((int)fi);
            if (!finit && fld.defaultval) finit = fld.defaultval;
            if (auto fal = finit ? Is<ArrayLit>(finit) : nullptr; fal && !fal->capexpr) {
                auto fn64 = fal->fillcount ? To64(E(fal->fillcount), fal->fillcount)
                                           : Z3_mk_int64(c, (int64_t)fal->elems.size(), bv64);
                if (fal->fillval) E(fal->fillval);
                else for (auto el : fal->elems) E(el);
                if (fn64) st.flens[{ v, (int)fi }] = fn64;
                continue;
            }
            if (finit) {
                auto fval = E(finit);
                if (fval && fi < sl->sinst->ftypes.size() && SortOf(sl->sinst->ftypes[fi])) {
                    auto wv = WidenTo(fval, finit, sl->sinst->ftypes[fi]);
                    if (wv) st.fields[{ v, (int)fi }] = wv;
                }
            } else if (fi < sl->sinst->ftypes.size() && sl->sinst->ftypes[fi]) {
                // Omitted field zero-initializes (0 / false / empty slice or array).
                auto ft = sl->sinst->ftypes[fi];
                if (ft->kind == TY_BOOL) st.fields[{ v, (int)fi }] = Z3_mk_false(c);
                else if (IsIntT(ft)) st.fields[{ v, (int)fi }] = Z3_mk_int64(c, 0, Z3_mk_bv_sort(c, IntBits(ft->intstorage)));
                else if (ft->kind == TY_SLICE || (ft->kind == TY_ARRAY && ft->arr->akind != A_FIXED))
                    st.flens[{ v, (int)fi }] = Z3_mk_int64(c, 0, bv64);
            }
        }
    }

    void VerifyReturnedSealed(Node *v, const char *ctx_label) {
        if (!v || !cur || !cur->sf) return;
        auto si = SealedInvInst(v->exprtype);
        if (!si || !MayMutateSealed(si->st, cur->sf)) return;
        if (auto id = Is<Ident>(StripRef(v)); id && id->vdef) {
            VerifyStructInv(v, si, id->vdef, ctx_label);
            return;
        }
        // StructLit, StructUpdate (lowered to StructLit), and B_DEFAULT were already verified at expression site;
        // non-extern calls return valid instances when not in broken_sealed.
        if (AsStructLit(v) || Is<StructUpdate>(v)) return;
        if (auto c = Is<Call>(v); c && (c->builtin == B_DEFAULT || (c->spec && !c->spec->sf->isextern && !broken_sealed.count(si))))
            return;
        // Unmodeled return expression (e.g. if/match/field): verify against fresh unconstrained struct.
        VarDef unk {};
        unk.type = v->exprtype;
        VerifyStructInv(v, si, &unk, ctx_label);
    }

    void VerifySealedCallArgs(Call *call) {
        if (!call || !cur || !cur->sf) return;
        if (auto dot = Is<Dot>(call->callee)) VerifyReturnedSealed(dot->obj, "call arg");
        for (auto a : call->args) VerifyReturnedSealed(a, "call arg");
    }

    void CheckMutatorExitInvariants(Node *at) {
        if (!cur || !cur->sf) return;
        for (auto p : cur->params) {
            if (!p || !p->type || p->type->kind != TY_REF || !p->type->ref ||
                p->type->cq || (p->type->ref->sub && p->type->ref->sub->cq)) continue;
            if (auto si = SealedInvInst(p->type); si && MayMutateSealed(si->st, cur->sf))
                VerifyStructInv(at, si, p, "mutator exit");
        }
    }

    void CollectUnverifiedSealedProducers() {
        // Recursively mark any sealed struct reachable inside an unverified container type
        // (globals, extern fns, outer structs, enum variants, arrays, slices, or optional refs).
        set<TypeExpr *> seen;
        function<void(TypeExpr *)> mark_contained = [&](TypeExpr *t) {
            if (!t || !seen.insert(t).second) return;
            if (auto si = SealedInvInst(t)) broken_sealed.insert(si);
            switch (t->kind) {
                case TY_REF: if (t->ref) mark_contained(t->ref->sub); break;
                case TY_SLICE: mark_contained(t->sub); break;
                case TY_ARRAY: if (t->arr) mark_contained(t->arr->sub); break;
                case TY_STRUCT:
                    if (t->struc && t->struc->inst)
                        for (auto ft : t->struc->inst->ftypes) mark_contained(ft);
                    break;
                case TY_ENUM:
                    if (t->enu && t->enu->inst)
                        for (auto &vf : t->enu->inst->vftypes)
                            for (auto ft : vf) mark_contained(ft);
                    break;
                default: break;
            }
        };
        for (auto g : ast.globals) if (g) mark_contained(g->type);
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->sf) continue;
            if ((sp->hasdefer || sp->sf->coro) && SpUsesSealedInv(sp)) {
                for (auto si : ast.structinsts)
                    if (si && !si->invariants.empty() && MayMutateSealed(si->st, sp->sf))
                        broken_sealed.insert(si);
            }
            if (!sp->sf->isextern) continue;
            for (auto r : sp->rets) mark_contained(r);
            for (auto p : sp->params)
                if (p && p->type && p->type->kind == TY_REF && !p->type->cq &&
                    p->type->ref && p->type->ref->sub && !p->type->ref->sub->cq)
                    mark_contained(p->type);
        }
        for (auto osi : ast.structinsts) {
            if (!osi) continue;
            for (auto ft : osi->ftypes) mark_contained(ft);
        }
        for (auto ei : ast.enuminsts) {
            if (!ei) continue;
            for (auto &vf : ei->vftypes)
                for (auto ft : vf) mark_contained(ft);
        }
        for (auto t : ast.alltypes) {
            if (!t) continue;
            if (t->kind == TY_ARRAY && t->arr) mark_contained(t->arr->sub);
            else if (t->kind == TY_SLICE) mark_contained(t->sub);
            else if (t->kind == TY_REF && t->ref && t->ref->optional) mark_contained(t->ref->sub);
        }
    }

    map<string, Z3_ast> gpu_coords;
    void Run() {
        auto hotset = (bounds_mode == 2 && bce) ? &bce->hotnodes : nullptr;
        bool has_sealed_invs = HasSealedInvariants(ast);
        broken_sealed.clear();
        opaque_proved.clear();
        set<FnSpec *> inlined_muts, inlined_opaque;
        {
            if (has_sealed_invs) CollectUnverifiedSealedProducers();
            // Collect mutators/constructors and @z3::opaque callees inlined by -O1 into live callers.
            function<void(Node *)> find_inlined = [&](Node *x) {
                if (!x) return;
                if (auto ib = Is<InlineBlock>(x); ib && ib->spec && ib->spec->sf && ib->spec->body) {
                    if (IsZ3Opaque(ib->spec)) inlined_opaque.insert(ib->spec);
                    if (has_sealed_invs && SpUsesSealedInv(ib->spec)) {
                        for (auto si : ast.structinsts)
                            if (si && !si->invariants.empty() && MayMutateSealed(si->st, ib->spec->sf)) {
                                inlined_muts.insert(ib->spec);
                                break;
                            }
                    }
                }
                RunChildren(x, find_inlined);
            };
            for (auto sp : ast.fnspecs)
                if (sp && sp->live && sp->body) find_inlined(sp->body);
        }
        set<FnSpec *> gpu_req_specs;
        for (auto &rq : ast.gpu_reqs)
            if (rq.spec && rq.kind != Ast::GpuEmitReq::REDUCE_PTX && !rq.is_reduce) gpu_req_specs.insert(rq.spec);
        // Step 42-0 (G3): populate `cf_fail_nodes` from deferred BCE checkfree failures so Z3
        // discharges them even without `--z3-bounds`, and record any `checkfree` fn called from
        // global initializers (which `Run()` does not walk) so we fail closed on `requires`.
        cf_fail_nodes.clear();
        cf_global_called.clear();
        if (bce) {
            for (auto &cf : bce->checkfreefails)
                for (auto nd : cf.nodes) if (nd) cf_fail_nodes.insert(nd);
        }
        {
            function<void(Node *)> scan_gl_cf = [&](Node *x) {
                if (!x) return;
                if (auto c = Is<Call>(x)) {
                    if (c->spec && c->spec->sf && c->spec->sf->checkfree) cf_global_called.insert(c->spec);
                    for (auto d : c->dispatch)
                        if (d && d->sf && d->sf->checkfree) cf_global_called.insert(d);
                } else if (auto ib = Is<InlineBlock>(x)) {
                    if (ib->spec && ib->spec->sf && ib->spec->sf->checkfree) cf_global_called.insert(ib->spec);
                }
                RunChildren(x, scan_gl_cf);
            };
            for (auto g : ast.globals) if (g) for (auto in : g->inits) scan_gl_cf(in);
        }
        auto sp_has_cf_fail = [&](FnSpec *sp) -> bool {
            if (cf_fail_nodes.empty() || !sp || !sp->body) return false;
            bool hit = false;
            function<void(Node *)> scan = [&](Node *x) {
                if (hit || !x) return;
                if (cf_fail_nodes.count(x)) { hit = true; return; }
                x->Children(scan);
            };
            scan(sp->body);
            return hit;
        };

        auto run_spec = [&](FnSpec *sp, bool is_gpu) {
            st = State {};
            gpu_coords.clear();
            opaque_ast_origin.clear();
            opaque_uf_origin.clear();
            opaque_havoc_vars.clear();
            heaviest_callee = { 0, "" };
            steps = 0;
            cur = sp;
            active_specs.clear();
            active_specs.push_back(sp);
            inl = 0;
            ovfoff = 0;
            in_vacuous = false;
            int saved_bm = bounds_mode;
            if ((is_gpu || (sp->sf && sp->sf->abortfree)) && bounds_mode < 1) bounds_mode = 1;
            bool prev_aer_cf = assume_entry_req;
            if (!sealed_precheck && sp->sf && sp->sf->checkfree && !sp->sf->requires_.empty()) {
                if (!bce || sp->sf->isexport || bce->opaquesites.count(sp) || cf_global_called.count(sp)) {
                    ReportCheckfreeReqError(sp->sf->line,
                        cat("checkfree fn `", sp->sf->qname,
                            "` with requires cannot be exported, called indirectly/from globals, or checked with --no-bce"));
                } else {
                    assume_entry_req = true;
                }
            }
            // Pre-seed slice/array param lengths at entry so short-circuit `&&`/`||` merges
            // never drop a parameter's lazy length symbol (e.g. `i < x.len && i < y.len`).
            for (auto p : sp->params) {
                if (!p || !p->type) continue;
                auto pt = p->type;
                if (pt->kind == TY_REF && pt->ref) pt = pt->ref->sub;
                if (pt && SortOf(pt)) ValOf(p);
                if (pt && (pt->kind == TY_SLICE || pt->kind == TY_ARRAY)) {
                    LenOf(p);
                    TypeExpr *et = pt->kind == TY_SLICE ? pt->sub : (pt->arr ? pt->arr->sub : nullptr);
                    if (auto es = SortOf(et)) ArrayOf(p, es);
                }
                if (auto si = StructInstOf(p->type)) PreSeedPodStruct(si, p);
                if (auto si = SealedInvInst(p->type)) AssumeStructInv(si, p);
            }
            cur_decreases_arg = Z3DecreasesArg(sp);
            cur_decreases_entry = nullptr;
            cur_decreases_unsigned = false;
            if (!cur_decreases_arg.empty())
                cur_decreases_entry = EvalDecreasesExpr(cur_decreases_arg, sp, nullptr, nullptr, nullptr, nullptr, cur_decreases_unsigned);
            auto saved_dry = dry;
            try {
                if (Exec(sp->body)) {
                    if (sp->body->tail) VerifyReturnedSealed(sp->body->tail, "return");
                    CheckMutatorExitInvariants(sp->body);
                }
            } catch (OutOfBudget &) {
                dry = saved_dry;
                in_vacuous = false;
                if (has_sealed_invs && sp->sf) {
                    for (auto si : ast.structinsts)
                        if (si && !si->invariants.empty() && MayMutateSealed(si->st, sp->sf))
                            broken_sealed.insert(si);
                }
                if (!sealed_precheck) overbudget++;
            }
            dry = saved_dry;
            assume_entry_req = prev_aer_cf;
            bounds_mode = saved_bm;
            cur_decreases_arg.clear();
            cur_decreases_entry = nullptr;
            active_specs.clear();
        };

        // Stage 53B (`53B-FAST-ITER`): When `fast_escalated_only` is set, compute the sound minimal
        // closure of specs needing Z3: escalated GPU/checkfree/#secret specs + callers of `checkfree` /
        // `#secret` fns with `requires` + transitively reachable `@z3::opaque` callees!
        unordered_set<FnSpec *> fast_keep_specs;
        bool fast_needs_sealed_precheck = false;
        if (fast_escalated_only) {
            unordered_set<FnSpec *> req_targets;
            for (auto sp : ast.fnspecs) {
                if (!sp || !sp->sf) continue;
                int sfi = sp->sf->line.fileidx;
                bool is_user_fn = (sfi == 0 || !ast.StdlibFile(sfi));
                if (sp->sf->isextern && (!sp->sf->requires_.empty() || sp->sf->clause != nullptr)) {
                    req_targets.insert(sp);
                }
                if (!sp->body) continue;
                bool is_gpu = Ast::IsGpuKernel(sp->sf) || gpu_req_specs.count(sp) > 0;
                bool is_cf = sp->sf->checkfree || sp->sf->abortfree || sp_has_cf_fail(sp);
                bool is_sec = pure && pure->secret_trap_specs.count(sp) > 0;
                bool is_user_c = is_user_fn && (!sp->sf->requires_.empty() || !sp->sf->ensures_.empty() ||
                                                sp->sf->clause != nullptr || FnHasPostContract(sp) ||
                                                HasContract(ast, sp->body, bounds_mode, hotset) ||
                                                (has_sealed_invs && SpUsesSealedInv(sp)));
                if (is_gpu || is_cf || is_sec || is_user_c) fast_keep_specs.insert(sp);
                if ((sp->sf->checkfree || sp->sf->abortfree || is_sec || is_user_fn) &&
                    (!sp->sf->requires_.empty() || sp->sf->clause != nullptr))
                    req_targets.insert(sp);
            }
            if (has_sealed_invs) {
                for (auto si : ast.structinsts) {
                    if (si && si->st && !si->invariants.empty() &&
                        (si->st->line.fileidx == 0 || !ast.StdlibFile(si->st->line.fileidx))) {
                        fast_needs_sealed_precheck = true;
                        break;
                    }
                }
            }
            if (!req_targets.empty()) {
                for (auto sp : ast.fnspecs) {
                    if (!sp || !sp->sf || !sp->body || !sp->live || fast_keep_specs.count(sp)) continue;
                    bool calls_req = false;
                    function<void(Node *)> scan_req = [&](Node *x) {
                        if (calls_req || !x) return;
                        if (auto cl = Is<Call>(x)) {
                            if (cl->spec && req_targets.count(cl->spec)) { calls_req = true; return; }
                            for (auto ds : cl->dispatch)
                                if (ds && req_targets.count(ds)) { calls_req = true; return; }
                        } else if (auto ib = Is<InlineBlock>(x); ib && ib->spec && req_targets.count(ib->spec)) {
                            calls_req = true; return;
                        }
                        x->Children(scan_req);
                    };
                    scan_req(sp->body);
                    if (calls_req) fast_keep_specs.insert(sp);
                }
            }
            // Transitively include reachable `@z3::opaque` callees so Pass 1 populates `opaque_proved`!
            vector<FnSpec *> work(fast_keep_specs.begin(), fast_keep_specs.end());
            for (size_t wi = 0; wi < work.size(); wi++) {
                FnSpec *cur_w = work[wi];
                if (!cur_w || !cur_w->body) continue;
                function<void(Node *)> scan_opq = [&](Node *x) {
                    if (!x) return;
                    auto add_opq = [&](FnSpec *cal) {
                        if (cal && cal->body && IsZ3Opaque(cal) && fast_keep_specs.insert(cal).second)
                            work.push_back(cal);
                    };
                    if (auto cl = Is<Call>(x)) {
                        add_opq(cl->spec);
                        for (auto ds : cl->dispatch) add_opq(ds);
                    } else if (auto ib = Is<InlineBlock>(x)) {
                        add_opq(ib->spec);
                    }
                    x->Children(scan_opq);
                };
                scan_opq(cur_w->body);
            }
            if (has_sealed_invs) {
                for (auto sp : fast_keep_specs)
                    if (SpUsesSealedInv(sp)) { fast_needs_sealed_precheck = true; break; }
            }
        }

        unique_ptr<ast_hash::AstSemanticHasher> fn_hasher;
        auto collect_spec_nodes = [&](FnSpec *sp, vector<Node *> &nodes_out) {
            nodes_out.clear();
            function<void(Node *)> collect = [&](Node *x) {
                if (!x) return;
                nodes_out.push_back(x);
                if (auto ib = Is<InlineBlock>(x); ib && ast_hash::AstSemanticHasher::IsPureImmutableOpaqueInline(ib)) {
                    ast_hash::AstSemanticHasher::ForEachOpaqueHeaderStmt(ib, [&](const Node *s0) {
                        collect(const_cast<Node *>(s0));
                    });
                    return;
                }
                x->Children(collect);
            };
            collect(sp->body);
        };
        auto hash_spec_env = [&](Blake3 &kh, FnSpec *sp, const vector<Node *> &nodes, bool uses_sealed) {
            if (!fn_hasher) fn_hasher = make_unique<ast_hash::AstSemanticHasher>(ast);
            kh.Update(fn_hasher->HashFnSpecModular(sp));
            kh.UpdateByte('\n');
            if (uses_sealed) {
                for (auto si : ast.structinsts) {
                    if (!si || si->invariants.empty()) continue;
                    kh.Update(cat("SI:", si->st->qname, ":", fn_hasher->HashStruct(si->st), ":",
                                  fn_hasher->HashStructInst(si), ":",
                                  broken_sealed.count(si) ? 1 : 0, ":",
                                  MayMutateSealed(si->st, sp->sf) ? 1 : 0, ";"));
                }
                kh.UpdateByte('\n');
            }
            for (auto &rt : sp->roots)
                kh.Update(cat(rt.exact ? 1 : 0, rt.concrete ? 1 : 0, rt.unknown ? 1 : 0, ":", rt.ownerparam, ":", rt.cls, ";"));
            kh.UpdateByte('|');
            for (auto &vw : sp->views) kh.Update(cat(vw.cls, ";"));
            kh.UpdateByte('\n');
            for (size_t ni = 0; ni < nodes.size(); ni++) {
                auto x = nodes[ni];
                uint8_t fl = 0;
                if ((bounds_mode == 2 || !cf_fail_nodes.empty()) && WantBoundNode(x)) fl |= 1;
                if (auto ix = Is<Index>(x); ix && ix->nobc) fl |= 2;
                else if (auto se = Is<SliceExpr>(x); se && se->nobc) fl |= 2;
                else if (auto cl = Is<Call>(x); cl && cl->nobc) fl |= 2;
                if (auto ac = Is<AsCast>(x); ac && ac->nochk) fl |= 4;
                else if (auto bi = Is<Binary>(x); bi && bi->nochk) fl |= 4;
                else if (auto asg = Is<Assign>(x); asg && asg->nochk) fl |= 4;
                else if (auto id = Is<IncDec>(x); id && id->nochk) fl |= 4;
                if (auto bi = Is<Binary>(x); bi && bi->nonneg) fl |= 8;
                if (auto ac = Is<AsCast>(x); ac && ac->nobc) fl |= 16;
                if (auto ife = Is<IfExpr>(x); ife && ife->nobc) fl |= 32;
                if (fl) { kh.Update(cat(ni, ":", (int)fl, ",")); }
                if (auto id = Is<Ident>(x); id && id->vdef && id->vdef->isglobal) {
                    if (auto cg_it = const_globals.find(id->vdef); cg_it != const_globals.end()) {
                        kh.Update(cat("G", ni, ":", Z3_ast_to_string(c, cg_it->second), ";"));
                    } else if (auto ct_it = const_global_tables.find(id->vdef); ct_it != const_global_tables.end()) {
                        auto &h = ct_it->second;
                        kh.Update(cat("T", ni, ":", h.is_uns ? 1 : 0, ":",
                                      h.is_uns ? (int64_t)h.ulo : h.lo, ":",
                                      h.is_uns ? (int64_t)h.uhi : h.hi, ":", h.len, ";"));
                    }
                }
                if (auto cl = Is<Call>(x); cl && cl->builtin < 0 && (cl->spec || !cl->dispatch.empty())) {
                    auto hash_callee = [&](char tag, FnSpec *csp) {
                        bool is_p = pure && pure->IsPure(csp);
                        bool has_c = HasClauses(csp);
                        auto kit = contracts.find(csp);
                        bool has_snap = kit != contracts.end();
                        bool is_tr = has_snap && Trusted(csp, kit->second);
                        size_t nreq = has_snap ? kit->second.req.size() : 0;
                        kh.Update(cat(tag, ni, ":", is_p ? 1 : 0, has_c ? 1 : 0, has_snap ? 1 : 0, is_tr ? 1 : 0,
                                      Closed(csp) ? 1 : 0, ":", nreq, ":",
                                      IsZ3Opaque(csp) ? 1 : 0, opaque_proved.count(csp) ? 1 : 0,
                                      csp->sf->checkfree ? 1 : 0, ":", Z3FuelOf(csp)));
                        if ((has_c || has_snap || tag == 'D') && bce) {
                            auto eit = bce->effects.find(csp);
                            if (eit != bce->effects.end()) {
                                auto &ef = eit->second;
                                kh.Update(cat("E", ef.opaque ? 1 : 0, ef.intopaque ? 1 : 0));
                                for (int p : ef.params) kh.Update(cat("p", p));
                                for (int p : ef.intparams) kh.Update(cat("i", p));
                                vector<string> vnames, ivnames;
                                for (auto v : ef.vars) vnames.push_back(v ? string(v->name) : string());
                                for (auto v : ef.intvars) ivnames.push_back(v ? string(v->name) : string());
                                std::sort(vnames.begin(), vnames.end());
                                std::sort(ivnames.begin(), ivnames.end());
                                for (auto &vn : vnames) kh.Update(cat("v", vn.size(), ":", vn));
                                for (auto &vn : ivnames) kh.Update(cat("w", vn.size(), ":", vn));
                            }
                        }
                        uint64_t unw_bits = 0;
                        for (size_t pi = 0; pi < csp->argtypes.size() && pi < 64; pi++)
                            if (ParamUnwrittenByClass(csp, pi)) unw_bits |= (1ULL << pi);
                        kh.Update(cat("U", unw_bits));
                        kh.UpdateByte(';');
                    };
                    if (cl->spec) hash_callee('C', cl->spec);
                    for (auto dsp : cl->dispatch) if (dsp) hash_callee('D', dsp);
                }
                if (auto ib = Is<InlineBlock>(x); ib && ib->spec) {
                    kh.Update(cat("I", ni, ":", IsZ3Opaque(ib->spec) ? 1 : 0, ":",
                                  opaque_proved.count(ib->spec) ? 1 : 0, ":",
                                  FnHasPostContract(ib->spec) ? 1 : 0, ":",
                                  (ib->spec->sf && ib->spec->sf->checkfree) ? 1 : 0, ":",
                                  Z3FuelOf(ib->spec), ";"));
                }
            }
        };

        // Pass 0 (precheck): when sealed struct invariants exist, silently verify ALL declaring-file
        // & trusted mutators/constructors (including -O1 inlined ones) to finalize `broken_sealed`
        // BEFORE any function (even in the same declaring file) is allowed to assume an invariant.
        // `53C-FAST-DEV-BUILD-CAS`: `z3seal1` CAS caches clean mutators (`broken_sealed` unchanged).
        if (has_sealed_invs && (!fast_escalated_only || fast_needs_sealed_precheck)) {
            set<IfExpr *> precheck_dry;
            dry = &precheck_dry;
            sealed_precheck = true;
            vector<Node *> pnodes;
            for (auto sp : ast.fnspecs) {
                if (!sp || !sp->sf || !sp->body) continue;
                if (!sp->live && !inlined_muts.count(sp)) continue;
                bool is_mut = false;
                for (auto si : ast.structinsts)
                    if (si && !si->invariants.empty() && MayMutateSealed(si->st, sp->sf)) { is_mut = true; break; }
                if (!is_mut || !SpUsesSealedInv(sp)) continue;
                string skey;
                if (enable_fn_cache && !cache_dir.empty() && !report && dump_smt_dir.empty()) {
                    collect_spec_nodes(sp, pnodes);
                    Blake3 skh;
                    skh.Update("z3seal1\n");
                    skh.Update(CompilerSemHash()); skh.UpdateByte(0);
                    skh.Update(z3_ver); skh.UpdateByte(0);
                    uint64_t dist_bits = 0;
                    for (size_t pi = 0; pi < sp->sf->params.size() && pi < 64; pi++)
                        if (sp->sf->params[pi].isdistinct) dist_bits |= (1ULL << pi);
                    skh.Update(cat(rlimit, "|", bounds_mode, "|", sp->sf->isexport ? 1 : 0, "|",
                                   dist_bits, "|", sp->sf->abortfree ? 1 : 0, "|",
                                   assume_entry_req ? 1 : 0, "|", Z3FuelOf(sp), "|",
                                   Z3DecreasesArg(sp), "|", pnodes.size(), "\n"));
                    hash_spec_env(skh, sp, pnodes, true);
                    skey = cas::KeyHex("z3seal1", skh.Hex());
                    string scached;
                    if (cas::Get(skey, scached, "z3seal") && scached == "ok\n") {
                        z3fn_hits++;
                        continue;
                    }
                }
                z3fn_precheck++;
                size_t b_br = broken_sealed.size();
                int b_ob = overbudget;
                run_spec(sp, false);
                if (!skey.empty() && broken_sealed.size() == b_br && overbudget == b_ob)
                    cas::Put(skey, "ok\n", "z3seal");
            }
            sealed_precheck = false;
            dry = nullptr;
        }

        // Main pass: verify all specs using finalized `broken_sealed`.
        // Step 44-0 (CP-138c) + `53C-FAST-DEV-BUILD-CAS`: Unified modular `z3fn14` CAS + share-nothing
        // parallel worker dispatch covering regular, sealed, callers-of-Closed, and `--verdict` specs.
        auto check_z3fn_cache = [&](FnSpec *sp, bool is_gpu, bool uses_sealed,
                                    vector<Node *> &nodes_out, string &key_out, bool &can_cache_out,
                                    vector<IfExpr *> *defer_elide = nullptr) -> bool {
            can_cache_out = false;
            nodes_out.clear();
            key_out.clear();
            bool has_req = !sp->sf->requires_.empty() || sp->sf->clause != nullptr;
            bool is_cf_req = sp->sf && sp->sf->checkfree && has_req;
            bool cf_req_ok = is_cf_req && bce && !sp->sf->isexport &&
                             !bce->opaquesites.count(sp) && !cf_global_called.count(sp);
            if (!enable_fn_cache || cache_dir.empty() || sealed_precheck || dry ||
                report || is_gpu || !dump_smt_dir.empty() || (Closed(sp) && has_req && !is_cf_req))
                return false;
            if (is_cf_req && !cf_req_ok) return false;
            collect_spec_nodes(sp, nodes_out);
            auto &nodes = nodes_out;

            Blake3 kh;
            kh.Update("z3fn14\n");
            kh.Update(CompilerSemHash()); kh.UpdateByte(0);
            kh.Update(z3_ver); kh.UpdateByte(0);
            uint64_t dist_bits = 0;
            for (size_t pi = 0; pi < sp->sf->params.size() && pi < 64; pi++)
                if (sp->sf->params[pi].isdistinct) dist_bits |= (1ULL << pi);
            kh.Update(cat(rlimit, "|", bounds_mode, "|", sp->sf->isexport ? 1 : 0, "|", dist_bits, "|",
                          (assume_entry_req || cf_req_ok) ? 1 : 0, "|", FnHasPostContract(sp) ? 1 : 0, "|",
                          IsZ3Opaque(sp) ? 1 : 0, "|", Z3FuelOf(sp), "|", Z3DecreasesArg(sp), "|",
                          collect_claims ? 1 : 0, "|", spec_audit ? 1 : 0, "|",
                          want_failures ? 1 : 0, "|", check_refute_user ? 1 : 0, "|",
                          uses_sealed ? 1 : 0, "|", sp->sf->checkfree ? 1 : 0, "|",
                          sp->sf->abortfree ? 1 : 0, "|", sp->sf->clause ? 1 : 0, "|",
                          nodes.size(), "\n"));
            hash_spec_env(kh, sp, nodes, uses_sealed);
            can_cache_out = true;
            key_out = cas::KeyHex("z3fn14", kh.Hex());
            string cached;
            if (cas::Get(key_out, cached, "z3fn")) {
                auto nl1 = cached.find('\n');
                if (nl1 != string::npos && cached.compare(0, nl1, "z3fn 3") == 0) {
                    size_t pos = nl1 + 1;
                    auto next_line = [&](string &ln) -> bool {
                        if (pos >= cached.size()) return false;
                        auto nl = cached.find('\n', pos);
                        if (nl == string::npos) { ln = cached.substr(pos); pos = cached.size(); }
                        else { ln = cached.substr(pos, nl - pos); pos = nl + 1; }
                        return true;
                    };
                    string l_cnt, l_if, l_bc, l_chk;
                    if (next_line(l_cnt) && next_line(l_if) && next_line(l_bc) && next_line(l_chk)) {
                        int d[19] = {};
                        if (sscanf(l_cnt.c_str(), "%d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d",
                                   &d[0], &d[1], &d[2], &d[3], &d[4], &d[5], &d[6], &d[7], &d[8],
                                   &d[9], &d[10], &d[11], &d[12], &d[13], &d[14], &d[15], &d[16],
                                   &d[17], &d[18]) == 19) {
                            auto parse_idxs = [&](const string &ln, const char *pfx, vector<size_t> &out_v) -> bool {
                                size_t plen = strlen(pfx);
                                if (ln.compare(0, plen, pfx) != 0) return false;
                                const char *p = ln.c_str() + plen;
                                while (*p) {
                                    while (*p == ' ') p++;
                                    if (!*p) break;
                                    char *end = nullptr;
                                    unsigned long long v = strtoull(p, &end, 10);
                                    if (end == p || v >= nodes.size()) return false;
                                    out_v.push_back((size_t)v);
                                    p = end;
                                }
                                return true;
                            };
                            vector<size_t> if_idxs, bc_idxs, chk_idxs;
                            vector<IfExpr *> cfe_nodes;
                            vector<SiteOutcome> cached_sites;
                            vector<string> tail_lines;
                            bool tail_ok = parse_idxs(l_if, "if_true", if_idxs) &&
                                           parse_idxs(l_bc, "nobc", bc_idxs) &&
                                           parse_idxs(l_chk, "nochk", chk_idxs);
                            if (tail_ok) {
                                string bln;
                                while (next_line(bln)) {
                                    if (bln.rfind("cf_entry", 0) == 0) {
                                        vector<size_t> cfe_idxs;
                                        if (!parse_idxs(bln, "cf_entry", cfe_idxs)) { tail_ok = false; break; }
                                        for (size_t idx : cfe_idxs) {
                                            auto ife = Is<IfExpr>(nodes[idx]);
                                            if (!ife) { tail_ok = false; break; }
                                            cfe_nodes.push_back(ife);
                                        }
                                        if (!tail_ok) break;
                                    } else if (bln.rfind("site ", 0) == 0) {
                                        const char *p = bln.c_str() + 5;
                                        while (*p) {
                                            while (*p == ' ') p++;
                                            if (!*p) break;
                                            unsigned long long ni = 0;
                                            int ridx = 0, sok = 0;
                                            int nch = 0;
                                            if (sscanf(p, "%llu:%d:%d%n", &ni, &ridx, &sok, &nch) != 3 ||
                                                nch <= 0 || ni >= nodes.size() || ridx < 0) {
                                                tail_ok = false; break;
                                            }
                                            auto cl = Is<Call>(nodes[(size_t)ni]);
                                            if (!cl || !cl->spec) { tail_ok = false; break; }
                                            auto kit = contracts.find(cl->spec);
                                            if (kit == contracts.end() || (size_t)ridx >= kit->second.req.size()) {
                                                tail_ok = false; break;
                                            }
                                            cached_sites.push_back({ cl, cl->spec, ridx, kit->second.req[(size_t)ridx].key, sok != 0 });
                                            p += nch;
                                        }
                                        if (!tail_ok) break;
                                    } else {
                                        tail_lines.push_back(std::move(bln));
                                    }
                                }
                            }
                            if (tail_ok) {
                                total += d[0]; proven += d[1]; refuted += d[2]; unknown += d[3]; vacuous += d[4];
                                sitetotal += d[5]; siteproven += d[6]; ovftotal += d[7]; ovfproved += d[8];
                                idxtotal += d[9]; idxproved += d[10]; poptotal += d[11]; popproved += d[12];
                                slicetotal += d[13]; sliceproved += d[14]; assertproved += d[15]; overbudget += d[16];
                                unused_assumptions_total += d[17]; rlimit_headroom_warns += d[18];
                                for (size_t idx : if_idxs) {
                                    if (auto ife = Is<IfExpr>(nodes[idx]); ife && ife->cond) {
                                        if (defer_elide) defer_elide->push_back(ife);
                                        else MarkContractProved(ife);
                                    }
                                }
                                for (auto x : nodes) {
                                    if (auto ib = Is<InlineBlock>(x); ib && ib->spec &&
                                        ast_hash::AstSemanticHasher::IsPureImmutableOpaqueInline(ib) &&
                                        opaque_proved.count(ib->spec) && ib->body) {
                                        function<void(Node *)> elide_opq_ens = [&](Node *y) {
                                            if (!y || Is<InlineBlock>(y)) return;
                                            if (auto ie = Is<IfExpr>(y); ie && ie->contract == 2 && ie->cond) {
                                                if (defer_elide) defer_elide->push_back(ie);
                                                else MarkContractProved(ie);
                                                return;
                                            }
                                            y->Children(elide_opq_ens);
                                        };
                                        for (auto st0 : ib->body->stmts) elide_opq_ens(st0);
                                        elide_opq_ens(ib->body->tail);
                                    }
                                }
                                for (size_t idx : bc_idxs) {
                                    auto x = nodes[idx];
                                    if (auto ix = Is<Index>(x)) ix->nobc = true;
                                    else if (auto se = Is<SliceExpr>(x)) se->nobc = true;
                                    else if (auto cl = Is<Call>(x)) cl->nobc = true;
                                    else if (auto ac = Is<AsCast>(x)) ac->nobc = true;
                                }
                                for (size_t idx : chk_idxs) {
                                    auto x = nodes[idx];
                                    if (auto ac = Is<AsCast>(x)) ac->nochk = true;
                                    else if (auto bi = Is<Binary>(x)) bi->nochk = true;
                                    else if (auto asg = Is<Assign>(x)) asg->nochk = true;
                                    else if (auto id = Is<IncDec>(x)) id->nochk = true;
                                }
                                for (auto ife : cfe_nodes) cf_entry_checks.push_back({ sp, ife });
                                for (auto &so : cached_sites) {
                                    if (so.ok) siteok[{ so.callee, so.key }].insert(so.call);
                                    else sitebad.insert({ so.callee, so.key });
                                }
                                int fi = sp->sf->line.fileidx, base_ln = sp->sf->line.line;
                                auto resolve_loc = [&](bool by_node, const string &tok, int &out_fi, int &out_ln) -> bool {
                                    if (by_node) {
                                        size_t ni = (size_t)strtoull(tok.c_str(), nullptr, 10);
                                        if (ni >= nodes.size()) return false;
                                        auto &ol = nodes[ni]->Origin()->line;
                                        out_fi = ol.fileidx; out_ln = ol.line;
                                        return true;
                                    }
                                    if (fi < 0 || base_ln <= 0) return false;
                                    out_fi = fi; out_ln = base_ln + atoi(tok.c_str());
                                    return true;
                                };
                                for (const auto &bln : tail_lines) {
                                    bool is_b = bln.rfind("badge ", 0) == 0, is_nb = bln.rfind("nbadge ", 0) == 0;
                                    bool is_v = bln.rfind("vitem ", 0) == 0, is_nv = bln.rfind("nvitem ", 0) == 0;
                                    bool is_c = bln.rfind("claim ", 0) == 0, is_nc = bln.rfind("nclaim ", 0) == 0;
                                    if (is_b || is_nb) {
                                        size_t p0 = is_nb ? 7 : 6;
                                        auto tab1 = bln.find('\t', p0);
                                        auto tab2 = tab1 == string::npos ? string::npos : bln.find('\t', tab1 + 1);
                                        int rfi = -1, rln = 0;
                                        if (tab1 != string::npos && tab2 != string::npos &&
                                            resolve_loc(is_nb, bln.substr(p0, tab1 - p0), rfi, rln))
                                            NoteBadge(rfi, rln, bln.substr(tab2 + 1), bln[tab1 + 1] == '1');
                                    } else if (bln.rfind("partrec ", 0) == 0) {
                                        partial_recursive_fns.push_back(bln.substr(8));
                                    } else if (is_v || is_nv) {
                                        size_t p0 = is_nv ? 7 : 6;
                                        auto t1 = bln.find('\t', p0);
                                        auto t2 = t1 == string::npos ? string::npos : bln.find('\t', t1 + 1);
                                        auto t3 = t2 == string::npos ? string::npos : bln.find('\t', t2 + 1);
                                        auto t4 = t3 == string::npos ? string::npos : bln.find('\t', t3 + 1);
                                        int rfi = -1, rln = 0;
                                        if (t1 != string::npos && t2 != string::npos && t3 != string::npos && t4 != string::npos &&
                                            resolve_loc(is_nv, bln.substr(p0, t1 - p0), rfi, rln)) {
                                            int col = atoi(bln.substr(t1 + 1, t2 - t1 - 1).c_str());
                                            vitems.push_back({ rfi, rln, col,
                                                               bln.substr(t2 + 1, t3 - t2 - 1),
                                                               bln.substr(t3 + 1, t4 - t3 - 1),
                                                               bln.substr(t4 + 1) });
                                        }
                                    } else if (is_c || is_nc) {
                                        size_t p0 = is_nc ? 7 : 6;
                                        auto t1 = bln.find('\t', p0);
                                        auto t2 = t1 == string::npos ? string::npos : bln.find('\t', t1 + 1);
                                        auto t3 = t2 == string::npos ? string::npos : bln.find('\t', t2 + 1);
                                        auto t4 = t3 == string::npos ? string::npos : bln.find('\t', t3 + 1);
                                        int rfi = -1, rln = 0;
                                        if (t1 != string::npos && t2 != string::npos && t3 != string::npos && t4 != string::npos &&
                                            resolve_loc(is_nc, bln.substr(p0, t1 - p0), rfi, rln)) {
                                            int pc_tot = atoi(bln.substr(t1 + 1, t2 - t1 - 1).c_str());
                                            string knd = bln.substr(t2 + 1, t3 - t2 - 1);
                                            string sh = bln.substr(t3 + 1, t4 - t3 - 1);
                                            string ccsv = bln.substr(t4 + 1);
                                            vector<int> cids;
                                            size_t cp = 0;
                                            while (cp < ccsv.size()) {
                                                size_t cm = ccsv.find(',', cp);
                                                auto tk = ccsv.substr(cp, cm == string::npos ? string::npos : cm - cp);
                                                if (!tk.empty()) cids.push_back(atoi(tk.c_str()));
                                                if (cm == string::npos) break;
                                                cp = cm + 1;
                                            }
                                            z3_claims.push_back({ std::move(knd), rfi, rln, pc_tot,
                                                                  std::move(cids), std::move(sh) });
                                        }
                                    }
                                }
                                z3fn_hits++;
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        };

        auto run_and_publish_z3fn = [&](FnSpec *sp, bool is_gpu, const vector<Node *> &nodes, const string &fn_key) {
            z3fn_misses++;
            int b_adm = admitted_by_assert;
            size_t b_broken = broken_sealed.size();
            int b_cf_err = checkfree_req_errors;
            int b_cr_err = check_refute_errors;
            int b_dec_err = decreases_failed;
            int b_inc_err = inconsistent_recursive;
            size_t b_vi = vitems.size();
            size_t b_zc = z3_claims.size();
            size_t b_cfe = cf_entry_checks.size();
            size_t b_so = spec_site_outcomes.size();
            size_t b_pr = partial_recursive_fns.size();
            size_t b_pe = pending_elide_ifs.size();
            int b[19] = { total, proven, refuted, unknown, vacuous, sitetotal, siteproven,
                          ovftotal, ovfproved, idxtotal, idxproved, poptotal, popproved,
                          slicetotal, sliceproved, assertproved, overbudget,
                          unused_assumptions_total, rlimit_headroom_warns };
            vector<uint8_t> pre_flags(nodes.size(), 0);
            for (size_t ni = 0; ni < nodes.size(); ni++) {
                auto x = nodes[ni];
                if (auto ife = Is<IfExpr>(x); ife && ife->cond && Is<BoolLit>(ife->cond) && Is<BoolLit>(ife->cond)->val)
                    pre_flags[ni] |= 1;
                if (auto ix = Is<Index>(x); ix && ix->nobc) pre_flags[ni] |= 2;
                else if (auto se = Is<SliceExpr>(x); se && se->nobc) pre_flags[ni] |= 2;
                else if (auto cl = Is<Call>(x); cl && cl->nobc) pre_flags[ni] |= 2;
                else if (auto ac = Is<AsCast>(x); ac && ac->nobc) pre_flags[ni] |= 2;
                if (auto ac = Is<AsCast>(x); ac && ac->nochk) pre_flags[ni] |= 4;
                else if (auto bi = Is<Binary>(x); bi && bi->nochk) pre_flags[ni] |= 4;
                else if (auto asg = Is<Assign>(x); asg && asg->nochk) pre_flags[ni] |= 4;
                else if (auto id = Is<IncDec>(x); id && id->nochk) pre_flags[ni] |= 4;
            }
            vector<tuple<int, int, string, bool>> captured_badges;
            spec_badge_log = &captured_badges;
            run_spec(sp, is_gpu);
            spec_badge_log = nullptr;
            if (fn_key.empty()) return;

            unordered_set<IfExpr *> newly_elided;
            for (size_t pe = b_pe; pe < pending_elide_ifs.size(); pe++) newly_elided.insert(pending_elide_ifs[pe]);
            int a[19] = { total, proven, refuted, unknown, vacuous, sitetotal, siteproven,
                          ovftotal, ovfproved, idxtotal, idxproved, poptotal, popproved,
                          slicetotal, sliceproved, assertproved, overbudget,
                          unused_assumptions_total, rlimit_headroom_warns };
            int d_cnt[19];
            for (int k = 0; k < 19; k++) d_cnt[k] = a[k] - b[k];
            bool kept_ok = (d_cnt[2] == 0 && d_cnt[3] == 0) || (!require_proved && !want_failures && !check_refute_user);
            if (kept_ok && admitted_by_assert == b_adm && broken_sealed.size() == b_broken &&
                overbudget == b[16] && checkfree_req_errors == b_cf_err && check_refute_errors == b_cr_err &&
                decreases_failed == b_dec_err && inconsistent_recursive == b_inc_err) {
                string payload;
                if (SerializeZ3FnCachePayload(sp, nodes, pre_flags, newly_elided, d_cnt,
                                              captured_badges, partial_recursive_fns, b_pr,
                                              vitems, b_vi, z3_claims, b_zc,
                                              cf_entry_checks, b_cfe,
                                              spec_site_outcomes, b_so, true, payload)) {
                    cas::Put(fn_key, payload, "z3fn");
                }
            }
        };

        auto try_z3fn_cache = [&](FnSpec *sp, bool is_gpu, bool uses_sealed) -> bool {
            vector<Node *> nodes;
            string fn_key;
            bool can_cache = false;
            if (check_z3fn_cache(sp, is_gpu, uses_sealed, nodes, fn_key, can_cache)) return true;
            if (!can_cache) return false;
            run_and_publish_z3fn(sp, is_gpu, nodes, fn_key);
            return true;
        };

        // Pass 1: verify @z3::opaque specs' own bodies first (including -O1 inlined ones)
        // so callers can safely assume their verified `ensures` without leaking body details.
        set<FnSpec *> opaque_ran;
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->sf || !sp->body || !IsZ3Opaque(sp)) continue;
            if (!sp->live && !inlined_opaque.count(sp)) continue;
            bool is_gpu = Ast::IsGpuKernel(sp->sf) || gpu_req_specs.count(sp) > 0;
            bool uses_sealed = has_sealed_invs && SpUsesSealedInv(sp);
            bool has_cf = (sp->sf->checkfree && !sp->sf->requires_.empty()) || sp->sf->abortfree || sp_has_cf_fail(sp);
            if (fast_escalated_only && !fast_keep_specs.count(sp)) continue;
            opaque_ran.insert(sp);
            if (!is_gpu && !uses_sealed && !has_cf && !FnHasPostContract(sp) && !HasContract(ast, sp->body, bounds_mode, hotset)) {
                opaque_proved.insert(sp);
                continue;
            }
            int pr = refuted, pu = unknown, po = overbudget, pa = admitted_by_assert, pcf = checkfree_req_errors;
            bool prev_aer = assume_entry_req;
            if (!sp->live && inlined_opaque.count(sp)) assume_entry_req = true;
            if (!try_z3fn_cache(sp, is_gpu, uses_sealed))
                run_spec(sp, is_gpu);
            assume_entry_req = prev_aer;
            if (refuted == pr && unknown == pu && overbudget == po && admitted_by_assert == pa &&
                checkfree_req_errors == pcf)
                opaque_proved.insert(sp);
        }

        // CP-138c + `53C-FAST-DEV-BUILD-CAS`: Identify parallel-safe specs (independent non-GPU,
        // non-sealed specs; callers of `Closed`/checkfree callees now collect `site_outcomes` cleanly!).
        struct ParJob { FnSpec *sp; vector<Node *> nodes; string fn_key; bool can_cache = false; };
        vector<ParJob> par_jobs;
        vector<pair<FnSpec *, pair<bool, bool>>> serial_specs;
        auto is_par_eligible = [&](FnSpec *sp, bool is_gpu, bool uses_sealed) -> bool {
            if (report || dry || is_gpu || uses_sealed || !dump_smt_dir.empty()) return false;
            bool has_req = sp->sf && (!sp->sf->requires_.empty() || sp->sf->clause != nullptr);
            if (sp->sf && (sp->sf->abortfree || (sp->sf->checkfree && has_req))) return false;
            if (Closed(sp) && has_req) return false;
            return true;
        };

        vector<IfExpr *> par_hit_elides;
        for (auto sp : ast.fnspecs) {
            if (opaque_ran.count(sp)) continue;
            bool is_gpu = Ast::IsGpuKernel(sp->sf) || gpu_req_specs.count(sp) > 0;
            bool is_inlined_mut = inlined_muts.count(sp) > 0;
            bool uses_sealed = has_sealed_invs && SpUsesSealedInv(sp);
            if ((!sp->live && !is_inlined_mut && !gpu_req_specs.count(sp)) || !sp->body) continue;
            bool has_cf = (sp->sf && ((sp->sf->checkfree && !sp->sf->requires_.empty()) || sp->sf->abortfree)) || sp_has_cf_fail(sp);
            if (fast_escalated_only && !fast_keep_specs.count(sp)) continue;
            if (!is_gpu && !uses_sealed && !has_cf && !FnHasPostContract(sp) && !HasContract(ast, sp->body, bounds_mode, hotset)) continue;
            if (is_par_eligible(sp, is_gpu, uses_sealed)) {
                ParJob job;
                job.sp = sp;
                if (!check_z3fn_cache(sp, false, false, job.nodes, job.fn_key, job.can_cache, &par_hit_elides))
                    par_jobs.push_back(std::move(job));
            } else {
                serial_specs.push_back({ sp, { is_gpu, uses_sealed } });
            }
        }
        bool allow_par = (par_jobs.size() >= 2 && getenv("GOOSE_Z3_SERIAL") == nullptr);
        if (allow_par) {
            size_t nthreads = EffectiveCompilerJobs(par_jobs.size(), 8u);
            // 3-line LPT (`largest_first`) scheduling preserves deterministic AST-order merge below.
            vector<size_t> order(par_jobs.size());
            std::iota(order.begin(), order.end(), 0);
            std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                return par_jobs[a].nodes.size() > par_jobs[b].nodes.size();
            });
            struct WorkerSpecOut {
                int cnt[19] = {};
                int admitted = 0, cf_err = 0, cr_err = 0, dec_err = 0, inc_err = 0;
                int q_tot = 0, q_pass = 0, q_flaky = 0;
                vector<VerdictItem> vitems;
                vector<Z3Claim> claims;
                vector<FailureDiag> failures;
                vector<tuple<int, int, string, bool>> badges;
                vector<IfExpr *> elide_ifs;
                vector<Node *> nobc_nodes, nochk_nodes;
                vector<Diagnostic> diags;
                vector<string> part_rec;
                vector<SiteOutcome> site_outcomes;
                map<pair<int, int>, array<int, 3>> vacuity;
                map<pair<int, int>, pair<int, int>> lineout, idxlines, ovflines;
                map<FnSpec *, FnZ3Stat> fn_stats;
            };
            vector<WorkerSpecOut> outs(par_jobs.size());
            std::atomic<size_t> next_job{ 0 };
            std::atomic<bool> par_cancelled{ false };
            std::exception_ptr par_exc;
            std::mutex translate_mu;
            vector<std::thread> threads;
            threads.reserve(nthreads);
            for (size_t t = 0; t < nthreads; t++) {
                threads.emplace_back([&]() {
                    try {
                        ContractProver w(ast, rlimit, false, out);
                        w.bce = bce;
                        w.pure = pure;
                        w.bounds_mode = bounds_mode;
                        w.spec_audit = spec_audit;
                        w.collect_claims = collect_claims;
                        w.enable_fn_cache = enable_fn_cache;
                        w.require_proved = require_proved;
                        w.want_failures = want_failures;
                        w.check_refute_user = check_refute_user;
                        w.z3_stats = z3_stats;
                        w.z3_quake = z3_quake;
                        w.cf_fail_nodes = cf_fail_nodes;
                        w.cf_global_called = cf_global_called;
                        w.opaque_proved = opaque_proved;
                        w.broken_sealed = broken_sealed;
                        w.worker_readonly_ast = true;
                        {
                            std::lock_guard<std::mutex> lk(translate_mu);
                            TranslateContractsTo(w);
                        }
                        for (;;) {
                            if (ast.cancel && ast.cancel->load(std::memory_order_relaxed)) {
                                par_cancelled.store(true, std::memory_order_relaxed);
                                break;
                            }
                            size_t slot = next_job.fetch_add(1, std::memory_order_relaxed);
                            if (slot >= order.size()) break;
                            size_t idx = order[slot];
                            auto &job = par_jobs[idx];
                            w.RunSingleIsolated(job.sp, job.nodes, job.can_cache ? job.fn_key : string(), outs[idx]);
                        }
                    } catch (Cancelled &) {
                        par_cancelled.store(true, std::memory_order_relaxed);
                    } catch (...) {
                        std::lock_guard<std::mutex> lk(translate_mu);
                        if (!par_exc) par_exc = std::current_exception();
                    }
                });
            }
            for (auto &th : threads) th.join();
            if (par_exc) std::rethrow_exception(par_exc);
            if (par_cancelled.load(std::memory_order_relaxed)) throw Cancelled {};
            // Deterministic AST-order merge.
            for (size_t oi = 0; oi < outs.size(); oi++) {
                auto &o = outs[oi];
                if (par_jobs[oi].can_cache) z3fn_misses++;
                else z3fn_uncacheable++;
                for (auto &so : o.site_outcomes) {
                    if (so.ok) siteok[{ so.callee, so.key }].insert(so.call);
                    else sitebad.insert({ so.callee, so.key });
                }
                total += o.cnt[0]; proven += o.cnt[1]; refuted += o.cnt[2]; unknown += o.cnt[3]; vacuous += o.cnt[4];
                sitetotal += o.cnt[5]; siteproven += o.cnt[6]; ovftotal += o.cnt[7]; ovfproved += o.cnt[8];
                idxtotal += o.cnt[9]; idxproved += o.cnt[10]; poptotal += o.cnt[11]; popproved += o.cnt[12];
                slicetotal += o.cnt[13]; sliceproved += o.cnt[14]; assertproved += o.cnt[15]; overbudget += o.cnt[16];
                unused_assumptions_total += o.cnt[17]; rlimit_headroom_warns += o.cnt[18];
                admitted_by_assert += o.admitted;
                checkfree_req_errors += o.cf_err;
                check_refute_errors += o.cr_err;
                decreases_failed += o.dec_err;
                inconsistent_recursive += o.inc_err;
                quake_total += o.q_tot; quake_passed += o.q_pass; quake_flaky += o.q_flaky;
                for (auto &vi : o.vitems) vitems.push_back(std::move(vi));
                for (auto &zc : o.claims) z3_claims.push_back(std::move(zc));
                for (auto &fd : o.failures) failures.push_back(std::move(fd));
                for (auto &[bfi, bln, btxt, bovw] : o.badges) NoteBadge(bfi, bln, btxt, bovw);
                for (auto ife : o.elide_ifs) MarkContractProved(ife);
                for (auto x : o.nobc_nodes) {
                    if (auto ix = Is<Index>(x)) ix->nobc = true;
                    else if (auto se = Is<SliceExpr>(x)) se->nobc = true;
                    else if (auto cl = Is<Call>(x)) cl->nobc = true;
                    else if (auto ac = Is<AsCast>(x)) ac->nobc = true;
                }
                for (auto x : o.nochk_nodes) {
                    if (auto ac = Is<AsCast>(x)) ac->nochk = true;
                    else if (auto bi = Is<Binary>(x)) bi->nochk = true;
                    else if (auto asg = Is<Assign>(x)) asg->nochk = true;
                    else if (auto id = Is<IncDec>(x)) id->nochk = true;
                }
                for (auto &d : o.diags) ast.Report(d);
                for (auto &pr : o.part_rec) partial_recursive_fns.push_back(std::move(pr));
                for (auto &[k, v] : o.vacuity) for (int i = 0; i < 3; i++) vacuity[k][i] += v[i];
                for (auto &[k, v] : o.lineout) { lineout[k].first += v.first; lineout[k].second += v.second; }
                for (auto &[k, v] : o.idxlines) { idxlines[k].first += v.first; idxlines[k].second += v.second; }
                for (auto &[k, v] : o.ovflines) { ovflines[k].first += v.first; ovflines[k].second += v.second; }
                for (auto &[sp_k, st_v] : o.fn_stats) {
                    auto &dst = fn_z3_stats[sp_k];
                    if (dst.name.empty()) dst = st_v;
                    else {
                        dst.queries += st_v.queries;
                        dst.total_rl += st_v.total_rl;
                        if (st_v.max_rl > dst.max_rl) dst.max_rl = st_v.max_rl;
                        dst.warned = dst.warned || st_v.warned;
                    }
                }
            }
        } else {
            for (auto &job : par_jobs) {
                if (job.can_cache) run_and_publish_z3fn(job.sp, false, job.nodes, job.fn_key);
                else { z3fn_uncacheable++; run_spec(job.sp, false); }
            }
        }
        for (auto ife : par_hit_elides) MarkContractProved(ife);
        for (auto &[sp, flags] : serial_specs) {
            if (!try_z3fn_cache(sp, flags.first, flags.second)) {
                z3fn_uncacheable++;
                run_spec(sp, flags.first);
            }
        }
        cur = nullptr;
        gpu_coords.clear();
        CheckDispatchLiskov();
        Finish();
        VerifyAlgebraicNotes(fn_hasher.get());
    }

    // Shared `z3fn 3` CAS serializer for both serial and parallel Z3 verification paths (`53B-FAST-ITER`).
    // Encodes same-file entries with relative line offsets and cross-file inlined entries via path-independent
    // `nodes[ni]` indices (`nbadge`/`nvitem`/`nclaim`), eliminating `foreign_entry` permanent misses!
    bool SerializeZ3FnCachePayload(FnSpec *sp, const vector<Node *> &nodes, const vector<uint8_t> &pre_flags,
                                   const unordered_set<IfExpr *> &newly_elided, const int cnt[19],
                                   const vector<tuple<int, int, string, bool>> &captured_badges,
                                   const vector<string> &part_rec_v, size_t b_pr,
                                   const vector<VerdictItem> &vitems_v, size_t b_vi,
                                   const vector<Z3Claim> &claims_v, size_t b_zc,
                                   const vector<pair<FnSpec *, IfExpr *>> &cfe_v, size_t b_cfe,
                                   const vector<SiteOutcome> &sites_v, size_t b_so,
                                   bool check_ast_bool_lit, string &payload) const {
        payload = "z3fn 3\n";
        for (int k = 0; k < 19; k++) {
            if (k) payload.push_back(' ');
            Append(payload, cnt[k]);
        }
        payload.push_back('\n');
        string l_if = "if_true", l_bc = "nobc", l_chk = "nochk";
        for (size_t ni = 0; ni < nodes.size(); ni++) {
            auto x = nodes[ni];
            if (!(pre_flags[ni] & 1)) {
                if (auto ife = Is<IfExpr>(x); ife &&
                    (newly_elided.count(ife) ||
                     (check_ast_bool_lit && ife->cond && Is<BoolLit>(ife->cond) && Is<BoolLit>(ife->cond)->val)))
                    Append(l_if, ' ', ni);
            }
            if (!(pre_flags[ni] & 2)) {
                bool now_bc = local_nobc.count(x) > 0;
                if (auto ix = Is<Index>(x)) now_bc = now_bc || ix->nobc;
                else if (auto se = Is<SliceExpr>(x)) now_bc = now_bc || se->nobc;
                else if (auto cl = Is<Call>(x)) now_bc = now_bc || cl->nobc;
                else if (auto ac = Is<AsCast>(x)) now_bc = now_bc || ac->nobc;
                if (now_bc) Append(l_bc, ' ', ni);
            }
            if (!(pre_flags[ni] & 4)) {
                bool now_chk = local_nochk.count(x) > 0;
                if (auto ac = Is<AsCast>(x)) now_chk = now_chk || ac->nochk;
                else if (auto bi = Is<Binary>(x)) now_chk = now_chk || bi->nochk;
                else if (auto asg = Is<Assign>(x)) now_chk = now_chk || asg->nochk;
                else if (auto id = Is<IncDec>(x)) now_chk = now_chk || id->nochk;
                if (now_chk) Append(l_chk, ' ', ni);
            }
        }
        Append(payload, l_if, "\n", l_bc, "\n", l_chk, "\n");
        // Lazy cross-file node lookup: 0 overhead on same-file specs; prefers exact `(fi, line, col)`.
        bool loc_built = false;
        map<tuple<int, int, int>, size_t> loc_col_to_node;
        map<pair<int, int>, size_t> loc_to_node;
        auto find_node_for_loc = [&](int lfi, int lln, int lcol, size_t &out_ni) -> bool {
            if (!loc_built) {
                loc_built = true;
                for (size_t ni = 0; ni < nodes.size(); ni++) {
                    auto &ol = nodes[ni]->Origin()->line;
                    if (ol.fileidx >= 0 && ol.line > 0) {
                        loc_col_to_node.emplace(make_tuple(ol.fileidx, ol.line, ol.col), ni);
                        loc_to_node.emplace(make_pair(ol.fileidx, ol.line), ni);
                    }
                }
            }
            if (lcol > 0) {
                if (auto it = loc_col_to_node.find({ lfi, lln, lcol }); it != loc_col_to_node.end()) {
                    out_ni = it->second; return true;
                }
            }
            if (auto it = loc_to_node.find({ lfi, lln }); it != loc_to_node.end()) {
                out_ni = it->second; return true;
            }
            return false;
        };
        int fi = sp->sf->line.fileidx, start_ln = sp->sf->line.line;
        for (auto &[bfi, bline, btxt, bovw] : captured_badges) {
            if (btxt.find('\n') != string::npos || btxt.find('\t') != string::npos) return false;
            size_t ni = 0;
            if (bfi == fi && start_ln > 0) {
                Append(payload, "badge ", bline - start_ln, "\t", bovw ? "1" : "0", "\t", btxt, "\n");
            } else if (find_node_for_loc(bfi, bline, 0, ni)) {
                Append(payload, "nbadge ", ni, "\t", bovw ? "1" : "0", "\t", btxt, "\n");
            } else {
                return false;
            }
        }
        for (size_t pi = b_pr; pi < part_rec_v.size(); pi++)
            Append(payload, "partrec ", part_rec_v[pi], "\n");
        for (size_t vi = b_vi; vi < vitems_v.size(); vi++) {
            auto &it = vitems_v[vi];
            if (it.msg.find('\n') != string::npos || it.msg.find('\t') != string::npos) return false;
            size_t ni = 0;
            if (it.file == fi && start_ln > 0) {
                Append(payload, "vitem ", it.line - start_ln, "\t", it.col, "\t",
                       it.rule_id, "\t", it.level, "\t", it.msg, "\n");
            } else if (find_node_for_loc(it.file, it.line, it.col, ni)) {
                Append(payload, "nvitem ", ni, "\t", it.col, "\t",
                       it.rule_id, "\t", it.level, "\t", it.msg, "\n");
            } else {
                return false;
            }
        }
        for (size_t zi = b_zc; zi < claims_v.size(); zi++) {
            auto &zc = claims_v[zi];
            size_t ni = 0;
            if (zc.file == fi && start_ln > 0) {
                Append(payload, "claim ", zc.line - start_ln, "\t", zc.pc_total, "\t",
                       zc.kind, "\t", zc.smt_hash, "\t");
            } else if (find_node_for_loc(zc.file, zc.line, 0, ni)) {
                Append(payload, "nclaim ", ni, "\t", zc.pc_total, "\t",
                       zc.kind, "\t", zc.smt_hash, "\t");
            } else {
                return false;
            }
            for (size_t j = 0; j < zc.core_ids.size(); j++)
                Append(payload, j ? "," : "", zc.core_ids[j]);
            payload.push_back('\n');
        }
        if (cfe_v.size() > b_cfe || sites_v.size() > b_so) {
            unordered_map<Node *, size_t> node_idx;
            node_idx.reserve(nodes.size());
            for (size_t ni = 0; ni < nodes.size(); ni++) node_idx[nodes[ni]] = ni;
            if (cfe_v.size() > b_cfe) {
                string l_cfe = "cf_entry";
                for (size_t ci = b_cfe; ci < cfe_v.size(); ci++) {
                    auto it = node_idx.find(cfe_v[ci].second);
                    if (cfe_v[ci].first != sp || it == node_idx.end()) return false;
                    Append(l_cfe, ' ', it->second);
                }
                Append(payload, l_cfe, "\n");
            }
            if (sites_v.size() > b_so) {
                string l_site = "site";
                for (size_t si = b_so; si < sites_v.size(); si++) {
                    auto &so = sites_v[si];
                    auto it = node_idx.find(so.call);
                    if (it == node_idx.end() || so.req_idx < 0 || !so.call || so.call->spec != so.callee) return false;
                    Append(l_site, ' ', it->second, ':', so.req_idx, ':', so.ok ? 1 : 0);
                }
                Append(payload, l_site, "\n");
            }
        }
        return true;
    }

    template <typename OutT>
    void RunSingleIsolated(FnSpec *sp, const vector<Node *> &nodes, const string &fn_key, OutT &out_r) {
        // Reset per-spec outputs on this worker.
        total = proven = refuted = unknown = vacuous = sitetotal = siteproven = 0;
        ovftotal = ovfproved = idxtotal = idxproved = poptotal = popproved = 0;
        slicetotal = sliceproved = assertproved = overbudget = 0;
        unused_assumptions_total = rlimit_headroom_warns = 0;
        admitted_by_assert = checkfree_req_errors = check_refute_errors = decreases_failed = inconsistent_recursive = 0;
        quake_total = quake_passed = quake_flaky = 0;
        vitems.clear(); z3_claims.clear(); failures.clear();
        pending_elide_ifs.clear(); pending_nobc.clear(); pending_nochk.clear();
        local_elided_ifs.clear(); local_nobc.clear(); local_nochk.clear();
        deferred_diags.clear(); partial_recursive_fns.clear(); spec_site_outcomes.clear();
        vacuity.clear(); lineout.clear(); idxlines.clear(); ovflines.clear(); fn_z3_stats.clear();
        file_badges.clear();

        vector<uint8_t> pre_flags(nodes.size(), 0);
        for (size_t ni = 0; ni < nodes.size(); ni++) {
            auto x = nodes[ni];
            if (auto ife = Is<IfExpr>(x); ife && ife->cond && Is<BoolLit>(ife->cond) && Is<BoolLit>(ife->cond)->val)
                pre_flags[ni] |= 1;
            if (auto ix = Is<Index>(x); ix && ix->nobc) pre_flags[ni] |= 2;
            else if (auto se = Is<SliceExpr>(x); se && se->nobc) pre_flags[ni] |= 2;
            else if (auto cl = Is<Call>(x); cl && cl->nobc) pre_flags[ni] |= 2;
            else if (auto ac = Is<AsCast>(x); ac && ac->nobc) pre_flags[ni] |= 2;
            if (auto ac = Is<AsCast>(x); ac && ac->nochk) pre_flags[ni] |= 4;
            else if (auto bi = Is<Binary>(x); bi && bi->nochk) pre_flags[ni] |= 4;
            else if (auto asg = Is<Assign>(x); asg && asg->nochk) pre_flags[ni] |= 4;
            else if (auto id = Is<IncDec>(x); id && id->nochk) pre_flags[ni] |= 4;
        }
        vector<tuple<int, int, string, bool>> captured_badges;
        spec_badge_log = &captured_badges;

        st = State {};
        gpu_coords.clear();
        opaque_ast_origin.clear();
        opaque_uf_origin.clear();
        opaque_havoc_vars.clear();
        heaviest_callee = { 0, "" };
        steps = 0;
        cur = sp;
        active_specs.clear();
        active_specs.push_back(sp);
        inl = 0;
        ovfoff = 0;
        in_vacuous = false;
        for (auto p : sp->params) {
            if (!p || !p->type) continue;
            auto pt = p->type;
            if (pt->kind == TY_REF && pt->ref) pt = pt->ref->sub;
            if (pt && SortOf(pt)) ValOf(p);
            if (pt && (pt->kind == TY_SLICE || pt->kind == TY_ARRAY)) {
                LenOf(p);
                TypeExpr *et = pt->kind == TY_SLICE ? pt->sub : (pt->arr ? pt->arr->sub : nullptr);
                if (auto es = SortOf(et)) ArrayOf(p, es);
            }
            if (auto si = StructInstOf(p->type)) PreSeedPodStruct(si, p);
        }
        cur_decreases_arg = Z3DecreasesArg(sp);
        cur_decreases_entry = nullptr;
        cur_decreases_unsigned = false;
        if (!cur_decreases_arg.empty())
            cur_decreases_entry = EvalDecreasesExpr(cur_decreases_arg, sp, nullptr, nullptr, nullptr, nullptr, cur_decreases_unsigned);
        try {
            Exec(sp->body);
        } catch (OutOfBudget &) {
            dry = nullptr;
            in_vacuous = false;
            overbudget++;
        }
        cur_decreases_arg.clear();
        cur_decreases_entry = nullptr;
        active_specs.clear();
        spec_badge_log = nullptr;

        int cnt[19] = { total, proven, refuted, unknown, vacuous, sitetotal, siteproven,
                        ovftotal, ovfproved, idxtotal, idxproved, poptotal, popproved,
                        slicetotal, sliceproved, assertproved, overbudget,
                        unused_assumptions_total, rlimit_headroom_warns };
        bool kept_ok = (refuted == 0 && unknown == 0) || (!require_proved && !want_failures && !check_refute_user);
        if (!fn_key.empty() && kept_ok && admitted_by_assert == 0 &&
            overbudget == 0 && checkfree_req_errors == 0 && check_refute_errors == 0 &&
            decreases_failed == 0 && inconsistent_recursive == 0) {
            unordered_set<IfExpr *> newly_elided(pending_elide_ifs.begin(), pending_elide_ifs.end());
            vector<pair<FnSpec *, IfExpr *>> no_cfe;
            string payload;
            if (SerializeZ3FnCachePayload(sp, nodes, pre_flags, newly_elided, cnt,
                                          captured_badges, partial_recursive_fns, 0,
                                          vitems, 0, z3_claims, 0, no_cfe, 0,
                                          spec_site_outcomes, 0, false, payload)) {
                cas::Put(fn_key, payload, "z3fn");
            }
        }

        for (int k = 0; k < 19; k++) out_r.cnt[k] = cnt[k];
        out_r.admitted = admitted_by_assert;
        out_r.cf_err = checkfree_req_errors;
        out_r.cr_err = check_refute_errors;
        out_r.dec_err = decreases_failed;
        out_r.inc_err = inconsistent_recursive;
        out_r.q_tot = quake_total; out_r.q_pass = quake_passed; out_r.q_flaky = quake_flaky;
        out_r.vitems = std::move(vitems);
        out_r.claims = std::move(z3_claims);
        out_r.failures = std::move(failures);
        out_r.badges = std::move(captured_badges);
        out_r.elide_ifs = std::move(pending_elide_ifs);
        out_r.nobc_nodes = std::move(pending_nobc);
        out_r.nochk_nodes = std::move(pending_nochk);
        out_r.diags = std::move(deferred_diags);
        out_r.part_rec = std::move(partial_recursive_fns);
        out_r.site_outcomes = std::move(spec_site_outcomes);
        out_r.vacuity = std::move(vacuity);
        out_r.lineout = std::move(lineout);
        out_r.idxlines = std::move(idxlines);
        out_r.ovflines = std::move(ovflines);
        out_r.fn_stats = std::move(fn_z3_stats);
    }

    // Only bodies with a contract check (their own, or an inlined callee's) or a bounds check
    // BCE kept are walked.
    // Bounds checks alone get a walk only with --z3-bounds: on tlc.goose that proves 11 of 153
    // kept checks for 9x the compile time (bench/compile_cost.py), so by default only bodies
    // with contracts, whose facts make the proofs, have their kept bounds checks judged.
    static bool CanLenObj(Node *obj) {
        if (Is<Ident>(obj)) return true;
        if (auto d = Is<Dot>(obj); d && (d->IsField() || d->colidx >= 0)) {
            auto id = Is<Ident>(StripRef(d->obj));
            return id && id->vdef != nullptr;
        }
        return false;
    }

    static bool HasContract(const Ast &ast, Node *n, int bounds = 0, const set<const Node *> *hot = nullptr) {
        auto found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (auto i = Is<IfExpr>(x); i && i->contract) { found = true; return; }
            if (auto ib = Is<InlineBlock>(x); ib && ib->spec && ib->spec->sf && !ib->spec->sf->ensures_.empty()) {
                found = true;
                return;
            }
            // a call that stayed a call judges the callee's requires and assumes its ensures;
            // extern fns with only `ensures` do not wake Z3 on contract-free bodies unless bounds mode is on.
            if (auto cl = Is<Call>(x)) {
                if (cl->req && cl->req->sf && !ast.StdlibFile(cl->req->sf->line.fileidx)) { found = true; return; }
                auto spec_wakes_z3 = [&](FnSpec *csp) -> bool {
                    return csp && HasClauses(csp) &&
                        (!csp->sf->requires_.empty() ||
                         (!csp->sf->isextern && !csp->sf->ensures_.empty()) ||
                         (!csp->sf->isextern && csp->sf->clause != nullptr &&
                          !ast.StdlibFile(csp->sf->line.fileidx)) ||
                         bounds > 0);
                };
                if (spec_wakes_z3(cl->spec)) {
                    found = true;
                    return;
                }
                for (auto d : cl->dispatch) {
                    if (spec_wakes_z3(d) || (d && d->sf && d->sf->checkfree && !d->sf->requires_.empty())) {
                        found = true;
                        return;
                    }
                }
            }
            if (bounds > 0) {
                auto want = [&](const Node *nd) { return bounds == 1 || (hot && hot->count(nd)); };
                if (auto ix = Is<Index>(x); ix && !ix->nobc && CanLenObj(ix->obj) && want(ix)) { found = true; return; }
                if (auto se = Is<SliceExpr>(x); se && !se->nobc && CanLenObj(se->obj) && want(se)) { found = true; return; }
                if (auto cl = Is<Call>(x); cl && !cl->nobc &&
                    ((cl->builtin == B_POP || cl->builtin == B_POP_N) ||
                     (cl->builtin < 0 && cl->spec && Ast::IsGpuAtomic(cl->spec->sf))) && want(cl)) {
                    found = true;
                    return;
                }
            }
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
    void AssumeIndexBound(Z3_ast v, TypeExpr *t) {
        if (snapping || in_vacuous || !v || !IsBv(v) || !IsIndexT(t) || !t->ix->arr || t->ix->opt) return;
        auto a = t->ix->arr;
        auto at = a->type;
        if (!at) return;
        auto bv64 = Z3_mk_bv_sort(c, 64);
        Z3_ast len = nullptr;
        if (IsArrayKind(at, A_FIXED) && at->arr && at->arr->size >= 0) {
            len = Z3_mk_int64(c, at->arr->size, bv64);
        } else if (IsArrayKind(at, A_GROW)) {
            if (a->componentowner && a->componentfield >= 0)
                len = FieldLenOf(Target(a->componentowner), a->componentfield);
            else if (!a->componentowner)
                len = LenOf(Target(a));
        }
        if (!len) return;
        unsigned w = Width(v);
        Z3_ast v64 = w == 64 ? v : w < 64 ? Z3_mk_zero_ext(c, 64 - w, v) : Z3_mk_extract(c, 63, 0, v);
        Z3_ast bound = t->ix->upto ? Z3_mk_bvule(c, v64, len) : Z3_mk_bvult(c, v64, len);
        if (std::find(st.pc.begin(), st.pc.end(), bound) == st.pc.end()) st.pc.push_back(bound);
    }
    Z3_ast Fresh(TypeExpr *t, const char *what = "v") {
        auto s = SortOf(t);
        auto a = s ? Z3_mk_fresh_const(c, what, s) : nullptr;
        if (a && freshlog) freshlog->push_back(a);
        if (a && IsIndexT(t)) AssumeIndexBound(a, t);
        return a;
    }
    bool IsBv(Z3_ast a) { return a && Z3_get_sort_kind(c, Z3_get_sort(c, a)) == Z3_BV_SORT; }
    bool IsBool(Z3_ast a) { return a && Z3_get_sort_kind(c, Z3_get_sort(c, a)) == Z3_BOOL_SORT; }
    unsigned Width(Z3_ast a) { return Z3_get_bv_sort_size(c, Z3_get_sort(c, a)); }
    bool Unsigned(Node *n) { return n->exprtype && IsIntT(n->exprtype) && IsUnsigned(n->exprtype->intstorage); }
    // Pre-RetypeOperand source type: binary numeric unification overwrites `n->exprtype` to
    // the common wider type (e.g. `i64`), while `ValOf`/`E` yields the narrower bitvector (`u32`).
    TypeExpr *SourceType(Node *n) const {
        if (!n) return nullptr;
        if (auto id = Is<Ident>(n); id && id->vdef && id->vdef->type) {
            auto t = id->vdef->type;
            if (t->kind == TY_REF && t->ref) t = t->ref->sub;
            return t;
        }
        if (auto d = Is<Dot>(n); d && d->IsField()) {
            auto ot = d->obj ? d->obj->exprtype : nullptr;
            if (ot && ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
            if (ot && ot->kind == TY_STRUCT && ot->struc && ot->struc->inst &&
                d->fieldidx >= 0 && d->fieldidx < (int)ot->struc->inst->ftypes.size())
                return ot->struc->inst->ftypes[d->fieldidx];
        }
        if (auto cl = Is<Call>(n); cl && cl->builtin < 0 && cl->spec && cl->spec->rets.size() == 1)
            return cl->spec->rets[0];
        if (auto ib = Is<InlineBlock>(n); ib && ib->spec && ib->spec->rets.size() == 1)
            return ib->spec->rets[0];
        if (auto ix = Is<Index>(n); ix && ix->obj && ix->obj->exprtype) {
            auto ot = ix->obj->exprtype;
            if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
            if (ot->kind == TY_SLICE && ot->sub) return ot->sub;
            if (ot->kind == TY_ARRAY && ot->arr && ot->arr->sub) return ot->arr->sub;
        }
        if (auto u = Is<Unary>(n); u && (u->op == T_MINUS || u->op == T_BITNOT || u->op == T_BITAND))
            return SourceType(u->child);
        if (auto b = Is<Binary>(n); b && b->op != T_EQ && b->op != T_NEQ &&
            b->op != T_LT && b->op != T_LTEQ && b->op != T_GT && b->op != T_GTEQ &&
            b->op != T_ANDAND && b->op != T_OROR) {
            auto lt = SourceType(b->left), rt = SourceType(b->right);
            if (lt && IsIntT(lt) && rt && IsIntT(rt)) {
                if (b->op == T_SHL || b->op == T_SHR) return lt;
                return IntBits(lt->intstorage) >= IntBits(rt->intstorage) ? lt : rt;
            }
        }
        return n->exprtype;
    }
    bool SourceUnsigned(Node *n) const {
        auto t = SourceType(n);
        return t && IsIntT(t) && IsUnsigned(t->intstorage);
    }
    Z3_ast And(Z3_ast a, Z3_ast b) { Z3_ast v[2] = {a, b}; return Z3_mk_and(c, 2, v); }
    Z3_ast Or(Z3_ast a, Z3_ast b) { Z3_ast v[2] = {a, b}; return Z3_mk_or(c, 2, v); }

    // The variable a place is rooted at (x, &x, x.f, x[i], x[lo..hi], ...), or null.
    VarDef *RootVar(Node *n) {
        for (;;) {
            if (auto id = Is<Ident>(n)) return id->vdef;
            if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
            if (auto d = Is<Dot>(n)) { n = d->obj; continue; }
            if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
            if (auto se = Is<SliceExpr>(n)) { n = se->obj; continue; }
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
        for (auto it = st.fields.begin(); it != st.fields.end();)
            it = it->first.first->isglobal ? st.fields.erase(it) : std::next(it);
        for (auto it = st.arrs.begin(); it != st.arrs.end();)
            it = it->first->isglobal ? st.arrs.erase(it) : std::next(it);
        for (auto it = st.farrs.begin(); it != st.farrs.end();)
            it = it->first.first->isglobal ? st.farrs.erase(it) : std::next(it);
        for (auto it = st.arr_hulls.begin(); it != st.arr_hulls.end();)
            it = (it->first.first && it->first.first->isglobal) ? st.arr_hulls.erase(it) : std::next(it);
        for (auto it = st.u128s.begin(); it != st.u128s.end();)
            it = it->first->isglobal ? st.u128s.erase(it) : std::next(it);
        st.lens.clear();
        st.flens.clear();
    }

    Z3_ast FieldOf(VarDef *v, int fidx, TypeExpr *t) {
        auto key = pair<VarDef *, int> { v, fidx };
        auto it = st.fields.find(key);
        if (it != st.fields.end()) return it->second;
        auto f = Fresh(t, string(v->name).c_str());
        if (f) st.fields[key] = f;
        return f;
    }

    Z3_ast ArrayOf(VarDef *v, Z3_sort esort) {
        auto it = st.arrs.find(v);
        if (it != st.arrs.end() && Z3_get_array_sort_range(c, Z3_get_sort(c, it->second)) == esort)
            return it->second;
        auto asort = Z3_mk_array_sort(c, Z3_mk_bv_sort(c, 64), esort);
        auto a = Z3_mk_fresh_const(c, string(v->name).c_str(), asort);
        st.arrs[v] = a;
        if (freshlog) freshlog->push_back(a);
        return a;
    }

    Z3_ast FieldArrayOf(VarDef *v, int fidx, Z3_sort esort) {
        auto key = pair<VarDef *, int> { v, fidx };
        auto it = st.farrs.find(key);
        if (it != st.farrs.end() && Z3_get_array_sort_range(c, Z3_get_sort(c, it->second)) == esort)
            return it->second;
        auto asort = Z3_mk_array_sort(c, Z3_mk_bv_sort(c, 64), esort);
        auto a = Z3_mk_fresh_const(c, string(v->name).c_str(), asort);
        st.farrs[key] = a;
        if (freshlog) freshlog->push_back(a);
        return a;
    }

    Z3_ast FieldLenOf(VarDef *v, int fidx) {
        auto key = pair<VarDef *, int> { v, fidx };
        auto it = st.flens.find(key);
        if (it != st.flens.end()) return it->second;
        auto l = Z3_mk_fresh_const(c, "flen", Z3_mk_bv_sort(c, 64));
        auto lim = Z3_mk_int64(c, (int64_t)1 << 48, Z3_get_sort(c, l));
        st.pc.push_back(Z3_mk_bvule(c, l, lim));
        st.flens[key] = l;
        if (freshlog) freshlog->push_back(l);
        return l;
    }

    Z3_ast LenOfExpr(Node *obj) {
        if (!obj) return nullptr;
        if (auto sl = Is<StrLit>(obj))
            return Z3_mk_int64(c, (int64_t)sl->val.size(), Z3_mk_bv_sort(c, 64));
        if (auto ot = obj->exprtype) {
            if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
            if (ot && ot->kind == TY_ARRAY && ot->arr && ot->arr->akind == A_FIXED && ot->arr->size >= 0)
                return Z3_mk_int64(c, ot->arr->size, Z3_mk_bv_sort(c, 64));
        }
        if (auto id = Is<Ident>(StripRef(obj)); id && id->vdef) return LenOf(Target(id->vdef));
        if (auto d = Is<Dot>(obj); d && d->colidx >= 0) return LenOfExpr(d->obj);
        if (auto d = Is<Dot>(obj); d && d->IsField()) {
            if (auto sid = Is<Ident>(StripRef(d->obj)); sid && sid->vdef)
                return FieldLenOf(Target(sid->vdef), d->fieldidx);
            if (d->obj && last_snode == d->obj) {
                auto it = last_sval.flens.find(d->fieldidx);
                if (it != last_sval.flens.end()) return it->second;
            }
        }
        return nullptr;
    }

    // An integer value widened (by its type's signedness) or cut to 64 bits.
    Z3_ast Widen(Z3_ast a, bool uns, unsigned tw) {
        if (!IsBv(a)) return a;
        auto w = Width(a);
        if (w >= tw) return a;
        return uns ? Z3_mk_zero_ext(c, tw - w, a) : Z3_mk_sign_ext(c, tw - w, a);
    }
    Z3_ast WidenTo(Z3_ast a, Node *from, TypeExpr *to) {
        if (!to || !IsIntT(to) || !IsBv(a)) return a;
        return Widen(a, SourceUnsigned(from), IntBits(to->intstorage));
    }
    Z3_ast To64(Z3_ast a, Node *n) {
        if (!IsBv(a)) return nullptr;
        auto w = Width(a);
        if (w == 64) return a;
        if (w > 64) return Z3_mk_extract(c, 63, 0, a);
        return Widen(a, SourceUnsigned(n), 64);
    }

    Z3_ast LenOf(VarDef *v) {
        auto it = st.lens.find(v);
        if (it != st.lens.end()) return it->second;
        auto l = Z3_mk_fresh_const(c, "len", Z3_mk_bv_sort(c, 64));
        auto lim = Z3_mk_int64(c, (int64_t)1 << 48, Z3_get_sort(c, l));
        st.pc.push_back(Z3_mk_bvule(c, l, lim));   // 0 <= len <= 2^48, unsigned
        st.lens[v] = l;
        if (freshlog) freshlog->push_back(l);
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
                return v ? ValOf(v) : nullptr;
            }
            case NK_Unary: {
                auto u = static_cast<Unary *>(n);
                auto a = E(u->child);
                if (!a) return nullptr;
                if (u == mutate_skip_unary) return a;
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
                // Stage 36B: Z3 narrowing integer `as` check discharge (`AsCast::nochk`).
                if (!dry && !ovfoff && !snapping && !ac->unchecked && !ac->nochk &&
                    ac->totype && ac->totype->kind == TY_INT && ac->totype->intstorage != IS_VARINT &&
                    ac->child && ac->child->exprtype && ac->child->exprtype->kind == TY_INT &&
                    ac->child->exprtype->intstorage != IS_VARINT &&
                    ac->child->exprtype->intstorage != ac->totype->intstorage) {
                    auto st_is = ac->child->exprtype->intstorage;
                    auto tt_is = ac->totype->intstorage;
                    if (Width(a) == (unsigned)IntBits(st_is) && SourceUnsigned(ac->child) == IsUnsigned(st_is)) {
                        auto asort = Z3_get_sort(c, a);
                        Z3_ast ok = nullptr;
                        if (SourceUnsigned(ac->child)) {
                            uint64_t src_hi = (st_is == IS_U64) ? UINT64_MAX : (uint64_t)IntRange(st_is).second;
                            uint64_t dst_hi = (tt_is == IS_U64) ? UINT64_MAX : (uint64_t)IntRange(tt_is).second;
                            if (src_hi > dst_hi)
                                ok = Z3_mk_bvule(c, a, Z3_mk_unsigned_int64(c, dst_hi, asort));
                        } else if (tt_is == IS_U64) {
                            ok = Z3_mk_bvsge(c, a, Z3_mk_int64(c, 0, asort));
                        } else {
                            auto [slo, shi] = IntRange(st_is);
                            auto [lo, hi] = IntRange(tt_is);
                            Z3_ast lo_ok = slo < lo ? Z3_mk_bvsge(c, a, Z3_mk_int64(c, lo, asort)) : nullptr;
                            Z3_ast hi_ok = shi > hi ? Z3_mk_bvsle(c, a, Z3_mk_int64(c, hi, asort)) : nullptr;
                            ok = (lo_ok && hi_ok) ? And(lo_ok, hi_ok) : (lo_ok ? lo_ok : hi_ok);
                        }
                        if (ok) {
                            auto keep = rlimit;
                            rlimit = keep / 10;
                            vector<int> c_core;
                            string c_hash;
                            bool want_c = collect_claims && !dry;
                            auto verdict = Query(ok, nullptr, want_c ? &c_core : nullptr, want_c ? &c_hash : nullptr, false);
                            rlimit = keep;
                            bool clean = (verdict == 0) &&
                                         (st.unproved_assert_pc_ids.empty() || ProvedWithoutUnprovedAsserts(ok));
                            if (clean) {
                                MarkNoChk(ac, ac->nochk);
                                if (want_c) {
                                    if (c_core.empty()) c_core.push_back(-1);
                                    z3_claims.push_back({ "nochk_cast", ac->line.fileidx, ac->line.line,
                                                          (int)st.pc.size(), std::move(c_core), std::move(c_hash) });
                                }
                            }
                        }
                    }
                }
                auto w = Width(a), tw = Z3_get_bv_sort_size(c, to);
                Z3_ast out = (tw == w) ? a
                           : (tw < w)  ? Z3_mk_extract(c, tw - 1, 0, a)
                           : (SourceUnsigned(ac->child) ? Z3_mk_zero_ext(c, tw - w, a) : Z3_mk_sign_ext(c, tw - w, a));
                if (IsIndexT(ac->totype)) AssumeIndexBound(out, ac->totype);
                return out;
            }
            case NK_Dot: {
                auto d = static_cast<Dot *>(n);
                if (d->member == B_LEN && SortOf(n->exprtype)) {
                    if (auto l = LenOfExpr(d->obj)) {
                        auto w = Z3_get_bv_sort_size(c, SortOf(n->exprtype));
                        return w == 64 ? l : Z3_mk_extract(c, w - 1, 0, l);
                    }
                }
                if (d->IsField()) {
                    auto src_ft = SourceType(d);
                    auto id = Is<Ident>(StripRef(d->obj));
                    if (id && id->vdef) {
                        if (SortOf(n->exprtype)) {
                            auto f = FieldOf(Target(id->vdef), d->fieldidx, n->exprtype);
                            if (IsIndexT(src_ft)) AssumeIndexBound(f, src_ft);
                            return f;
                        }
                        return nullptr;
                    }
                    // Evaluate compound receiver (e.g. `p[i].px` SoA field read or `u128_add(a,b).lo`).
                    if (d->obj) {
                        E(d->obj);
                        if (last_snode == d->obj && SortOf(n->exprtype)) {
                            auto it = last_sval.fields.find(d->fieldidx);
                            if (it != last_sval.fields.end()) {
                                if (IsIndexT(src_ft)) AssumeIndexBound(it->second, src_ft);
                                return it->second;
                            }
                        }
                    }
                }
                return Fresh(n->exprtype);
            }
            case NK_Block: {
                auto b = static_cast<Block *>(n);
                for (auto s : b->stmts) if (!Exec(s)) return nullptr;
                auto r = b->tail ? E(b->tail) : nullptr;
                HavocBlockDefers(b);
                return r;
            }
            case NK_Call: {
                auto call = static_cast<Call *>(n);
                if (call->builtin == B_LIKELY || call->builtin == B_UNLIKELY) {
                    if (call->args.size() == 1) {
                        auto a = E(call->args[0]);
                        if (a && IsBool(a)) return a;
                        if (a && IsBv(a)) return Z3_mk_not(c, Z3_mk_eq(c, a, Z3_mk_int64(c, 0, Z3_get_sort(c, a))));
                    }
                    return Fresh(n->exprtype, "likely");
                }
                if (call->builtin == B_CPU_PAUSE) return nullptr;
                if (call->builtin == B_PREFETCH_READ || call->builtin == B_PREFETCH_WRITE) {
                    if (!call->args.empty()) E(call->args[0]);
                    return nullptr;
                }
                auto to_bool_ast = [&](Z3_ast x) -> Z3_ast {
                    if (!x) return nullptr;
                    if (IsBool(x)) return x;
                    if (IsBv(x)) return Z3_mk_not(c, Z3_mk_eq(c, x, Z3_mk_int64(c, 0, Z3_get_sort(c, x))));
                    return nullptr;
                };
                if (call->builtin == B_CT_MASK && call->args.size() == 1) {
                    auto cb = to_bool_ast(E(call->args[0]));
                    auto s64 = Z3_mk_bv_sort(c, 64);
                    if (cb) return Z3_mk_ite(c, cb, Z3_mk_int64(c, -1, s64), Z3_mk_int64(c, 0, s64));
                    return Fresh(n->exprtype, "ct_mask");
                }
                if (call->builtin == B_CT_CSWAP && call->args.size() == 3) {
                    auto cb = to_bool_ast(E(call->args[0]));
                    auto va = E(call->args[1]);
                    auto vb = E(call->args[2]);
                    auto id1 = Is<Ident>(call->args[1]);
                    auto id2 = Is<Ident>(call->args[2]);
                    if (cb && va && vb && id1 && id1->vdef && !id1->vdef->isglobal &&
                        id2 && id2->vdef && !id2->vdef->isglobal &&
                        Z3_get_sort(c, va) == Z3_get_sort(c, vb)) {
                        auto t1 = Target(id1->vdef);
                        auto t2 = Target(id2->vdef);
                        if (t1 != t2) {
                            auto na = Z3_mk_ite(c, cb, vb, va);
                            auto nb = Z3_mk_ite(c, cb, va, vb);
                            EraseAliasing(t1);
                            EraseAliasing(t2);
                            st.vals[t1] = na;
                            st.vals[t2] = nb;
                        }
                        return nullptr;
                    }
                    auto v1 = RootVar(call->args[1]);
                    auto v2 = RootVar(call->args[2]);
                    if (v1) EraseAliasing(Target(v1));
                    if (v2) EraseAliasing(Target(v2));
                    if (!v1 || !v2) {
                        st.vals.clear();
                        st.fields.clear();
                        st.arrs.clear();
                        st.farrs.clear();
                        st.arr_hulls.clear();
                        st.u128s.clear();
                    }
                    return nullptr;
                }
                if (call->builtin == B_TUPLE_CTOR && call->defaultinit) {
                    auto r = E(call->defaultinit);
                    if (last_snode == call->defaultinit && last_sval.si) last_snode = n;
                    return r;
                }
                if (call->builtin == B_BAKED) {
                    if (call->shaderblob && n->exprtype) {
                        auto bt = (!call->rettypes.empty() && call->rettypes[0]) ? call->rettypes[0] : n->exprtype;
                        if (bt->kind == TY_BOOL && n->exprtype->kind == TY_BOOL && call->shaderblob->size() == 1)
                            return (*call->shaderblob)[0] ? Z3_mk_true(c) : Z3_mk_false(c);
                        if (IsIntT(bt) && IsIntT(n->exprtype)) {
                            int sbits = IntBits(bt->intstorage);
                            size_t bytes = (size_t)(sbits / 8);
                            if (bytes >= 1 && bytes <= 8 && call->shaderblob->size() == bytes) {
                                uint64_t raw = 0;
                                memcpy(&raw, call->shaderblob->data(), bytes);
                                Z3_ast v = Z3_mk_unsigned_int64(c, raw, Z3_mk_bv_sort(c, sbits));
                                int dbits = IntBits(n->exprtype->intstorage);
                                if (dbits == sbits) return v;
                                if (dbits > sbits)
                                    return IsUnsigned(bt->intstorage)
                                               ? Z3_mk_zero_ext(c, (unsigned)(dbits - sbits), v)
                                               : Z3_mk_sign_ext(c, (unsigned)(dbits - sbits), v);
                            }
                        }
                    }
                    return Fresh(n->exprtype, "baked");
                }
                if (call->builtin == B_DEFAULT) {
                    if (auto sl = Is<StructLit>(call->defaultinit);
                        sl && n->exprtype && n->exprtype->kind != TY_ARRAY) {
                        auto r = E(sl);
                        if (last_snode == sl && last_sval.si) last_snode = n;
                        return r;
                    }
                    if (call->defaultinit) E(call->defaultinit);
                    else if (auto si = SealedInvInst(n->exprtype); si && cur && MayMutateSealed(si->st, cur->sf, n)) {
                        VarDef tmp {};
                        tmp.type = n->exprtype;
                        VerifyStructInv(call, si, &tmp, "default");
                        EraseVar(&tmp);
                    }
                    if (n->exprtype && n->exprtype->kind == TY_BOOL) return Z3_mk_false(c);
                    if (n->exprtype && IsIntT(n->exprtype) && !IsIndexOpt(n->exprtype))
                        return Z3_mk_int64(c, 0, Z3_mk_bv_sort(c, IntBits(n->exprtype->intstorage)));
                    return Fresh(n->exprtype, "default");
                }
                if (call->builtin == B_SECURE_ZERO) {
                    auto dot = Is<Dot>(call->callee);
                    Node *recv = dot ? dot->obj : (!call->args.empty() ? call->args[0] : nullptr);
                    if (recv) {
                        E(recv);
                        if (auto v = RootVar(StripRef(recv))) {
                            auto tv = Target(v);
                            st.arrs.erase(tv);
                            EraseArrAliasing(tv);
                        } else {
                            st.arrs.clear();
                            st.farrs.clear();
                            st.arr_hulls.clear();
                        }
                    }
                    return nullptr;
                }
                if ((call->builtin == B_SELECT || call->builtin == B_CT_SELECT) && call->args.size() == 3) {
                    auto cb = to_bool_ast(E(call->args[0]));
                    auto va = E(call->args[1]);
                    auto vb = E(call->args[2]);
                    if (cb && va && vb) {
                        auto wa = WidenTo(va, call->args[1], n->exprtype);
                        auto wb = WidenTo(vb, call->args[2], n->exprtype);
                        if (wa && wb && Z3_get_sort(c, wa) == Z3_get_sort(c, wb))
                            return Z3_mk_ite(c, cb, wa, wb);
                    }
                    return Fresh(n->exprtype, "select");
                }
                // Phase 28B/28C: GPU thread-coordinate & barrier intrinsics inside @gpu::kernel
                // (never inline their CPU stubs; supply exact block-dimension bounds to Z3).
                if (!snapping && cur && Ast::IsGpuKernel(cur->sf) &&
                    call->builtin < 0 && call->spec && call->spec->sf->ns == "gpu") {
                    auto nm = call->spec->sf->name;
                    int bx = 256, by = 1, bz = 1; int64_t sm = 49152; bool fm = false;
                    ast.GpuKernelConfig(cur->sf, bx, by, bz, sm, fm);
                    if (nm == "workgroup_barrier") {
                        // Other threads may have written SharedTile memory before the barrier.
                        for (auto it = st.farrs.begin(); it != st.farrs.end(); )
                            it = (it->first.first && Ast::IsSharedTileType(it->first.first->type))
                                     ? st.farrs.erase(it) : std::next(it);
                        for (auto it = st.arr_hulls.begin(); it != st.arr_hulls.end(); )
                            it = (it->first.first && Ast::IsSharedTileType(it->first.first->type))
                                     ? st.arr_hulls.erase(it) : std::next(it);
                        return nullptr;
                    }
                    auto srct = SourceType(n);
                    if (nm == "tid_x" || nm == "tid_y") {
                        string key(nm);
                        auto it = gpu_coords.find(key);
                        Z3_ast v = (it != gpu_coords.end()) ? it->second : Fresh(srct, nm == "tid_x" ? "gpu_tid_x" : "gpu_tid_y");
                        if (v) {
                            gpu_coords[key] = v;
                            auto lim = Z3_mk_unsigned_int64(c, (uint64_t)(nm == "tid_x" ? bx : by), Z3_get_sort(c, v));
                            st.pc.push_back(Z3_mk_bvult(c, v, lim));
                        }
                        return v;
                    }
                    if (nm == "bdim_x" || nm == "bdim_y") {
                        auto s = SortOf(srct);
                        return s ? Z3_mk_unsigned_int64(c, (uint64_t)(nm == "bdim_x" ? bx : by), s) : nullptr;
                    }
                    if (nm == "gid_x" || nm == "gid_y" || nm == "bid_x" || nm == "bid_y") {
                        string key(nm);
                        auto it = gpu_coords.find(key);
                        if (it != gpu_coords.end()) return it->second;
                        auto v = Fresh(srct, "gpu_coord");
                        if (v) gpu_coords[key] = v;
                        return v;
                    }
                    if (Ast::IsGpuAtomic(call->spec->sf) && call->args.size() >= 2) {
                        vector<Z3_ast> aav;
                        for (auto a : call->args) aav.push_back(E(a));
                        if (!call->nobc) {
                            auto len = LenOfExpr(call->args[0]);
                            auto idx = To64(aav[1], call->args[1]);
                            if (len && IsBv(idx)) {
                                auto in = And(Z3_mk_bvsge(c, idx, Z3_mk_int64(c, 0, Z3_get_sort(c, idx))),
                                              Z3_mk_bvslt(c, idx, len));
                                ProveBound(call, call->nobc, in, idxtotal, idxproved);
                                PushPcWithAdmitPropagation(in, false, 0, 0);
                            }
                        }
                        if (auto v = RootVar(StripRef(call->args[0]))) {
                            auto tv = Target(v);
                            st.arrs.erase(tv);
                            EraseArrAliasing(tv);
                        } else {
                            st.arrs.clear();
                            st.farrs.clear();
                            st.arr_hulls.clear();
                        }
                        return Fresh(srct, "gpu_atom");
                    }
                }
                // Track 39B-F*: Exact BV128 fast-path for stdlib `U128` ops (works in both snapping & Run).
                if (call->builtin < 0 && call->spec && call->spec->sf && call->spec->sf->ns.empty() &&
                    ast.StdlibFile(call->spec->sf->line.fileidx) &&
                    call->spec->sf->name.rfind("u128_", 0) == 0 && !IsZ3Opaque(call->spec)) {
                    auto nm = call->spec->sf->name;
                    auto u128_bv = [&](Node *arg) -> Z3_ast {
                        StructVal sv;
                        if (!EvalStructExpr(arg, sv) || !IsU128Inst(sv.si)) return nullptr;
                        if (sv.bv128) return sv.bv128;
                        auto it0 = sv.fields.find(0), it1 = sv.fields.find(1);
                        if (it0 == sv.fields.end() || it1 == sv.fields.end() ||
                            !IsBv(it0->second) || !IsBv(it1->second) ||
                            Width(it0->second) != 64 || Width(it1->second) != 64) return nullptr;
                        return Z3_mk_concat(c, it1->second, it0->second);
                    };
                    auto ret_u128 = [&](Z3_ast bv128, StructInst *si) -> Z3_ast {
                        if (!bv128 || !si) return nullptr;
                        StructVal rsv;
                        rsv.si = si;
                        rsv.bv128 = bv128;
                        rsv.fields[0] = Z3_mk_extract(c, 63, 0, bv128);
                        rsv.fields[1] = Z3_mk_extract(c, 127, 64, bv128);
                        last_snode = n;
                        last_sval = std::move(rsv);
                        return nullptr;
                    };
                    auto rsi = StructInstOf(call->exprtype);
                    if (nm == "u128_zero" && call->args.empty() && IsU128Inst(rsi))
                        return ret_u128(Z3_mk_unsigned_int64(c, 0, Z3_mk_bv_sort(c, 128)), rsi);
                    if (nm == "u128_from" && call->args.size() == 1 && IsU128Inst(rsi)) {
                        if (auto x = To64(E(call->args[0]), call->args[0]))
                            return ret_u128(Z3_mk_zero_ext(c, 64, x), rsi);
                        return Fresh(n->exprtype, "u128");
                    }
                    if (call->args.size() == 2 &&
                        (nm == "u128_eq" || nm == "u128_lt" || nm == "u128_le" || nm == "u128_cmp" ||
                         nm == "u128_add" || nm == "u128_sub" || nm == "u128_mul")) {
                        auto va = u128_bv(call->args[0]);
                        auto vb = u128_bv(call->args[1]);
                        if (va && vb) {
                            if (nm == "u128_eq") return Z3_mk_eq(c, va, vb);
                            if (nm == "u128_lt") return Z3_mk_bvult(c, va, vb);
                            if (nm == "u128_le") return Z3_mk_bvule(c, va, vb);
                            if (nm == "u128_cmp") {
                                auto s64 = Z3_mk_bv_sort(c, 64);
                                return Z3_mk_ite(c, Z3_mk_bvult(c, va, vb), Z3_mk_int64(c, -1, s64),
                                                 Z3_mk_ite(c, Z3_mk_bvugt(c, va, vb),
                                                           Z3_mk_int64(c, 1, s64), Z3_mk_int64(c, 0, s64)));
                            }
                            if (IsU128Inst(rsi)) {
                                if (nm == "u128_add") return ret_u128(Z3_mk_bvadd(c, va, vb), rsi);
                                if (nm == "u128_sub") return ret_u128(Z3_mk_bvsub(c, va, vb), rsi);
                                if (nm == "u128_mul") return ret_u128(Z3_mk_bvmul(c, va, vb), rsi);
                            }
                        }
                        return Fresh(n->exprtype, "u128");
                    }
                }
                // Track 39B-F* + CP-032: Exact Z3 QF_BV semantics for `gs_clz` and `gs_ctz` (with zero-ext for `<64`-bit args).
                if (call->builtin < 0 && call->spec && call->spec->sf && call->spec->sf->isextern &&
                    (call->spec->sf->cname == "gs_clz" || call->spec->sf->cname == "gs_ctz") && call->args.size() == 1) {
                    auto raw0 = E(call->args[0]);
                    Z3_ast a0 = nullptr;
                    if (raw0 && IsBv(raw0)) {
                        unsigned w0 = Z3_get_bv_sort_size(c, Z3_get_sort(c, raw0));
                        a0 = (w0 < 64) ? Z3_mk_zero_ext(c, 64 - w0, raw0) : (w0 == 64 ? raw0 : To64(raw0, call->args[0]));
                    } else {
                        a0 = To64(raw0, call->args[0]);
                    }
                    if (a0 && IsBv(a0) && Z3_get_bv_sort_size(c, Z3_get_sort(c, a0)) == 64) {
                        auto s64 = Z3_mk_bv_sort(c, 64);
                        auto s1 = Z3_mk_bv_sort(c, 1);
                        auto one1 = Z3_mk_unsigned_int64(c, 1, s1);
                        Z3_ast acc = Z3_mk_int64(c, 64, s64);
                        if (call->spec->sf->cname == "gs_clz") {
                            for (int bit = 0; bit < 64; bit++) {
                                auto bbit = Z3_mk_extract(c, (unsigned)bit, (unsigned)bit, a0);
                                acc = Z3_mk_ite(c, Z3_mk_eq(c, bbit, one1), Z3_mk_int64(c, 63 - bit, s64), acc);
                            }
                        } else {
                            for (int bit = 63; bit >= 0; bit--) {
                                auto bbit = Z3_mk_extract(c, (unsigned)bit, (unsigned)bit, a0);
                                acc = Z3_mk_ite(c, Z3_mk_eq(c, bbit, one1), Z3_mk_int64(c, bit, s64), acc);
                            }
                        }
                        return acc;
                    }
                    return Fresh(n->exprtype, call->spec->sf->cname == "gs_clz" ? "clz" : "ctz");
                }
                Site site;
                if (!snapping && SiteOf(call, site)) return ModularCall(call, site);
                if (!snapping && !call->dispatch.empty()) {
                    BceEffects union_ef;
                    vector<Node *> d_an;
                    if (UnionDispatchEffects(call, union_ef, d_an))
                        return DispatchCall(call, union_ef, d_an);
                }
                if (!snapping && !dry && call->builtin < 0) {
                    if (call->spec && call->spec->sf && call->spec->sf->checkfree && !call->spec->sf->requires_.empty()) {
                        ReportCheckfreeReqError(call->line,
                            cat("call to checkfree fn `", call->spec->sf->qname,
                                "` cannot discharge requires statically (callee effects or call shape unmodeled)"));
                        RecordFailureDiag(call->line, "checkfree_requires", nullptr, 3, {}, string(call->spec->sf->qname));
                    }
                    for (auto d : call->dispatch) {
                        if (d && d->sf && d->sf->checkfree && !d->sf->requires_.empty()) {
                            ReportCheckfreeReqError(call->line,
                                cat("dynamic dispatch call to checkfree fn `", d->sf->qname,
                                    "` cannot discharge requires statically"));
                            RecordFailureDiag(call->line, "checkfree_requires", nullptr, 3, {}, string(d->sf->qname));
                        }
                    }
                }
                vector<Z3_ast> av;
                vector<StructVal> asv;
                auto eval_call_arg = [&](Node *arg) {
                    av.push_back(E(arg));
                    StructVal sv;
                    if (auto id = Is<Ident>(StripRef(arg)); id && id->vdef && StructInstOf(id->vdef->type))
                        CaptureStructVal(id->vdef, sv);
                    else if (last_snode == arg && last_sval.si)
                        sv = last_sval;
                    asv.push_back(std::move(sv));
                };
                if (auto dot = Is<Dot>(call->callee); dot && call->builtin < 0) eval_call_arg(dot->obj);
                for (auto a : call->args) eval_call_arg(a);
                if (!snapping) VerifySealedCallArgs(call);
                if (pure && call->builtin < 0 && call->spec && pure->IsPure(call->spec)) {
                    // Stage 35A / Track 39B-F*: exact Z3 QF_BV semantics for `gs_mul_hi`, `gs_clmul64`.
                    if (call->spec->sf && call->spec->sf->isextern && av.size() == 2 &&
                        av[0] && av[1] && IsBv(av[0]) && IsBv(av[1]) &&
                        Z3_get_bv_sort_size(c, Z3_get_sort(c, av[0])) == 64 &&
                        Z3_get_bv_sort_size(c, Z3_get_sort(c, av[1])) == 64) {
                        if (call->spec->sf->cname == "gs_mul_hi") {
                            auto prod = Z3_mk_bvmul(c, Z3_mk_zero_ext(c, 64, av[0]), Z3_mk_zero_ext(c, 64, av[1]));
                            return Z3_mk_extract(c, 127, 64, prod);
                        }
                        if (call->spec->sf->cname == "gs_clmul64") {
                            auto s64 = Z3_get_sort(c, av[0]);
                            auto zero = Z3_mk_unsigned_int64(c, 0, s64);
                            auto one = Z3_mk_unsigned_int64(c, 1, s64);
                            Z3_ast acc = zero;
                            for (int bit = 0; bit < 64; bit++) {
                                auto sh = Z3_mk_unsigned_int64(c, (uint64_t)bit, s64);
                                auto bbit = Z3_mk_bvand(c, Z3_mk_bvlshr(c, av[1], sh), one);
                                auto term = Z3_mk_ite(c, Z3_mk_eq(c, bbit, one),
                                                      Z3_mk_bvshl(c, av[0], sh), zero);
                                acc = Z3_mk_bvxor(c, acc, term);
                            }
                            return acc;
                        }
                    }
                    // Pure POD-struct call evaluation (including `u256_add_u128`, `u256_eq`, etc.).
                    auto rsi = call->rettypes.size() <= 1 ? StructInstOf(call->exprtype) : nullptr;
                    auto rs = call->rettypes.size() <= 1 ? SortOf(call->exprtype) : nullptr;
                    bool all_modeled = (rs != nullptr || (rsi != nullptr && rsi->st->fields.size() <= 16));
                    bool any_struct_arg = false;
                    for (size_t i = 0; i < av.size(); i++) {
                        if (av[i]) {}
                        else if (asv[i].si) any_struct_arg = true;
                        else all_modeled = false;
                    }
                    if (all_modeled) {
                        bool can_inline = call->spec->body && call->spec != cur &&
                                          !IsZ3Opaque(call->spec) && Z3FuelOf(call->spec, -1) != 0 &&
                                          (pure_inline_depth > 0 || call->spec->body->stmts.size() <= 16);
                        if (can_inline) {
                            if (rsi) {
                                StructVal rsv;
                                EvalPureCall(call->spec, av, &asv, &rsv);
                                if (rsv.si) {
                                    last_snode = n;
                                    last_sval = std::move(rsv);
                                    return nullptr;
                                }
                            } else if (auto inl_res = EvalPureCall(call->spec, av, &asv, nullptr)) {
                                return inl_res;
                            }
                        }
                        if (rs && !any_struct_arg) {
                            // CP-032: coerce each UF arg to the callee parameter's BV width/sort so implicit
                            // widening under `-O0`/`--fast` never triggers a Z3 UF domain sort mismatch.
                            vector<Z3_ast> uav = av;
                            vector<Z3_sort> udom;
                            udom.reserve(uav.size());
                            bool has_recv = Is<Dot>(call->callee) && call->builtin < 0;
                            for (size_t i = 0; i < uav.size(); i++) {
                                if (i < call->spec->params.size() && call->spec->params[i] && call->spec->params[i]->type) {
                                    Node *src_node = (has_recv && i == 0)
                                        ? Is<Dot>(call->callee)->obj
                                        : ((i >= (has_recv ? 1u : 0u) && i - (has_recv ? 1u : 0u) < call->args.size())
                                           ? call->args[i - (has_recv ? 1u : 0u)] : nullptr);
                                    auto ps = SortOf(call->spec->params[i]->type);
                                    if (ps && Z3_get_sort(c, uav[i]) != ps && IsBv(uav[i]) && Z3_get_sort_kind(c, ps) == Z3_BV_SORT) {
                                        unsigned sw = Z3_get_bv_sort_size(c, Z3_get_sort(c, uav[i]));
                                        unsigned dw = Z3_get_bv_sort_size(c, ps);
                                        if (sw < dw) {
                                            bool src_uns = !src_node || SourceUnsigned(src_node);
                                            uav[i] = src_uns ? Z3_mk_zero_ext(c, dw - sw, uav[i])
                                                             : Z3_mk_sign_ext(c, dw - sw, uav[i]);
                                        } else if (sw > dw) {
                                            uav[i] = Z3_mk_extract(c, dw - 1, 0, uav[i]);
                                        }
                                    }
                                }
                                udom.push_back(Z3_get_sort(c, uav[i]));
                            }
                            auto &f = ufs[call->spec];
                            if (!f) f = Z3_mk_func_decl(c, Z3_mk_string_symbol(c, string(call->spec->sf->name).c_str()),
                                                        (unsigned)udom.size(), udom.data(), rs);
                            bool sorts_ok = (Z3_get_domain_size(c, f) == uav.size());
                            for (size_t i = 0; sorts_ok && i < uav.size(); i++)
                                if (Z3_get_domain(c, f, (unsigned)i) != Z3_get_sort(c, uav[i])) sorts_ok = false;
                            if (!sorts_ok) return Fresh(n->exprtype, "call");
                            if (IsZ3Opaque(call->spec) && call->spec->sf)
                                opaque_uf_origin[f] = string(call->spec->sf->qname);
                            st.has_uf = true;
                            return Z3_mk_app(c, f, (unsigned)uav.size(), uav.data());
                        }
                    }
                }
                if (snapping) return Fresh(n->exprtype, "call");   // an impure call in a clause: unknown
                // The length effect of push / pop / pop_n / clear / resize on a variable or field.
                auto b = call->builtin;
                if (b == B_PUSH || b == B_POP || b == B_POP_N || b == B_CLEAR || b == B_RESIZE) {
                    auto dot = Is<Dot>(call->callee);
                    auto recv = dot ? dot->obj : call->args.empty() ? nullptr : call->args[0];
                    size_t first = dot ? 0 : 1;   // the first argument after the receiver
                    auto id = recv ? Is<Ident>(StripRef(recv)) : nullptr;
                    auto rdot = (!id && recv) ? Is<Dot>(recv) : nullptr;
                    auto rsid = (rdot && rdot->IsField()) ? Is<Ident>(StripRef(rdot->obj)) : nullptr;
                    VarDef *arr = (id && id->vdef) ? Target(id->vdef) : nullptr;
                    VarDef *farr_v = (rsid && rsid->vdef) ? Target(rsid->vdef) : nullptr;
                    int farr_idx = rdot ? rdot->fieldidx : -1;
                    Z3_ast old = arr ? LenOf(arr) : farr_v ? FieldLenOf(farr_v, farr_idx) : nullptr;
                    Z3_ast newlen = nullptr;
                    if (old) {
                        auto bv64 = Z3_get_sort(c, old);
                        auto zero = Z3_mk_int64(c, 0, bv64);
                        auto one = Z3_mk_int64(c, 1, bv64);
                        auto arg = [&]() { return first < av.size() && first < call->args.size() ? To64(av[first], call->args[first]) : nullptr; };
                        if (b == B_PUSH) {
                            newlen = Z3_mk_bvadd(c, old, one);
                        } else if (b == B_POP) {
                            auto cond = Z3_mk_bvsgt(c, old, zero);
                            ProveBound(call, call->nobc, cond, poptotal, popproved);
                            PushPcWithAdmitPropagation(cond, false, 0, 0);
                            newlen = Z3_mk_bvsub(c, old, one);
                        } else if (b == B_CLEAR) {
                            newlen = zero;
                        } else if (b == B_POP_N) {
                            auto k = arg();
                            if (k) {
                                auto cond = And(Z3_mk_bvsge(c, k, zero), Z3_mk_bvsle(c, k, old));
                                ProveBound(call, call->nobc, cond, poptotal, popproved);
                                PushPcWithAdmitPropagation(cond, false, 0, 0);
                                newlen = Z3_mk_bvsub(c, old, k);
                            }
                        } else {
                            auto k = arg();
                            if (k) newlen = k;
                        }
                    }
                    // Root-class-aware invalidation: array builtins only touch the receiver and aliases.
                    if (arr) {
                        EraseAliasing(arr);
                        if (newlen) st.lens[arr] = newlen;
                    } else if (farr_v) {
                        EraseArrAliasing(farr_v);
                        for (auto it = st.lens.begin(); it != st.lens.end(); )
                            it = MayAlias(farr_v, it->first) ? st.lens.erase(it) : std::next(it);
                        for (auto it = st.flens.begin(); it != st.flens.end(); )
                            it = MayAlias(farr_v, it->first.first) ? st.flens.erase(it) : std::next(it);
                        if (newlen) st.flens[{ farr_v, farr_idx }] = newlen;
                    } else {
                        ForgetEffects();
                        st.arrs.clear();
                        st.farrs.clear();
                        st.arr_hulls.clear();
                    }
                    auto res = Fresh(n->exprtype, "call");
                if (res && call->spec && IsZ3Opaque(call->spec) && call->spec->sf)
                    opaque_ast_origin[res] = string(call->spec->sf->qname);
                return res;
                }
                ForgetEffects();
                bool non_extern_goose = call->spec && call->spec->sf && !call->spec->sf->isextern;
                bool unresolved_ref_arg = false;
                if (auto dot = Is<Dot>(call->callee)) {
                    if (auto v = RootVar(dot->obj)) {
                        auto tv = Target(v);
                        EraseAliasing(tv);
                        if (non_extern_goose && Is<Ident>(StripRef(dot->obj)))
                            if (auto si = SealedInvInst(tv->type); si && (!cur || !MayMutateSealed(si->st, cur->sf)))
                                AssumeStructInv(si, tv);
                    } else if (dot->obj && ContainsRefOrSlice(dot->obj->exprtype)) {
                        unresolved_ref_arg = true;
                    }
                }
                for (auto a : call->args) {   // an argument passed by reference may be written
                    if (auto v = RootVar(a)) {
                        auto tv = Target(v);
                        EraseAliasing(tv);
                        if (non_extern_goose && Is<Ident>(StripRef(a)))
                            if (auto si = SealedInvInst(tv->type); si && (!cur || !MayMutateSealed(si->st, cur->sf)))
                                AssumeStructInv(si, tv);
                    } else if (a && ContainsRefOrSlice(a->exprtype)) {
                        unresolved_ref_arg = true;
                    }
                }
                if (unresolved_ref_arg || !non_extern_goose) {
                    st.arrs.clear();
                    st.farrs.clear();
                    st.arr_hulls.clear();
                }
                auto res = Fresh(n->exprtype, "call");
                if (res && call->spec && IsZ3Opaque(call->spec) && call->spec->sf)
                    opaque_ast_origin[res] = string(call->spec->sf->qname);
                return res;
            }
            case NK_StructLit: {
                auto sl = static_cast<StructLit *>(n);
                if (sl->sinst && sl->sinst->st && sl->sinst->st->fields.size() <= 16) {
                    VarDef tmp {};
                    tmp.type = sl->exprtype;
                    PopulateStructLit(&tmp, sl);
                    if (sl->sinst->st->issealed && !sl->sinst->invariants.empty() &&
                        cur && MayMutateSealed(sl->sinst->st, cur->sf, sl)) {
                        VerifyStructInv(sl, sl->sinst, &tmp, "construct");
                    }
                    StructVal sv;
                    sv.si = sl->sinst;
                    for (auto it = st.fields.lower_bound({ &tmp, 0 }); it != st.fields.end() && it->first.first == &tmp; ++it)
                        sv.fields[it->first.second] = it->second;
                    for (auto it = st.flens.lower_bound({ &tmp, 0 }); it != st.flens.end() && it->first.first == &tmp; ++it)
                        sv.flens[it->first.second] = it->second;
                    EraseVar(&tmp);
                    if (!sv.fields.empty() || !sv.flens.empty()) {
                        last_snode = n;
                        last_sval = std::move(sv);
                    }
                } else if (sl->sinst && sl->sinst->st && sl->sinst->st->issealed && !sl->sinst->invariants.empty() &&
                           cur && MayMutateSealed(sl->sinst->st, cur->sf, sl)) {
                    VarDef tmp {};
                    tmp.type = sl->exprtype;
                    PopulateStructLit(&tmp, sl);
                    VerifyStructInv(sl, sl->sinst, &tmp, "construct");
                    EraseVar(&tmp);
                } else {
                    for (auto &fi : sl->inits) E(fi.val);
                }
                return Fresh(n->exprtype, "slit");
            }
            // In a value position too, an inlined call's checks are walked; if the inlined
            // body has no early returns and reaches its tail or final `return` expression,
            // propagate both scalar and POD-struct values so -O1/-O2 inlining never weakens Z3.
            // If the inlined callee is marked `@z3::opaque`, check only its `requires` and
            // assume its verified `ensures` without leaking its body implementation!
            case NK_InlineBlock: {
                auto ib = static_cast<InlineBlock *>(n);
                if (ib->spec && IsZ3Opaque(ib->spec)) {
                    string op_qn = ib->spec->sf ? string(ib->spec->sf->qname) : string();
                    vector<VarDef *> ib_locals;
                    auto collect_ib_locals = [&](Node *root) {
                        function<void(Node *)> w = [&](Node *x) {
                            if (!x || Is<InlineBlock>(x)) return;
                            if (auto d = Is<VarDecl>(x))
                                for (auto vd : d->defs) if (vd) ib_locals.push_back(vd);
                            x->Children(w);
                        };
                        w(root);
                    };
                    size_t body_start = 0;
                    size_t pre_tainted = st.unproved_assert_pc_ids.size();
                    ActiveSpecGuard as_guard(active_specs, ib->spec);
                    inl++;
                    if (ib->body) {
                        for (size_t si = 0; si < ib->body->stmts.size(); si++) {
                            auto s0 = ib->body->stmts[si];
                            if (auto d = Is<VarDecl>(s0); d && (d->inline_arg || d->synthetic_header ||
                                    (d->defs.size() == 1 && d->defs[0] && d->defs[0]->name.substr(0, 5) == "__old"))) {
                                Exec(s0);
                                body_start = si + 1;
                                continue;
                            }
                            if (auto ie = Is<IfExpr>(s0); ie && ie->contract == 1) {
                                Exec(s0);
                                body_start = si + 1;
                                continue;
                            }
                            break;
                        }
                    }
                    inl--;
                    bool req_admitted = (st.unproved_assert_pc_ids.size() > pre_tainted);
                    pair<int, int> req_admit_loc = !st.unproved_assert_pc_ids.empty()
                                                       ? st.unproved_assert_pc_ids.begin()->second
                                                       : pair<int, int> { 0, 0 };
                    // Havoc only the post-header body statements BEFORE evaluating `ensures`, so
                    // mutated params/refs/globals bind to fresh post-call symbols while `__old*`
                    // snapshots and unmodified `inline_arg`s stay intact (never UNSAT `st.pc`!).
                    vector<VarDef *> pre_vals;
                    if (!op_qn.empty()) {
                        pre_vals.reserve(st.vals.size());
                        for (auto &[vd, _] : st.vals) pre_vals.push_back(vd);
                    }
                    if (ib->body) {
                        for (size_t si = body_start; si < ib->body->stmts.size(); si++)
                            Havoc(ib->body->stmts[si]);
                        if (ib->body->tail) Havoc(ib->body->tail);
                    }
                    if (!op_qn.empty()) {
                        for (auto vd : pre_vals)
                            if (st.vals.find(vd) == st.vals.end()) opaque_havoc_vars[vd] = op_qn;
                    }
                    auto res = Fresh(n->exprtype, "opaque");
                    if (!op_qn.empty() && res) opaque_ast_origin[res] = op_qn;
                    StructVal rsv;
                    if (auto rsi = StructInstOf(n->exprtype); rsi && rsi->st->fields.size() <= 16) {
                        rsv.si = rsi;
                        for (size_t fi = 0; fi < rsi->st->fields.size() && fi < rsi->ftypes.size(); fi++) {
                            if (rsi->st->fields[fi].ispad || !rsi->ftypes[fi]) continue;
                            if (SortOf(rsi->ftypes[fi])) {
                                auto rf = Fresh(rsi->ftypes[fi], "opaque_f");
                                if (!op_qn.empty() && rf) opaque_ast_origin[rf] = op_qn;
                                rsv.fields[(int)fi] = rf;
                            }
                        }
                    }
                    vector<Z3_ast> assumed_ens;
                    set<CK> seen_ens;
                    function<void(Node *)> grab_ens = [&](Node *x) {
                        if (!x || Is<InlineBlock>(x)) return;
                        if (auto b = Is<Block>(x)) {
                            VarDef *rv = nullptr;
                            if (!b->stmts.empty())
                                if (auto d = Is<VarDecl>(b->stmts[0]); d && d->defs.size() == 1 && d->defs[0] && d->defs[0]->name == "result")
                                    rv = d->defs[0];
                            for (auto s0 : b->stmts) {
                                auto ie = Is<IfExpr>(s0);
                                if (!ie || ie->contract != 2) continue;
                                if (rv) {
                                    EraseVar(rv);
                                    if (res) st.vals[rv] = res;
                                    if (rsv.si) BindStructVal(rv, rsv);
                                }
                                if (seen_ens.insert(KeyOf(ie)).second) {
                                    ovfoff++;
                                    auto ep = E(ie->cond);
                                    ovfoff--;
                                    if (IsBool(ep)) assumed_ens.push_back(ep);
                                }
                                if (!dry && opaque_proved.count(ib->spec)) {
                                    MarkContractProved(ie);
                                }
                            }
                        }
                        x->Children(grab_ens);
                    };
                    if (ib->body) {
                        grab_ens(ib->body);
                        collect_ib_locals(ib->body);
                    }
                    for (auto vd : ib_locals) {
                        EraseVar(vd);
                        st.alias.erase(vd);
                    }
                    bool opq_unproved = !opaque_proved.count(ib->spec);
                    bool ens_tainted = req_admitted || opq_unproved;
                    auto ens_loc = req_admitted ? req_admit_loc
                                 : (opq_unproved && ib->spec->sf ? pair<int, int>{ ib->spec->sf->line.fileidx, ib->spec->sf->line.line } : pair<int, int>{ 0, 0 });
                    for (auto ep : assumed_ens)
                        PushPcWithExplicitTaint(ep, ens_tainted, ens_loc);
                    if (rsv.si && !rsv.fields.empty()) {
                        last_snode = n;
                        last_sval = std::move(rsv);
                    }
                    return res;
                }
                auto saved = st;
                if (ib->spec && ib->spec->sf && ib->spec->sf->ns.empty() &&
                    ast.StdlibFile(ib->spec->sf->line.fileidx) &&
                    ib->spec->sf->name.rfind("u128_", 0) == 0 && !IsZ3Opaque(ib->spec) && ib->body) {
                    auto nm = ib->spec->sf->name;
                    TType want_op = nm == "u128_eq" ? T_EQ
                                  : (nm == "u128_lt" || nm == "u128_le" || nm == "u128_sub") ? T_LT
                                  : nm == "u128_add" ? T_PLUS
                                  : nm == "u128_mul" ? T_MUL : T_EOF;
                    if (want_op != T_EOF) {
                        Node *arg_a = nullptr, *arg_b = nullptr;
                        function<void(Node *)> find_u128_pair = [&](Node *x) {
                            if (!x || arg_a || Is<InlineBlock>(x)) return;
                            if (auto bi = Is<Binary>(x); bi && bi->op == want_op) {
                                auto d1 = Is<Dot>(bi->left), d2 = Is<Dot>(bi->right);
                                if (d1 && d2 && d1->IsField() && d2->IsField() &&
                                    d1->fieldidx == d2->fieldidx &&
                                    IsU128Inst(StructInstOf(d1->obj ? d1->obj->exprtype : nullptr)) &&
                                    IsU128Inst(StructInstOf(d2->obj ? d2->obj->exprtype : nullptr))) {
                                    arg_a = d1->obj;
                                    arg_b = d2->obj;
                                    return;
                                }
                            }
                            x->Children(find_u128_pair);
                        };
                        find_u128_pair(ib->body);
                        if (arg_a && arg_b) {
                            vector<VarDef *> arg_defs;
                            inl++;
                            for (auto s0 : ib->body->stmts) {
                                if (auto d = Is<VarDecl>(s0); d && d->inline_arg) {
                                    Exec(s0);
                                    for (auto vd : d->defs) if (vd) arg_defs.push_back(vd);
                                } else break;
                            }
                            inl--;
                            auto get_bv = [&](Node *arg) -> Z3_ast {
                                StructVal sv;
                                if (!EvalStructExpr(arg, sv) || !IsU128Inst(sv.si)) return nullptr;
                                if (sv.bv128) return sv.bv128;
                                auto i0 = sv.fields.find(0), i1 = sv.fields.find(1);
                                if (i0 == sv.fields.end() || i1 == sv.fields.end() ||
                                    !IsBv(i0->second) || !IsBv(i1->second) ||
                                    Width(i0->second) != 64 || Width(i1->second) != 64) return nullptr;
                                return Z3_mk_concat(c, i1->second, i0->second);
                            };
                            auto va = get_bv(arg_a), vb = get_bv(arg_b);
                            // Keep argument side effects in `st`; only remove synthetic inline_arg locals.
                            for (auto vd : arg_defs) {
                                EraseVar(vd);
                                st.alias.erase(vd);
                            }
                            if (va && vb) {
                                if (nm == "u128_eq") return Z3_mk_eq(c, va, vb);
                                if (nm == "u128_lt") return Z3_mk_bvult(c, va, vb);
                                if (nm == "u128_le") return Z3_mk_bvule(c, va, vb);
                                auto rsi = StructInstOf(n->exprtype);
                                if (IsU128Inst(rsi)) {
                                    auto bv = nm == "u128_add" ? Z3_mk_bvadd(c, va, vb)
                                            : nm == "u128_sub" ? Z3_mk_bvsub(c, va, vb)
                                                               : Z3_mk_bvmul(c, va, vb);
                                    StructVal rsv;
                                    rsv.si = rsi;
                                    rsv.bv128 = bv;
                                    rsv.fields[0] = Z3_mk_extract(c, 63, 0, bv);
                                    rsv.fields[1] = Z3_mk_extract(c, 127, 64, bv);
                                    last_snode = n;
                                    last_sval = std::move(rsv);
                                    return nullptr;
                                }
                            }
                            return Fresh(n->exprtype, "u128");
                        }
                    }
                }
                ActiveSpecGuard as_guard(active_specs, ib->spec);
                inl++;
                Z3_ast rv = nullptr;
                StructVal rv_sv;
                bool has_rv_sv = false;
                auto goes = true;
                Return *tail_ret = nullptr;
                Block *tail_blk = nullptr;
                if (ib->body && !ib->body->tail && !ib->body->stmts.empty()) {
                    if (auto r = Is<Return>(ib->body->stmts.back()); r && r->vals.size() == 1)
                        tail_ret = r;
                    else if (auto tb = Is<Block>(ib->body->stmts.back()); tb && !tb->tail && !tb->stmts.empty())
                        if (auto r = Is<Return>(tb->stmts.back()); r && r->vals.size() == 1) {
                            tail_blk = tb;
                            tail_ret = r;
                        }
                }
                auto has_early_ret = false;
                function<void(Node *)> findret = [&](Node *x) {
                    if (has_early_ret || !x || x == tail_ret) return;
                    if (Is<Return>(x)) { has_early_ret = true; return; }
                    if (Is<InlineBlock>(x)) return;
                    x->Children(findret);
                };
                findret(ib->body);
                if (tail_ret && !has_early_ret) {
                    for (size_t si = 0; si + 1 < ib->body->stmts.size(); si++) {
                        if (!Exec(ib->body->stmts[si])) { goes = false; break; }
                    }
                    if (goes && tail_blk) {
                        for (size_t si = 0; si + 1 < tail_blk->stmts.size(); si++) {
                            if (!Exec(tail_blk->stmts[si])) { goes = false; break; }
                        }
                    }
                    if (goes) {
                        Node *re = tail_ret->vals[0];
                        rv = E(re);
                        if (auto rid = Is<Ident>(StripRef(re)); rid && rid->vdef && StructInstOf(rid->vdef->type))
                            has_rv_sv = CaptureStructVal(rid->vdef, rv_sv);
                        else if (last_snode == re && last_sval.si) {
                            rv_sv = last_sval;
                            has_rv_sv = true;
                        }
                        VerifyReturnedSealed(re, "return");
                    }
                } else {
                    goes = Branch(ib->body, rv);
                    if (goes && !has_early_ret && ib->body && ib->body->tail) {
                        Node *te = ib->body->tail;
                        if (auto tid = Is<Ident>(StripRef(te)); tid && tid->vdef && StructInstOf(tid->vdef->type))
                            has_rv_sv = CaptureStructVal(tid->vdef, rv_sv);
                        else if (last_snode == te && last_sval.si) {
                            rv_sv = last_sval;
                            has_rv_sv = true;
                        }
                    }
                }
                bool child_uf = st.has_uf;
                inl--;
                st = saved;
                if (child_uf) st.has_uf = true;
                Havoc(n);
                if (goes && !has_early_ret && has_rv_sv) {
                    last_snode = n;
                    last_sval = std::move(rv_sv);
                }
                return (goes && !has_early_ret && rv) ? rv : Fresh(n->exprtype);
            }
            case NK_EarlyBlock: {
                auto eb = static_cast<EarlyBlock *>(n);
                auto saved = st;
                Exec(eb->body);
                bool child_uf = st.has_uf;
                st = saved;
                if (child_uf) st.has_uf = true;
                Havoc(n);
                return Fresh(n->exprtype);
            }
            case NK_IfExpr: {
                auto ie = static_cast<IfExpr *>(n);
                auto goes = true;
                auto v = ie->lowered ? MatchValue(ie->lowered, goes) : IfValue(ie, goes);
                return v ? v : Fresh(n->exprtype);
            }
            case NK_TryExpr: {
                auto te = static_cast<TryExpr *>(n);
                if (!te->lowered) return Fresh(n->exprtype);
                auto r = E(te->lowered);
                if (last_snode == te->lowered && last_sval.si) last_snode = n;
                return r;
            }
            case NK_ConstIf: {
                auto ci = static_cast<ConstIf *>(n);
                if (!ci->lowered) return Fresh(n->exprtype);
                auto r = E(ci->lowered);
                if (last_snode == ci->lowered && last_sval.si) last_snode = n;
                return r;
            }
            case NK_StructUpdate: {
                auto su = static_cast<StructUpdate *>(n);
                if (!su->lowered) return Fresh(n->exprtype);
                auto r = E(su->lowered);
                if (last_snode == su->lowered && last_sval.si) last_snode = n;
                return r;
            }
            case NK_IsExpr: {
                auto is = static_cast<IsExpr *>(n);
                auto goes = true;
                auto v = is->lowered ? MatchValue(is->lowered, goes) : nullptr;
                return v ? v : Fresh(n->exprtype);
            }
            case NK_MatchExpr: {
                auto goes = true;
                auto v = MatchValue(static_cast<MatchExpr *>(n), goes);
                return v ? v : Fresh(n->exprtype);
            }
            case NK_Index: {
                auto ix = static_cast<Index *>(n);
                if (!CanLenObj(ix->obj)) { Havoc(n); return Fresh(n->exprtype); }
                auto idx64 = IndexCheck(ix);
                TypeExpr *et = nullptr;
                if (auto ot = ix->obj->exprtype) {
                    if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                    if (ot && ot->kind == TY_SLICE) et = ot->sub;
                    else if (ot && ot->kind == TY_ARRAY && ot->arr) et = ot->arr->sub;
                }
                if (!et) et = n->exprtype;
                auto es = SortOf(et);
                if (es && idx64) {
                    Z3_ast sel = nullptr;
                    if (auto id = Is<Ident>(ix->obj); id && id->vdef)
                        sel = Z3_mk_select(c, ArrayOf(Target(id->vdef), es), idx64);
                    else if (auto d = Is<Dot>(ix->obj); d && d->IsField())
                        if (auto sid = Is<Ident>(StripRef(d->obj)); sid && sid->vdef)
                            sel = Z3_mk_select(c, FieldArrayOf(Target(sid->vdef), d->fieldidx, es), idx64);
                    if (sel) {
                        if (IsIndexT(et)) AssumeIndexBound(sel, et);
                        // Quantifier-free `lo <= a[k] <= hi` for `const` global integer tables & proved `0..len` ArrayValHulls.
                        if (!snapping && !in_vacuous && IsBv(sel) && IsIntT(et)) {
                            const ArrayValHull *hp = nullptr;
                            if (auto id = Is<Ident>(ix->obj); id && id->vdef) {
                                auto tv = Target(id->vdef);
                                if (auto ct_it = const_global_tables.find(tv); ct_it != const_global_tables.end())
                                    hp = &ct_it->second;
                                else if (auto ah_it = st.arr_hulls.find({ tv, -1 }); ah_it != st.arr_hulls.end())
                                    hp = &ah_it->second;
                            } else if (auto d = Is<Dot>(ix->obj); d && d->IsField()) {
                                if (auto sid = Is<Ident>(StripRef(d->obj)); sid && sid->vdef) {
                                    if (auto ah_it = st.arr_hulls.find({ Target(sid->vdef), d->fieldidx });
                                        ah_it != st.arr_hulls.end())
                                        hp = &ah_it->second;
                                }
                            }
                            if (hp && hp->bits == (int)Width(sel) && hp->is_uns == IsUnsigned(et->intstorage)) {
                                if (hp->is_uns) {
                                    st.pc.push_back(Z3_mk_bvuge(c, sel, Z3_mk_unsigned_int64(c, hp->ulo, es)));
                                    st.pc.push_back(Z3_mk_bvule(c, sel, Z3_mk_unsigned_int64(c, hp->uhi, es)));
                                } else {
                                    st.pc.push_back(Z3_mk_bvsge(c, sel, Z3_mk_int64(c, hp->lo, es)));
                                    st.pc.push_back(Z3_mk_bvsle(c, sel, Z3_mk_int64(c, hp->hi, es)));
                                }
                            }
                        }
                        if (et != n->exprtype && IsIntT(et) && IsIntT(n->exprtype) && IsBv(sel)) {
                            unsigned w0 = Width(sel), w1 = (unsigned)IntBits(n->exprtype->intstorage);
                            if (w1 > w0)
                                sel = IsUnsigned(et->intstorage) ? Z3_mk_zero_ext(c, w1 - w0, sel)
                                                                 : Z3_mk_sign_ext(c, w1 - w0, sel);
                        }
                        return sel;
                    }
                }
                auto f = Fresh(n->exprtype);
                if (IsIndexT(et)) AssumeIndexBound(f, et);
                return f;
            }
            case NK_SliceExpr: {
                auto se = static_cast<SliceExpr *>(n);
                SliceCheck(se);
                return Fresh(n->exprtype);
            }
            default:
                Havoc(n);
                return Fresh(n->exprtype);
        }
    }
    bool IsBvSort(Z3_sort s) { return Z3_get_sort_kind(c, s) == Z3_BV_SORT; }

    static TType BaseAssignOp(TType op) {
        switch (op) {
            case T_PLUSEQ: return T_PLUS;
            case T_MINUSEQ: return T_MINUS;
            case T_MULEQ: return T_MUL;
            case T_DIVEQ: return T_DIV;
            case T_MODEQ: return T_MOD;
            case T_ANDEQ: return T_BITAND;
            case T_OREQ: return T_BITOR;
            case T_XOREQ: return T_XOR;
            case T_SHLEQ: return T_SHL;
            case T_SHREQ: return T_SHR;
            default: return T_EOF;
        }
    }

    void MergeStates(const State &before, State &thenst, State &elsest, Z3_ast cond) {
        State m;
        m.pc = before.pc;
        m.pc_lines = before.pc_lines;
        m.unproved_assert_pc_ids = before.unproved_assert_pc_ids;
        m.has_uf = before.has_uf || thenst.has_uf || elsest.has_uf;
        auto learned = [&](State &b, Z3_ast guard) {
            auto from = before.pc.size() + 1;
            if (b.pc.size() <= from) return;
            vector<Z3_ast> clean_c, tainted_c;
            pair<int, int> tloc = { 0, 0 };
            for (size_t i = from; i < b.pc.size(); i++) {
                auto it = b.unproved_assert_pc_ids.find(i);
                if (it != b.unproved_assert_pc_ids.end()) {
                    if (tainted_c.empty()) tloc = it->second;
                    tainted_c.push_back(b.pc[i]);
                } else {
                    clean_c.push_back(b.pc[i]);
                }
            }
            if (!clean_c.empty())
                m.pc.push_back(Z3_mk_implies(c, guard, Z3_mk_and(c, (unsigned)clean_c.size(), clean_c.data())));
            if (!tainted_c.empty()) {
                size_t dst_idx = m.pc.size();
                m.pc.push_back(Z3_mk_implies(c, guard, Z3_mk_and(c, (unsigned)tainted_c.size(), tainted_c.data())));
                m.unproved_assert_pc_ids[dst_idx] = tloc;
            }
        };
        if (IsBool(cond)) {
            learned(thenst, cond);
            learned(elsest, Z3_mk_not(c, cond));
        }
        for (auto &[v, x] : thenst.vals) {
            auto it = elsest.vals.find(v);
            if (it == elsest.vals.end()) continue;
            if (x == it->second) m.vals[v] = x;
            else if (IsBool(cond) && Z3_get_sort(c, x) == Z3_get_sort(c, it->second))
                m.vals[v] = Z3_mk_ite(c, cond, x, it->second);
        }
        for (auto &[v, l] : thenst.lens) {
            auto it = elsest.lens.find(v);
            if (it != elsest.lens.end() && it->second == l) m.lens[v] = l;
        }
        for (auto &[k, l] : thenst.flens) {
            auto it = elsest.flens.find(k);
            if (it != elsest.flens.end() && it->second == l) m.flens[k] = l;
        }
        for (auto &[k, x] : thenst.fields) {
            auto it = elsest.fields.find(k);
            if (it == elsest.fields.end()) continue;
            if (x == it->second) m.fields[k] = x;
            else if (IsBool(cond) && Z3_get_sort(c, x) == Z3_get_sort(c, it->second))
                m.fields[k] = Z3_mk_ite(c, cond, x, it->second);
        }
        for (auto &[v, a] : thenst.arrs) {
            auto it = elsest.arrs.find(v);
            if (it == elsest.arrs.end()) continue;
            if (a == it->second) m.arrs[v] = a;
            else if (IsBool(cond) && Z3_get_sort(c, a) == Z3_get_sort(c, it->second))
                m.arrs[v] = Z3_mk_ite(c, cond, a, it->second);
        }
        for (auto &[k, a] : thenst.farrs) {
            auto it = elsest.farrs.find(k);
            if (it == elsest.farrs.end()) continue;
            if (a == it->second) m.farrs[k] = a;
            else if (IsBool(cond) && Z3_get_sort(c, a) == Z3_get_sort(c, it->second))
                m.farrs[k] = Z3_mk_ite(c, cond, a, it->second);
        }
        for (auto &[k, h1] : thenst.arr_hulls) {
            auto it = elsest.arr_hulls.find(k);
            if (it == elsest.arr_hulls.end()) continue;
            ArrayValHull joined;
            if (JoinArrHull(h1, it->second, joined)) m.arr_hulls[k] = joined;
        }
        for (auto &[v, a] : thenst.alias) {
            auto it = elsest.alias.find(v);
            if (it != elsest.alias.end() && it->second == a) m.alias[v] = a;
        }
        for (auto &[v, x] : thenst.u128s) {
            auto it = elsest.u128s.find(v);
            if (it == elsest.u128s.end()) continue;
            if (x == it->second) m.u128s[v] = x;
            else if (IsBool(cond) && Z3_get_sort(c, x) == Z3_get_sort(c, it->second))
                m.u128s[v] = Z3_mk_ite(c, cond, x, it->second);
        }
        st = std::move(m);
    }

    Z3_ast Bin(Binary *b) {
        if (b->op == T_ANDAND || b->op == T_OROR) {
            auto l = E(b->left);
            if (!IsBool(l)) return nullptr;
            auto before = st;
            auto guard = b->op == T_ANDAND ? l : Z3_mk_not(c, l);
            st.pc.push_back(guard);
            auto r = E(b->right);
            auto rhs_st = std::move(st);
            auto short_st = before;
            MergeStates(before, rhs_st, short_st, guard);
            if (!IsBool(r)) return nullptr;
            return b->op == T_ANDAND ? And(l, r) : Or(l, r);
        }
        auto l = E(b->left);
        auto r = E(b->right);
        auto u = Unsigned(b->left);
        if (IsBv(l) && IsBv(r) && Width(l) != Width(r)) {
            if (b->op == T_SHL || b->op == T_SHR) {
                if (Width(r) < Width(l)) r = Widen(r, SourceUnsigned(b->right), Width(l));
            } else if (Width(l) < Width(r)) {
                l = Widen(l, SourceUnsigned(b->left), Width(r));
                u = Unsigned(b->right);
            } else {
                r = Widen(r, SourceUnsigned(b->right), Width(l));
            }
        }
        Overflow(b->op, l, r, b->exprtype, b->nochk, b->line, b->nonneg, b);
        return BinOp(b->op, l, r, u);
    }

    // A signed `+`, `-` or `*` (debug overflow), or integer `/` / `%` (div-by-zero / MIN/-1),
    // proved trap-free from path facts drops its runtime check (`nochk = true`).
    int ovftotal = 0, ovfproved = 0, ovfoff = 0;
    map<pair<int, int>, pair<int, int>> ovflines;   // (file, line) -> (proved, kept), for z3: annotations
    void Overflow(TType op, Z3_ast l, Z3_ast r, TypeExpr *t, bool &nochk, const Line &ln, bool nonneg = false, Node *nochk_node = nullptr) {
        if (dry || ovfoff || snapping || IsNoChk(nochk_node, nochk) || !IsBv(l) || !IsBv(r) || Width(l) != Width(r)) return;
        if (t && t->kind == TY_REF && t->ref) t = t->ref->sub;
        if (!t || !IsIntT(t) || t->intstorage == IS_VARINT || Width(l) != (unsigned)IntBits(t->intstorage)) return;
        bool is_div_mod = (op == T_DIV || op == T_MOD);
        if (!is_div_mod && IsUnsigned(t->intstorage)) return;
        if (is_div_mod && nonneg) return;
        Z3_ast ok;
        switch (op) {
            case T_PLUS: ok = And(Z3_mk_bvadd_no_overflow(c, l, r, true), Z3_mk_bvadd_no_underflow(c, l, r)); break;
            case T_MINUS: ok = And(Z3_mk_bvsub_no_overflow(c, l, r), Z3_mk_bvsub_no_underflow(c, l, r, true)); break;
            case T_MUL: ok = And(Z3_mk_bvmul_no_overflow(c, l, r, true), Z3_mk_bvmul_no_underflow(c, l, r)); break;
            case T_DIV: case T_MOD: {
                auto sort = Z3_get_sort(c, r);
                ok = Z3_mk_not(c, Z3_mk_eq(c, r, Z3_mk_int64(c, 0, sort)));
                if (!IsUnsigned(t->intstorage)) {
                    auto minv = Z3_mk_int64(c, IntRange(t->intstorage).first, sort);
                    auto neg1 = Z3_mk_int64(c, -1, sort);
                    ok = And(ok, Z3_mk_not(c, And(Z3_mk_eq(c, l, minv), Z3_mk_eq(c, r, neg1))));
                }
                break;
            }
            default: return;
        }
        ovftotal++;
        // A tenth of the budget of a clause: a no-overflow query for a product of two unknowns can
        // burn all of it, and a check kept costs one compare in a debug build only.
        auto keep = rlimit;
        rlimit = keep / 10;
        auto t0 = std::chrono::steady_clock::now();
        vector<int> o_core;
        string o_hash;
        bool want_c = collect_claims && !dry;
        auto verdict = Query(ok, nullptr, want_c ? &o_core : nullptr, want_c ? &o_hash : nullptr, false);
        auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        rlimit = keep;
        auto proved = (verdict == 0) &&
                      (st.unproved_assert_pc_ids.empty() || ProvedWithoutUnprovedAsserts(ok));
        if (report) {
            auto file = ln.fileidx < (int)ast.sources.size() ? ast.sources[ln.fileidx].first.c_str() : "?";
            fprintf(out, "%s %s:%d: %s (%.1f ms)\n", is_div_mod ? "divmod" : "overflow", file, ln.line,
                    proved ? (is_div_mod ? "proved free of div-by-zero/overflow" : "proved free of overflow")
                           : verdict == 2 ? "kept (unknown: rlimit)" : "kept", ms);
        }
        if (proved) {
            MarkNoChk(nochk_node, nochk);
            ovfproved++;
            if (want_c) {
                if (o_core.empty()) o_core.push_back(-1);
                z3_claims.push_back({ is_div_mod ? "nochk_div" : "nochk_arith", ln.fileidx, ln.line,
                                      (int)st.pc.size(), std::move(o_core), std::move(o_hash) });
            }
        }
        (proved ? ovflines[{ ln.fileidx, ln.line }].first : ovflines[{ ln.fileidx, ln.line }].second)++;
    }
    // A loop invariant read at a state of the prover's choosing, not where the program evaluates it.
    Z3_ast EInv(Node *cond) {
        ovfoff++;
        auto v = E(cond);
        ovfoff--;
        return v;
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

    // Forget every variable a subtree may write, respecting root-class disjointness:
    // on any unresolved write or opaque call, wipe all non-owned-local state soundly.
    void Havoc(Node *n) {
        auto opaque_write = false;
        auto opaque_call = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (!x) return;
            Step();
            if (auto a = Is<Assign>(x)) {
                if (a->op == T_DOTASSIGN) {
                    if (auto id = Is<Ident>(a->lval); id && id->vdef) {
                        st.alias.erase(id->vdef);
                        EraseAliasing(Target(id->vdef));
                    } else opaque_write = true;
                    if (auto rv = RootVar(StripRef(a->rhs))) EraseAliasing(Target(rv));
                } else if (auto v = RootVar(a->lval)) {
                    EraseAliasing(Target(v));
                } else {
                    opaque_write = true;
                }
            }
            if (auto id = Is<IncDec>(x)) {
                if (auto v = RootVar(id->lval)) EraseAliasing(Target(v));
                else opaque_write = true;
            }
            if (Is<Yield>(x)) opaque_write = true;
            if (auto d = Is<VarDecl>(x)) for (auto v : d->defs) if (v) EraseVar(v);
            if (auto cl = Is<Call>(x)) {
                auto b = cl->builtin;
                if (b == B_ASSERT || b == B_LEN || b == B_CAP ||
                    b == B_LIKELY || b == B_UNLIKELY || b == B_SELECT ||
                    b == B_CT_MASK || b == B_CT_SELECT ||
                    b == B_CPU_PAUSE || b == B_PREFETCH_READ || b == B_PREFETCH_WRITE) {
                    // No heap/length mutation.
                } else if (b == B_PUSH || b == B_POP || b == B_POP_N || b == B_CLEAR || b == B_RESIZE) {
                    auto dot = Is<Dot>(cl->callee);
                    auto recv = dot ? dot->obj : cl->args.empty() ? nullptr : cl->args[0];
                    if (auto v = recv ? RootVar(StripRef(recv)) : nullptr) EraseAliasing(Target(v));
                    else opaque_write = true;
                } else if (pure && b < 0 && cl->spec && pure->IsPure(cl->spec)) {
                    // Pure call has no tracked side effects.
                } else {
                    Site site;
                    BceEffects union_ef;
                    vector<Node *> d_an;
                    if (SiteOf(cl, site)) ForgetByEffects(site, cl->spec);
                    else if (UnionDispatchEffects(cl, union_ef, d_an)) {
                        Site usite;
                        usite.k = nullptr;
                        usite.ef = &union_ef;
                        usite.an = std::move(d_an);
                        vector<FnSpec *> darms(cl->dispatch.begin(), cl->dispatch.end());
                        ForgetByEffects(usite, nullptr, darms.data(), darms.size());
                    } else {
                        ForgetEffects();
                        if (auto dot = Is<Dot>(cl->callee)) {
                            if (auto v = RootVar(dot->obj)) EraseAliasing(Target(v));
                            else if (dot->obj && ContainsRefOrSlice(dot->obj->exprtype)) opaque_write = true;
                        }
                        for (auto a : cl->args) {
                            if (auto v = RootVar(a)) EraseAliasing(Target(v));
                            else if (a && ContainsRefOrSlice(a->exprtype)) opaque_write = true;
                        }
                        opaque_call = true;
                    }
                }
            }
            x->Children(walk);
        };
        walk(n);
        if (opaque_write) {
            st.vals.clear();
            st.lens.clear();
            st.arrs.clear();
            st.fields.clear();
            st.flens.clear();
            st.farrs.clear();
            st.arr_hulls.clear();
            st.u128s.clear();
            st.alias.clear();
        } else if (opaque_call) {
            st.lens.clear();
            st.flens.clear();
            st.arr_hulls.clear();
        }
    }

    void HavocBlockDefers(Block *b) {
        if (!b) return;
        for (auto s : b->stmts)
            if (Is<Defer>(s)) Havoc(s);
    }
    void EraseFieldArrAndHulls(VarDef *tv, int fieldidx, TypeExpr *ft) {
        auto key = pair<VarDef *, int> { tv, fieldidx };
        auto st_ty = tv ? tv->type : nullptr;
        if (st_ty && st_ty->kind == TY_REF && st_ty->ref) st_ty = st_ty->ref->sub;
        if ((ft && ContainsRefOrSlice(ft)) || (st_ty && ContainsRefOrSlice(st_ty))) {
            for (auto it = st.farrs.lower_bound({ tv, 0 }); it != st.farrs.end() && it->first.first == tv;)
                it = st.farrs.erase(it);
            for (auto it = st.arr_hulls.lower_bound({ tv, 0 }); it != st.arr_hulls.end() && it->first.first == tv;)
                it = st.arr_hulls.erase(it);
        } else {
            st.farrs.erase(key);
            st.arr_hulls.erase(key);
        }
    }

    // ---- statements: false when the path ends here

    bool Exec(Node *n) {
        if (!n) return true;
        Step();
        switch (n->nkind) {
            case NK_Block: {
                auto b = static_cast<Block *>(n);
                for (auto s : b->stmts) if (!Exec(s)) return false;
                if (b->tail && !Exec(b->tail)) return false;
                HavocBlockDefers(b);
                return true;
            }
            case NK_VarDecl: {
                auto d = static_cast<VarDecl *>(n);
                if (!d->lowered_stmts.empty()) {
                    for (auto s : d->lowered_stmts) if (!Exec(s)) return false;
                    return true;
                }
                if (d->byref && d->defs.size() == 1 && d->inits.size() == 1) {
                    auto id = Is<Ident>(StripRef(d->inits[0]));
                    if (id && id->vdef && d->defs[0]) {
                        auto tgt = Target(id->vdef);
                        if (tgt != d->defs[0]) st.alias[d->defs[0]] = tgt;
                        return true;
                    }
                }
                // Each initializer once (evaluating one twice doubles the work per level of
                // nesting); `let a, b = f()` gives no modeled values.
                vector<Z3_ast> vals;
                vector<StructVal> svals(d->inits.size());
                for (size_t i = 0; i < d->inits.size(); i++) {
                    auto init = d->inits[i];
                    bool defer_lit = d->defs.size() == d->inits.size() && d->defs[i] &&
                                     ((AsStructLit(init) && AsStructLit(init)->sinst) || Is<ArrayLit>(init));
                    vals.push_back(defer_lit ? nullptr : E(init));
                    if (!defer_lit && last_snode == init && last_sval.si) svals[i] = last_sval;
                }
                for (size_t i = 0; i < d->defs.size(); i++) {
                    auto v = d->defs[i];
                    if (!v) continue;
                    EraseVar(v);
                    auto init = d->inits.size() == d->defs.size() ? d->inits[i] : nullptr;
                    if (auto sl = AsStructLit(init); sl && sl->sinst) {
                        PopulateStructLit(v, sl);
                        if (auto si = SealedInvInst(v->type); si && cur && MayMutateSealed(si->st, cur->sf, sl))
                            VerifyStructInv(sl, si, v, "construct");
                        continue;
                    }
                    // Struct/array/slice variable copy (`var q = p` or inlined param binding): propagate fields & lengths.
                    if (d->inits.size() == 1) {
                        if (auto sid = init ? Is<Ident>(StripRef(init)) : nullptr; sid && sid->vdef) {
                            auto sv = Target(sid->vdef);
                            if (v->type && v->type->kind == TY_STRUCT) {
                                vector<pair<int, Z3_ast>> copied, cflens;
                                for (auto it = st.fields.lower_bound({ sv, 0 }); it != st.fields.end() && it->first.first == sv; ++it)
                                    copied.push_back({ it->first.second, it->second });
                                for (auto it = st.flens.lower_bound({ sv, 0 }); it != st.flens.end() && it->first.first == sv; ++it)
                                    cflens.push_back({ it->first.second, it->second });
                                for (auto &[fi, fv] : copied) st.fields[{ v, fi }] = fv;
                                for (auto &[fi, fl] : cflens) st.flens[{ v, fi }] = fl;
                                if (auto uit = st.u128s.find(sv); uit != st.u128s.end()) st.u128s[v] = uit->second;
                            } else if (v->type && (v->type->kind == TY_ARRAY || v->type->kind == TY_SLICE)) {
                                st.lens[v] = LenOf(sv);
                                if (auto ait = st.arrs.find(sv); ait != st.arrs.end()) st.arrs[v] = ait->second;
                            }
                        }
                    }
                    if (v->type && (v->type->kind == TY_ARRAY || v->type->kind == TY_SLICE) && !st.arrs.count(v)) {
                        TypeExpr *et = v->type->kind == TY_SLICE ? v->type->sub : (v->type->arr ? v->type->arr->sub : nullptr);
                        if (auto es = SortOf(et)) ArrayOf(v, es);
                    }
                    if (init && i < svals.size() && svals[i].si) BindStructVal(v, svals[i]);
                    if (auto strl = init ? Is<StrLit>(init) : nullptr) {
                        st.lens[v] = Z3_mk_int64(c, (int64_t)strl->val.size(), Z3_mk_bv_sort(c, 64));
                    }
                    auto val = init ? WidenTo(vals[i], init, v->type) : nullptr;
                    if (val) st.vals[v] = val;
                    if (auto si = SealedInvInst(v->type)) {
                        if (!init) {
                            // Uninitialized var zero-initializes: verify inside declaring/trusted mutator, never assume.
                            auto bv64 = Z3_mk_bv_sort(c, 64);
                            for (size_t fi = 0; fi < si->st->fields.size() && fi < si->ftypes.size(); fi++) {
                                auto &fld = si->st->fields[fi];
                                auto ft = si->ftypes[fi];
                                if (fld.ispad || !ft) continue;
                                if (ft->kind == TY_BOOL) st.fields[{ v, (int)fi }] = Z3_mk_false(c);
                                else if (IsIntT(ft)) st.fields[{ v, (int)fi }] = Z3_mk_int64(c, 0, Z3_mk_bv_sort(c, IntBits(ft->intstorage)));
                                else if (ft->kind == TY_SLICE || (ft->kind == TY_ARRAY && ft->arr->akind != A_FIXED))
                                    st.flens[{ v, (int)fi }] = Z3_mk_int64(c, 0, bv64);
                            }
                            if (cur && MayMutateSealed(si->st, cur->sf, d))
                                VerifyStructInv(d, si, v, "default init");
                        } else if (auto cc = Is<Call>(init); cc && cc->builtin < 0 &&
                                   cc->spec && cc->spec->sf && !cc->spec->sf->isextern) {
                            // Non-extern Goose function return: invariant proved in Pass 1 (if not in broken_sealed).
                            AssumeStructInv(si, v);
                        } else if (Is<StructUpdate>(init)) {
                            // StructUpdate's lowered StructLit was already verified during E(init).
                            AssumeStructInv(si, v);
                        }
                        // Note: Ident copies already propagated fields above (re-assuming would risk UNSAT on mutated local).
                    }
                    // an array literal's length & QF_ABV element model: [a, b] or [v; n]
                    auto al = init ? Is<ArrayLit>(init) : nullptr;
                    if (al && !al->capexpr) {
                        auto bv64 = Z3_mk_bv_sort(c, 64);
                        auto n64 = al->fillcount ? To64(E(al->fillcount), al->fillcount)
                                                 : Z3_mk_int64(c, (int64_t)al->elems.size(), bv64);
                        if (n64) st.lens[v] = n64;
                        auto et = v->type && v->type->kind == TY_ARRAY ? v->type->arr->sub : nullptr;
                        auto es = SortOf(et);
                        if (es) {
                            if (al->fillval) {
                                auto fv = WidenTo(E(al->fillval), al->fillval, et);
                                if (fv && Z3_get_sort(c, fv) == es)
                                    st.arrs[v] = Z3_mk_const_array(c, bv64, fv);
                            } else if (al->elems.size() <= 32) {
                                auto arr = Z3_mk_fresh_const(c, "arrinit", Z3_mk_array_sort(c, bv64, es));
                                auto ok = true;
                                for (size_t ei = 0; ei < al->elems.size(); ei++) {
                                    auto ev = WidenTo(E(al->elems[ei]), al->elems[ei], et);
                                    if (!ev || Z3_get_sort(c, ev) != es) { ok = false; break; }
                                    arr = Z3_mk_store(c, arr, Z3_mk_int64(c, (int64_t)ei, bv64), ev);
                                }
                                if (ok) st.arrs[v] = arr;
                                else Havoc(al);
                            } else {
                                Havoc(al);
                            }
                        } else {
                            Havoc(al);
                        }
                    } else if (al) {
                        Havoc(al);
                    } else if (lastlen && lastcall == init && init) {
                        st.lens[v] = lastlen;   // `let a = f(..)`: what f's ensures say of a's length
                    } else if (lastslicelen && lastslice == init && init) {
                        st.lens[v] = lastslicelen;   // `let sub = a[lo..hi]`: sub.len == hi - lo
                    }
                }
                return true;
            }
            case NK_Assign: {
                auto a = static_cast<Assign *>(n);
                bool defer_slit = a->op == T_ASSIGN && Is<Ident>(a->lval) && !a->pointee &&
                                  AsStructLit(a->rhs) && AsStructLit(a->rhs)->sinst;
                auto rhs = defer_slit ? nullptr : E(a->rhs);
                StructVal rhs_sv;
                if (!defer_slit && a->op == T_ASSIGN) {
                    if (auto rid = Is<Ident>(StripRef(a->rhs)); rid && rid->vdef && StructInstOf(rid->vdef->type))
                        CaptureStructVal(rid->vdef, rhs_sv);
                    else if (last_snode == a->rhs && last_sval.si)
                        rhs_sv = last_sval;
                }
                auto id = Is<Ident>(a->lval);
                if (a->op == T_DOTASSIGN && id && id->vdef) {
                    auto old_tgt = Target(id->vdef);
                    auto rid = Is<Ident>(StripRef(a->rhs));
                    auto new_tgt = rid && rid->vdef ? Target(rid->vdef) : nullptr;
                    for (auto it = st.alias.begin(); it != st.alias.end(); ) {
                        if (it->second == id->vdef) {
                            if (old_tgt && old_tgt != it->first && old_tgt != id->vdef) { it->second = old_tgt; ++it; }
                            else it = st.alias.erase(it);
                        } else ++it;
                    }
                    st.alias.erase(id->vdef);
                    EraseVar(id->vdef);
                    if (new_tgt && new_tgt != id->vdef) st.alias[id->vdef] = new_tgt;
                    return true;
                }
                auto v = RootVar(a->lval);
                if (!v) {
                    st.vals.clear();
                    st.fields.clear();
                    st.arrs.clear();
                    st.farrs.clear();
                    st.arr_hulls.clear();
                    st.u128s.clear();
                    return true;
                }
                opaque_havoc_vars.erase(Target(v));
                // xs[i] = ... or s.arr[i] = ...: the index is judged; an element write updates QF_ABV array model & leaves length alone.
                if (auto ix = Is<Index>(a->lval); ix && CanLenObj(ix->obj) && !a->pointee) {
                    auto idx64 = IndexCheck(ix);
                    auto es = SortOf(a->lval->exprtype);
                    Z3_ast val = nullptr;
                    if (es && idx64 && a->op == T_ASSIGN && rhs)
                        val = WidenTo(rhs, a->rhs, a->lval->exprtype);
                    if (auto id = Is<Ident>(ix->obj); id && id->vdef) {
                        auto tv = Target(id->vdef);
                        if (val && Z3_get_sort(c, val) == es)
                            st.arrs[tv] = Z3_mk_store(c, ArrayOf(tv, es), idx64, val);
                        else
                            st.arrs.erase(tv);
                        st.arr_hulls.erase({ tv, -1 });
                        EraseAliasingOthers(tv);
                        st.vals.erase(tv);
                    } else if (auto d = Is<Dot>(ix->obj); d && d->IsField()) {
                        if (auto sid = Is<Ident>(StripRef(d->obj)); sid && sid->vdef) {
                            auto tv = Target(sid->vdef);
                            auto key = pair<VarDef *, int> { tv, d->fieldidx };
                            auto new_arr = (val && Z3_get_sort(c, val) == es)
                                               ? Z3_mk_store(c, FieldArrayOf(tv, d->fieldidx, es), idx64, val)
                                               : nullptr;
                            EraseFieldArrAndHulls(tv, d->fieldidx, d->exprtype);
                            EraseAliasingOthers(tv);
                            if (new_arr) st.farrs[key] = new_arr;
                            else st.farrs.erase(key);
                        } else {
                            EraseAliasing(Target(v));
                        }
                    } else {
                        EraseAliasing(Target(v));
                    }
                    return true;
                }
                // s.f = ... (or s.f += ...): update field f on struct s and invalidate aliasing copies/vals/flens/farrs.
                if (auto dot = Is<Dot>(a->lval); dot && dot->IsField() && !a->pointee) {
                    if (auto sid = Is<Ident>(StripRef(dot->obj)); sid && sid->vdef) {
                        auto tv = Target(sid->vdef);
                        auto key = pair<VarDef *, int> { tv, dot->fieldidx };
                        Z3_ast val = nullptr;
                        if (a->op == T_ASSIGN) val = WidenTo(rhs, a->rhs, a->lval->exprtype);
                        else if (rhs) {
                            auto cur = FieldOf(tv, dot->fieldidx, a->lval->exprtype);
                            auto bo = BaseAssignOp(a->op);
                            if (cur && bo != T_EOF) {
                                if (IsBv(cur) && IsBv(rhs) && Width(rhs) < Width(cur))
                                    rhs = Widen(rhs, SourceUnsigned(a->rhs), Width(cur));
                                Overflow(bo, cur, rhs, a->lval->exprtype, a->nochk, a->line, false, a);
                                val = BinOp(bo, cur, rhs, Unsigned(a->lval));
                            }
                        }
                        st.flens.erase(key);
                        EraseFieldArrAndHulls(tv, dot->fieldidx, dot->exprtype);
                        st.u128s.erase(tv);
                        EraseAliasingOthers(tv);
                        if (val) st.fields[key] = val; else st.fields.erase(key);
                        return true;
                    }
                    // Compound element field store (e.g. `p[i].px = ...` on SoA/AoS slices):
                    // prove the index check and invalidate element arrays without wiping slice length.
                    if (auto ix = Is<Index>(dot->obj); ix && CanLenObj(ix->obj)) {
                        IndexCheck(ix);
                        auto tv = Target(v);
                        EraseAliasingOthers(tv);
                        st.arrs.erase(tv);
                        st.arr_hulls.erase({ tv, -1 });
                        for (auto it = st.farrs.begin(); it != st.farrs.end(); )
                            it = (it->first.first == tv) ? st.farrs.erase(it) : std::next(it);
                        for (auto it = st.arr_hulls.begin(); it != st.arr_hulls.end(); )
                            it = (it->first.first == tv) ? st.arr_hulls.erase(it) : std::next(it);
                        st.vals.erase(tv);
                        return true;
                    }
                }
                auto tv = Target(v);
                if (!id || a->pointee) { EraseAliasing(tv); return true; }
                if (!IsPlainScalarOwnedLocal(tv)) EraseAliasingOthers(tv);
                if (a->op == T_ASSIGN) {
                    if (auto sl = AsStructLit(a->rhs); sl && sl->sinst) {
                        EraseFieldsOf(tv);
                        PopulateStructLit(tv, sl);
                        if (auto si = SealedInvInst(tv->type); si && cur && MayMutateSealed(si->st, cur->sf, sl))
                            VerifyStructInv(sl, si, tv, "assign");
                        return true;
                    }
                }
                EraseFieldsOf(tv);
                if (a->op == T_ASSIGN && rhs_sv.si) BindStructVal(tv, rhs_sv);
                st.arrs.erase(tv);
                st.arr_hulls.erase({ tv, -1 });
                if (a->op == T_ASSIGN) st.lens.erase(tv);
                Z3_ast val = nullptr;
                if (a->op == T_ASSIGN) val = WidenTo(rhs, a->rhs, a->lval->exprtype);
                else if (rhs) {
                    auto cur = E(a->lval);
                    auto bo = BaseAssignOp(a->op);
                    if (cur && bo != T_EOF) {
                        if (IsBv(cur) && IsBv(rhs) && Width(rhs) < Width(cur))
                            rhs = Widen(rhs, SourceUnsigned(a->rhs), Width(cur));
                        Overflow(bo, cur, rhs, a->lval->exprtype, a->nochk, a->line, false, a);
                        val = BinOp(bo, cur, rhs, Unsigned(a->lval));
                    }
                }
                if (val) st.vals[tv] = val; else st.vals.erase(tv);
                return true;
            }
            case NK_IncDec: {
                auto d = static_cast<IncDec *>(n);
                auto v = RootVar(d->lval);
                if (auto ix = Is<Index>(d->lval); ix && CanLenObj(ix->obj)) {
                    IndexCheck(ix);
                    if (v) { auto tv = Target(v); EraseAliasingOthers(tv); st.arrs.erase(tv); st.arr_hulls.erase({ tv, -1 }); EraseFieldsOf(tv); }
                    else { st.arrs.clear(); st.farrs.clear(); st.arr_hulls.clear(); }
                    return true;
                }
                if (auto dot = Is<Dot>(d->lval); dot && dot->IsField()) {
                    if (auto ix = Is<Index>(dot->obj); ix && CanLenObj(ix->obj)) {
                        IndexCheck(ix);
                        if (v) { auto tv = Target(v); EraseAliasingOthers(tv); st.arrs.erase(tv); st.arr_hulls.erase({ tv, -1 }); EraseFieldsOf(tv); }
                        else { st.arrs.clear(); st.farrs.clear(); st.arr_hulls.clear(); }
                        return true;
                    }
                    if (auto sid = Is<Ident>(StripRef(dot->obj)); sid && sid->vdef) {
                        auto tv = Target(sid->vdef);
                        auto cur = FieldOf(tv, dot->fieldidx, d->lval->exprtype);
                        EraseFieldArrAndHulls(tv, dot->fieldidx, dot->exprtype);
                        st.u128s.erase(tv);
                        EraseAliasingOthers(tv);
                        if (cur && IsBv(cur)) {
                            auto one = Z3_mk_int64(c, 1, Z3_get_sort(c, cur));
                            Overflow(d->op == T_INC ? T_PLUS : T_MINUS, cur, one, d->lval->exprtype, d->nochk, d->line, false, d);
                            st.fields[{ tv, dot->fieldidx }] =
                                d->op == T_INC ? Z3_mk_bvadd(c, cur, one) : Z3_mk_bvsub(c, cur, one);
                        } else st.fields.erase({ tv, dot->fieldidx });
                        return true;
                    }
                }
                auto id_lval = Is<Ident>(d->lval);
                bool is_ref_inc = id_lval && id_lval->vdef && id_lval->vdef->type && id_lval->vdef->type->kind == TY_REF;
                auto cur = id_lval ? E(d->lval) : nullptr;
                if (v && cur && IsBv(cur)) {
                    auto tv = Target(v);
                    auto one = Z3_mk_int64(c, 1, Z3_get_sort(c, cur));
                    Overflow(d->op == T_INC ? T_PLUS : T_MINUS, cur, one, d->lval->exprtype, d->nochk, d->line, false, d);
                    if (is_ref_inc) EraseAliasing(tv);
                    else {
                        if (!IsPlainScalarOwnedLocal(tv)) EraseAliasingOthers(tv);
                        st.vals[tv] = d->op == T_INC ? Z3_mk_bvadd(c, cur, one) : Z3_mk_bvsub(c, cur, one);
                    }
                } else if (v) {
                    EraseAliasing(Target(v));
                } else {
                    st.vals.clear();
                    st.fields.clear();
                    st.arrs.clear();
                    st.farrs.clear();
                    st.arr_hulls.clear();
                    st.u128s.clear();
                }
                return true;
            }
            case NK_IfExpr: {
                auto ie = static_cast<IfExpr *>(n);
                auto goes = true;
                if (ie->lowered) MatchValue(ie->lowered, goes);
                else IfValue(ie, goes);
                return goes;
            }
            case NK_TryExpr: {
                auto te = static_cast<TryExpr *>(n);
                return te->lowered ? Exec(te->lowered) : true;
            }
            case NK_ConstIf: {
                auto ci = static_cast<ConstIf *>(n);
                return ci->lowered ? Exec(ci->lowered) : true;
            }
            case NK_StructUpdate: {
                auto su = static_cast<StructUpdate *>(n);
                return su->lowered ? Exec(su->lowered) : true;
            }
            case NK_IsExpr: {
                auto is = static_cast<IsExpr *>(n);
                auto goes = true;
                if (is->lowered) MatchValue(is->lowered, goes);
                return goes;
            }
            case NK_MatchExpr: {
                auto goes = true;
                MatchValue(static_cast<MatchExpr *>(n), goes);
                return goes;
            }
            case NK_Return: {
                auto ret = static_cast<Return *>(n);
                for (auto v : ret->vals) {
                    E(v);
                    VerifyReturnedSealed(v, "return");
                }
                CheckMutatorExitInvariants(ret);
                return false;
            }
            case NK_Break: {
                auto br = static_cast<Break *>(n);
                if (br->val) { Z3_ast bv = nullptr; Branch(br->val, bv); }
                return false;
            }
            case NK_Continue: return false;
            case NK_Call: {
                auto call = static_cast<Call *>(n);
                auto record_reachable_prune = [&](const char *rule, const char *msg) {
                    bool cleanly_unreach = (Query(Z3_mk_false(c), nullptr, nullptr, nullptr, false) == 0 &&
                                            ProvedWithoutUnprovedAsserts(Z3_mk_false(c)));
                    if (cleanly_unreach) return;
                    auto &al = call->Origin()->line;
                    st.pruned_by_abort = true;
                    st.prune_loc = { al.fileidx, al.line };
                    PushPcWithExplicitTaint(Z3_mk_false(c), true, st.prune_loc);
                    if (!dry && ActiveHasPostContract()) {
                        admitted_by_assert++;
                        vitems.push_back({ al.fileidx, al.line, al.col, rule, "error", msg });
                        NoteBadge(al.fileidx, al.line, "⚠ admitted", true);
                    }
                };
                if (call->builtin == B_ABORT || call->builtin == B_EXIT) {
                    if (!call->from_contract)
                        record_reachable_prune("goose/contract/admitted-by-abort",
                                               call->builtin == B_EXIT
                                                   ? "reachable exit() prunes branch in contracted function"
                                                   : "reachable abort() prunes branch in contracted function");
                    return false;
                }
                if (call->builtin == B_ASSERT && call->args.size() == 1) {
                    if (auto bl = Is<BoolLit>(call->args[0]); bl && !bl->val) {
                        record_reachable_prune("goose/contract/admitted-by-assert",
                                               "reachable assert(false) prunes branch in contracted function");
                        return false;
                    }
                    auto a = E(call->args[0]);
                    if (IsBool(a)) {
                        // Upstream `RequireAtEntry` lowers `sf->clause` to `Call(B_ASSERT)` with `call->req`.
                        // Only the function's OWN entry check (`!inl && !call->req->call.line`) is an assumed caller
                        // obligation; inlined call-site checks (`inl > 0 || call->req->call.line != 0`) must be proved!
                        if (call->req && !inl && !call->req->call.line) {
                            st.pc.push_back(a);
                            return true;
                        }
                        // Never elide an assert vacuously under an UNSAT path condition, nor transitively via unproved asserts.
                        bool proved_assert = IsNoBc(call, call->nobc);
                        if (!proved_assert && !dry &&
                            Query(a, nullptr, nullptr, nullptr, false) == 0 &&
                            Query(Z3_mk_false(c), nullptr, nullptr, nullptr, false) != 0) {
                            proved_assert = true;
                            if (ProvedWithoutUnprovedAsserts(a) && IsSideEffectFree(call->args[0])) {
                                MarkNoBc(call, call->nobc);
                                assertproved++;
                            }
                        } else if (!proved_assert && check_refute_user && call->req && !dry && cur && cur->sf &&
                                   !ast.StdlibFile(cur->sf->line.fileidx) && call->req->sf &&
                                   !ast.StdlibFile(call->req->sf->line.fileidx) &&
                                   Query(Z3_mk_not(c, a), nullptr, nullptr, nullptr, false) == 0 &&
                                   Query(Z3_mk_false(c), nullptr, nullptr, nullptr, false) != 0) {
                            auto &rl = call->req->call.line ? call->req->call : call->Origin()->line;
                            ReportCheckRefuteError(rl,
                                cat("requires clause for `", call->req->sf->qname, "` always violated by Z3"));
                        }
                        auto &al = call->Origin()->line;
                        PushPcWithAdmitPropagation(a, !proved_assert, al.fileidx, al.line);
                    }
                    return true;
                }
                E(n);
                return true;
            }
            case NK_InlineBlock: {
                auto ib = static_cast<InlineBlock *>(n);
                if (ib->spec && IsZ3Opaque(ib->spec)) {
                    E(n);
                    return true;
                }
                // An inlined call: its checks are judged on its body, where they stand; a
                // `return` there leaves only the copy, so afterwards the state is the one
                // before it with everything the copy writes unknown.
                auto saved = st;
                ActiveSpecGuard as_guard(active_specs, ib->spec);
                inl++;
                Exec(ib->body);
                bool child_uf = st.has_uf;
                inl--;
                st = saved;
                if (child_uf) st.has_uf = true;
                Havoc(n);
                // If an inlined declaring-file callee mutated a caller's sealed struct, re-grant its invariant.
                if (cur && cur->sf && HasSealedInvariants(ast)) {
                    for (auto p : cur->params) {
                        if (!p || !p->type) continue;
                        if (auto si = SealedInvInst(p->type); si && !MayMutateSealed(si->st, cur->sf))
                            AssumeStructInv(si, p);
                    }
                }
                return true;
            }
            case NK_EarlyBlock: {
                auto eb = static_cast<EarlyBlock *>(n);
                auto saved = st;
                Exec(eb->body);
                bool child_uf = st.has_uf;
                st = saved;
                if (child_uf) st.has_uf = true;
                Havoc(n);
                return true;
            }
            case NK_While: case NK_LoopExpr: case NK_ForLoop: return Loop(n);
            default:
                E(n);
                return true;
        }
    }

    // Quantifier-free element value hull inference for a single post-iteration value `sel` in clean COI-sliced
    // `st.pc` (excluding `st.unproved_assert_pc_ids`). Uses fresh non-incremental QF_BV/QF_AUFBV solvers with
    // bounded `rlimit` and model-guided binary search; fails closed on UNSAT/UNKNOWN.
    bool InferValHull(Z3_ast sel, TypeExpr *et, ArrayValHull &out) {
        if (!sel || !et || !IsIntT(et) || !IsBv(sel)) return false;
        int bits = IntBits(et->intstorage);
        if (bits < 8 || bits > 64 || (int)Width(sel) != bits) return false;
        bool uns = IsUnsigned(et->intstorage);
        auto es = Z3_get_sort(c, sel);

        // Sound COI slice of clean `st.pc` (dropping unrelated conjuncts from prior loops only weakens hypotheses)
        // plus sound Ackermannization of unconstrained `select(arr, idx)` subterms so `QF_BV` runs at full speed.
        auto collect_syms = [&](Z3_ast root, unordered_set<Z3_func_decl> &out_syms) {
            unordered_set<Z3_ast> vis;
            vector<Z3_ast> stk;
            if (root) stk.push_back(root);
            while (!stk.empty()) {
                auto a = stk.back(); stk.pop_back();
                if (!a || !vis.insert(a).second) continue;
                if (Z3_get_ast_kind(c, a) != Z3_APP_AST) continue;
                auto app = Z3_to_app(c, a);
                auto d = Z3_get_app_decl(c, app);
                if (Z3_get_decl_kind(c, d) == Z3_OP_UNINTERPRETED) out_syms.insert(d);
                unsigned na = Z3_get_app_num_args(c, app);
                for (unsigned ai = 0; ai < na; ai++) stk.push_back(Z3_get_app_arg(c, app, ai));
            }
        };
        unordered_set<Z3_func_decl> need_syms;
        collect_syms(sel, need_syms);
        vector<Z3_ast> clean_pc;
        vector<unordered_set<Z3_func_decl>> pc_syms;
        for (size_t i = 0; i < st.pc.size(); i++) {
            if (st.unproved_assert_pc_ids.count(i) || !st.pc[i]) continue;
            clean_pc.push_back(st.pc[i]);
            unordered_set<Z3_func_decl> ps;
            collect_syms(st.pc[i], ps);
            pc_syms.push_back(std::move(ps));
        }
        vector<bool> keep_pc(clean_pc.size(), false);
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t i = 0; i < clean_pc.size(); i++) {
                if (keep_pc[i]) continue;
                bool hit = false;
                for (auto d : pc_syms[i]) if (need_syms.count(d)) { hit = true; break; }
                if (hit) {
                    keep_pc[i] = true;
                    for (auto d : pc_syms[i]) need_syms.insert(d);
                    changed = true;
                }
            }
        }
        vector<Z3_ast> rel_pc;
        unordered_set<Z3_func_decl> rel_pc_syms;
        for (size_t i = 0; i < clean_pc.size(); i++) {
            if (!keep_pc[i]) continue;
            rel_pc.push_back(clean_pc[i]);
            for (auto d : pc_syms[i]) rel_pc_syms.insert(d);
        }
        // Sound over-approximation: replace each `select(A, idx)` in `sel` where `A` is an uninterpreted
        // array symbol absent from `rel_pc` with a fresh BV constant (identical ASTs map to the same constant).
        {
            vector<Z3_ast> from_a, to_a;
            unordered_set<Z3_ast> vis, seen_sel;
            vector<Z3_ast> stk = { sel };
            int tmp_id = 0;
            while (!stk.empty()) {
                auto a = stk.back(); stk.pop_back();
                if (!a || !vis.insert(a).second) continue;
                if (Z3_get_ast_kind(c, a) != Z3_APP_AST) continue;
                auto app = Z3_to_app(c, a);
                auto dk = Z3_get_decl_kind(c, Z3_get_app_decl(c, app));
                unsigned na = Z3_get_app_num_args(c, app);
                if (dk == Z3_OP_SELECT && na == 2 && IsBv(a)) {
                    auto arr_a = Z3_get_app_arg(c, app, 0);
                    if (Z3_get_ast_kind(c, arr_a) == Z3_APP_AST) {
                        auto ad = Z3_get_app_decl(c, Z3_to_app(c, arr_a));
                        if (Z3_get_decl_kind(c, ad) == Z3_OP_UNINTERPRETED && !rel_pc_syms.count(ad)) {
                            if (seen_sel.insert(a).second) {
                                from_a.push_back(a);
                                auto nm = cat("hull_el_", ++tmp_id);
                                to_a.push_back(Z3_mk_fresh_const(c, nm.c_str(), Z3_get_sort(c, a)));
                            }
                            continue;
                        }
                    }
                }
                for (unsigned ai = 0; ai < na; ai++) stk.push_back(Z3_get_app_arg(c, app, ai));
            }
            if (!from_a.empty())
                sel = Z3_substitute(c, sel, (unsigned)from_a.size(), from_a.data(), to_a.data());
        }
        // O(1) short-circuit: bare unconstrained symbol (e.g. `a[i] = b[i]`) spans the full integer range.
        if (Z3_get_ast_kind(c, sel) == Z3_APP_AST) {
            auto sapp = Z3_to_app(c, sel);
            auto sd = Z3_get_app_decl(c, sapp);
            if (Z3_get_app_num_args(c, sapp) == 0 && Z3_get_decl_kind(c, sd) == Z3_OP_UNINTERPRETED &&
                !rel_pc_syms.count(sd))
                return false;
        }
        auto has_arr_or_uf = [&](Z3_ast root) -> bool {
            unordered_set<Z3_ast> vis;
            vector<Z3_ast> stk;
            if (root) stk.push_back(root);
            while (!stk.empty()) {
                auto a = stk.back(); stk.pop_back();
                if (!a || !vis.insert(a).second) continue;
                if (Z3_get_sort_kind(c, Z3_get_sort(c, a)) == Z3_ARRAY_SORT) return true;
                if (Z3_get_ast_kind(c, a) != Z3_APP_AST) continue;
                auto app = Z3_to_app(c, a);
                auto dk = Z3_get_decl_kind(c, Z3_get_app_decl(c, app));
                unsigned na = Z3_get_app_num_args(c, app);
                if (dk == Z3_OP_SELECT || dk == Z3_OP_STORE || dk == Z3_OP_CONST_ARRAY) return true;
                if (dk == Z3_OP_UNINTERPRETED && na > 0) return true;
                for (unsigned ai = 0; ai < na; ai++) stk.push_back(Z3_get_app_arg(c, app, ai));
            }
            return false;
        };
        bool use_qfbv = !has_arr_or_uf(sel);
        for (auto pc_a : rel_pc) if (use_qfbv && has_arr_or_uf(pc_a)) use_qfbv = false;

        // Non-incremental fresh solver per check unlocks Z3's fast QF_BV SAT preprocessor (no push/pop overhead)
        // and prevents cumulative rlimit exhaustion across binary-search steps.
        unsigned eff_rl = rlimit ? rlimit : 1500000u;
        auto eval_u64 = [&](Z3_model mdl, uint64_t &uv) -> bool {
            Z3_ast mv = nullptr;
            if (!Z3_model_eval(c, mdl, sel, true, &mv) || !mv) return false;
            return Z3_get_numeral_uint64(c, mv, &uv);
        };
        auto to_s64 = [&](uint64_t uv) -> int64_t {
            if (bits < 64 && (uv & (1ull << (bits - 1)))) uv |= (~0ull << bits);
            return (int64_t)uv;
        };

        auto check_pred = [&](Z3_ast pred, uint64_t *sat_val) -> Z3_lbool {
            auto s = Z3_mk_solver_for_logic(c, use_qfbv ? qf_bv_sym : qf_aufbv_sym);
            Z3_solver_inc_ref(c, s);
            auto p = Z3_mk_params(c);
            Z3_params_inc_ref(c, p);
            Z3_params_set_uint(c, p, rlimit_sym, eff_rl);
            Z3_solver_set_params(c, s, p);
            Z3_params_dec_ref(c, p);
            for (auto pc_a : rel_pc) Z3_solver_assert(c, s, pc_a);
            if (pred) Z3_solver_assert(c, s, pred);
            auto r = Z3_solver_check(c, s);
            if (r == Z3_L_TRUE && sat_val) {
                auto mdl = Z3_solver_get_model(c, s);
                if (mdl) {
                    Z3_model_inc_ref(c, mdl);
                    bool ok = eval_u64(mdl, *sat_val);
                    Z3_model_dec_ref(c, mdl);
                    if (!ok) r = Z3_L_UNDEF;
                } else {
                    r = Z3_L_UNDEF;
                }
            }
            Z3_solver_dec_ref(c, s);
            return r;
        };

        // Fail-closed against unreachable/vacuous loop bodies: require at least one concrete SAT model.
        uint64_t mv0_u = 0;
        if (check_pred(nullptr, &mv0_u) != Z3_L_TRUE) return false;

        // Fast-path exact constant (e.g. `a[i] = 0` -> 1 check).
        {
            auto eq0 = Z3_mk_eq(c, sel, Z3_mk_unsigned_int64(c, mv0_u, es));
            if (check_pred(Z3_mk_not(c, eq0), nullptr) == Z3_L_FALSE) {
                out = ArrayValHull {};
                out.is_uns = uns;
                out.bits = bits;
                if (uns) { out.ulo = mv0_u; out.uhi = mv0_u; }
                else { out.lo = out.hi = to_s64(mv0_u); }
                return IsTightArrHull(out);
            }
        }

        // Scrape constant bounds from direct comparisons in clean `st.pc` (fast-path for `ensures`).
        vector<uint64_t> pc_u_cands;
        vector<int64_t> pc_s_cands;
        auto scrape_pc = [&](Z3_ast a) {
            if (!a || Z3_get_ast_kind(c, a) != Z3_APP_AST) return;
            auto app = Z3_to_app(c, a);
            auto dk = Z3_get_decl_kind(c, Z3_get_app_decl(c, app));
            if (Z3_get_app_num_args(c, app) != 2) return;
            if (dk != Z3_OP_SLEQ && dk != Z3_OP_SLT && dk != Z3_OP_SGEQ && dk != Z3_OP_SGT &&
                dk != Z3_OP_ULEQ && dk != Z3_OP_ULT && dk != Z3_OP_UGEQ && dk != Z3_OP_UGT)
                return;
            for (unsigned ai = 0; ai < 2; ai++) {
                auto arg = Z3_get_app_arg(c, app, ai);
                if (!IsBv(arg) || (int)Width(arg) != bits) continue;
                uint64_t kv = 0;
                if (!Z3_get_numeral_uint64(c, arg, &kv)) continue;
                if (uns) {
                    pc_u_cands.push_back(kv);
                    if (kv > 0) pc_u_cands.push_back(kv - 1);
                } else {
                    int64_t sv = to_s64(kv);
                    pc_s_cands.push_back(sv);
                    if (sv > (bits == 64 ? INT64_MIN : -(1ll << (bits - 1)))) pc_s_cands.push_back(sv - 1);
                    if (sv < (bits == 64 ? INT64_MAX : ((1ll << (bits - 1)) - 1ll))) pc_s_cands.push_back(sv + 1);
                }
            }
        };
        for (auto pc_a : rel_pc) scrape_pc(pc_a);

        out = ArrayValHull {};
        out.is_uns = uns;
        out.bits = bits;

        if (uns) {
            uint64_t umax = bits == 64 ? UINT64_MAX : ((1ull << bits) - 1ull);
            static const uint64_t u_anchors[] = { 1, 15, 255, 4095, 65535, 0xFFFFFFFFull };
            for (auto k : u_anchors) if (k <= umax) pc_u_cands.push_back(k);
            sort(pc_u_cands.begin(), pc_u_cands.end());
            pc_u_cands.erase(unique(pc_u_cands.begin(), pc_u_cands.end()), pc_u_cands.end());

            uint64_t hi_lo = mv0_u, hi_hi = umax;
            uint64_t sv = 0;
            // Quick reachability check at umax.
            if (mv0_u < umax && check_pred(Z3_mk_eq(c, sel, Z3_mk_unsigned_int64(c, umax, es)), nullptr) == Z3_L_TRUE) {
                hi_lo = hi_hi = umax;
            } else if (mv0_u < umax) {
                for (auto k : pc_u_cands) {
                    if (k < hi_lo || k >= hi_hi) continue;
                    auto r = check_pred(Z3_mk_bvugt(c, sel, Z3_mk_unsigned_int64(c, k, es)), &sv);
                    if (r == Z3_L_FALSE) { hi_hi = k; break; }
                    if (r == Z3_L_TRUE && sv > hi_lo) hi_lo = sv;
                    if (r == Z3_L_UNDEF) break;
                }
                for (int step = 0; step < 16 && hi_lo < hi_hi; step++) {
                    uint64_t mid = hi_lo + (hi_hi - hi_lo) / 2;
                    auto r = check_pred(Z3_mk_bvugt(c, sel, Z3_mk_unsigned_int64(c, mid, es)), &sv);
                    if (r == Z3_L_FALSE) hi_hi = mid;
                    else if (r == Z3_L_TRUE) hi_lo = max(mid + 1, sv);
                    else break;
                }
            }
            uint64_t lo_lo = 0, lo_hi = mv0_u;
            if (mv0_u > 0 && check_pred(Z3_mk_eq(c, sel, Z3_mk_unsigned_int64(c, 0, es)), nullptr) == Z3_L_TRUE) {
                lo_lo = lo_hi = 0;
            } else if (mv0_u > 0) {
                for (size_t ci = pc_u_cands.size(); ci-- > 0;) {
                    uint64_t k = pc_u_cands[ci];
                    if (k <= lo_lo || k > lo_hi) continue;
                    auto r = check_pred(Z3_mk_bvult(c, sel, Z3_mk_unsigned_int64(c, k, es)), &sv);
                    if (r == Z3_L_FALSE) { lo_lo = k; break; }
                    if (r == Z3_L_TRUE && sv < lo_hi) lo_hi = sv;
                    if (r == Z3_L_UNDEF) break;
                }
                for (int step = 0; step < 16 && lo_lo < lo_hi; step++) {
                    uint64_t diff = lo_hi - lo_lo;
                    uint64_t mid = lo_lo + diff / 2 + (diff & 1);
                    auto r = check_pred(Z3_mk_bvult(c, sel, Z3_mk_unsigned_int64(c, mid, es)), &sv);
                    if (r == Z3_L_FALSE) lo_lo = mid;
                    else if (r == Z3_L_TRUE) lo_hi = min(mid - 1, sv);
                    else break;
                }
            }
            out.ulo = lo_lo;
            out.uhi = hi_hi;
        } else {
            int64_t smin = bits == 64 ? INT64_MIN : -(1ll << (bits - 1));
            int64_t smax = bits == 64 ? INT64_MAX : ((1ll << (bits - 1)) - 1ll);
            int64_t mv0 = to_s64(mv0_u);
            uint64_t svu = 0;

            static const int64_t s_anchors[] = { -65536, -4096, -256, 0, 255, 4095, 65535 };
            for (auto k : s_anchors) if (k >= smin && k <= smax) pc_s_cands.push_back(k);
            sort(pc_s_cands.begin(), pc_s_cands.end());
            pc_s_cands.erase(unique(pc_s_cands.begin(), pc_s_cands.end()), pc_s_cands.end());

            int64_t hi_lo = mv0, hi_hi = smax;
            if (mv0 < smax && check_pred(Z3_mk_eq(c, sel, Z3_mk_int64(c, smax, es)), nullptr) == Z3_L_TRUE) {
                hi_lo = hi_hi = smax;
            } else if (mv0 < smax) {
                for (auto k : pc_s_cands) {
                    if (k < hi_lo || k >= hi_hi) continue;
                    auto r = check_pred(Z3_mk_bvsgt(c, sel, Z3_mk_int64(c, k, es)), &svu);
                    if (r == Z3_L_FALSE) { hi_hi = k; break; }
                    if (r == Z3_L_TRUE) { int64_t sv = to_s64(svu); if (sv > hi_lo) hi_lo = sv; }
                    if (r == Z3_L_UNDEF) break;
                }
                for (int step = 0; step < 16 && hi_lo < hi_hi; step++) {
                    uint64_t diff = (uint64_t)hi_hi - (uint64_t)hi_lo;
                    int64_t mid = (int64_t)((uint64_t)hi_lo + diff / 2);
                    auto r = check_pred(Z3_mk_bvsgt(c, sel, Z3_mk_int64(c, mid, es)), &svu);
                    if (r == Z3_L_FALSE) hi_hi = mid;
                    else if (r == Z3_L_TRUE) { int64_t sv = to_s64(svu); hi_lo = max(mid + 1, sv); }
                    else break;
                }
            }

            int64_t lo_lo = smin, lo_hi = mv0;
            if (mv0 > smin && check_pred(Z3_mk_eq(c, sel, Z3_mk_int64(c, smin, es)), nullptr) == Z3_L_TRUE) {
                lo_lo = lo_hi = smin;
            } else if (mv0 > smin) {
                for (size_t ci = pc_s_cands.size(); ci-- > 0;) {
                    int64_t k = pc_s_cands[ci];
                    if (k <= lo_lo || k > lo_hi) continue;
                    auto r = check_pred(Z3_mk_bvslt(c, sel, Z3_mk_int64(c, k, es)), &svu);
                    if (r == Z3_L_FALSE) { lo_lo = k; break; }
                    if (r == Z3_L_TRUE) { int64_t sv = to_s64(svu); if (sv < lo_hi) lo_hi = sv; }
                    if (r == Z3_L_UNDEF) break;
                }
                for (int step = 0; step < 16 && lo_lo < lo_hi; step++) {
                    uint64_t diff = (uint64_t)lo_hi - (uint64_t)lo_lo;
                    int64_t mid = (int64_t)((uint64_t)lo_lo + diff / 2 + (diff & 1));
                    auto r = check_pred(Z3_mk_bvslt(c, sel, Z3_mk_int64(c, mid, es)), &svu);
                    if (r == Z3_L_FALSE) lo_lo = mid;
                    else if (r == Z3_L_TRUE) { int64_t sv = to_s64(svu); lo_hi = min(mid - 1, sv); }
                    else break;
                }
            }
            out.lo = lo_lo;
            out.hi = hi_hi;
        }

        return IsTightArrHull(out);
    }

    // Fail-closed post-loop quantifier-free ArrayValHull extraction for full `0..len` loops.
    void InferForLoopArrHulls(const State &pre_loop, ForLoop *f, Block *loopbody,
                              Z3_ast lo, Z3_ast hi, Z3_ast counter,
                              vector<pair<pair<VarDef *, int>, ArrayValHull>> &post_hulls) {
        if (!f || !f->vdef || !loopbody || (f->iterkind != IK_RANGE && f->iterkind != IK_COUNT)) return;
        if (!IsBv(lo) || !IsBv(hi) || Width(lo) != Width(hi) || !IsBv(counter) || Width(counter) != Width(lo)) return;
        if (f->suspends || HasLoopBreak(loopbody) || HasNode<Continue>(loopbody) ||
            HasNode<Defer>(loopbody) || HasNode<Yield>(loopbody)) return;

        struct HullCand {
            VarDef *tv = nullptr;
            int fidx = -1;
            Node *arr_obj = nullptr;
            TypeExpr *et = nullptr;
        };
        vector<HullCand> cands;
        vector<VarDef *> other_muts;
        bool opaque_mut = false;
        bool counter_mut = false;

        auto extract_elem_type = [](Node *obj, TypeExpr *lval_t) -> TypeExpr * {
            TypeExpr *et = nullptr;
            if (auto ot = obj ? obj->exprtype : nullptr) {
                if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                if (ot && ot->kind == TY_SLICE) et = ot->sub;
                else if (ot && ot->kind == TY_ARRAY && ot->arr) et = ot->arr->sub;
            }
            return et ? et : lval_t;
        };

        function<void(Node *)> scan = [&](Node *x) {
            if (!x || opaque_mut || counter_mut) return;
            if (auto a = Is<Assign>(x)) {
                if (a->op == T_DOTASSIGN) {
                    if (auto id = Is<Ident>(a->lval); id && id->vdef) {
                        if (Target(id->vdef) == f->vdef) { counter_mut = true; return; }
                        other_muts.push_back(Target(id->vdef));
                    } else opaque_mut = true;
                    if (auto rv = RootVar(StripRef(a->rhs))) other_muts.push_back(Target(rv));
                } else if (auto ix = Is<Index>(a->lval); ix && a->op == T_ASSIGN && !a->pointee && CanLenObj(ix->obj)) {
                    auto idx_id = Is<Ident>(ix->idx);
                    if (idx_id && idx_id->vdef && Target(idx_id->vdef) == f->vdef) {
                        VarDef *tv = nullptr;
                        int fidx = -1;
                        if (auto id = Is<Ident>(ix->obj); id && id->vdef) {
                            tv = Target(id->vdef); fidx = -1;
                        } else if (auto d = Is<Dot>(ix->obj); d && d->IsField()) {
                            if (auto sid = Is<Ident>(StripRef(d->obj)); sid && sid->vdef) {
                                tv = Target(sid->vdef); fidx = d->fieldidx;
                            }
                        }
                        auto et = extract_elem_type(ix->obj, a->lval->exprtype);
                        if (tv && et && IsIntT(et)) {
                            bool dup = false;
                            for (auto &ec : cands)
                                if (ec.tv == tv && ec.fidx == fidx) { dup = true; break; }
                            if (!dup) cands.push_back({ tv, fidx, ix->obj, et });
                        } else {
                            if (auto rv = RootVar(a->lval)) other_muts.push_back(Target(rv));
                            else opaque_mut = true;
                        }
                    } else {
                        if (auto rv = RootVar(a->lval)) other_muts.push_back(Target(rv));
                        else opaque_mut = true;
                    }
                } else {
                    if (auto rv = RootVar(a->lval)) {
                        if (Target(rv) == f->vdef) { counter_mut = true; return; }
                        other_muts.push_back(Target(rv));
                    } else opaque_mut = true;
                }
            } else if (auto id = Is<IncDec>(x)) {
                if (auto rv = RootVar(id->lval)) {
                    if (Target(rv) == f->vdef) { counter_mut = true; return; }
                    other_muts.push_back(Target(rv));
                } else opaque_mut = true;
            } else if (auto cl = Is<Call>(x)) {
                auto b = cl->builtin;
                if (b == B_ASSERT || b == B_LEN || b == B_CAP ||
                    b == B_LIKELY || b == B_UNLIKELY || b == B_SELECT ||
                    b == B_CT_MASK || b == B_CT_SELECT ||
                    b == B_CPU_PAUSE || b == B_PREFETCH_READ || b == B_PREFETCH_WRITE) {
                    // Read-only builtin.
                } else if (b == B_PUSH || b == B_POP || b == B_POP_N || b == B_CLEAR ||
                           b == B_RESIZE || b == B_SECURE_ZERO) {
                    auto dot = Is<Dot>(cl->callee);
                    auto recv = dot ? dot->obj : cl->args.empty() ? nullptr : cl->args[0];
                    if (auto rv = recv ? RootVar(StripRef(recv)) : nullptr) other_muts.push_back(Target(rv));
                    else opaque_mut = true;
                } else if (pure && b < 0 && cl->spec && pure->IsPure(cl->spec)) {
                    // Pure call has no tracked side effects.
                } else {
                    Site site;
                    if (b < 0 && cl->spec && cl->spec->sf && !cl->spec->sf->isextern &&
                        !cl->spec->opaque && !(cl->spec->effects & E_EXTERN) &&
                        SiteOf(cl, site) && site.ef) {
                        auto &ef = *site.ef;
                        if (ef.opaque || ef.intopaque) {
                            opaque_mut = true;
                        } else {
                            for (auto v : ef.vars) if (v) other_muts.push_back(Target(v));
                            for (auto v : ef.intvars) if (v) other_muts.push_back(Target(v));
                            for (auto j : ef.params) {
                                if (j >= 0 && (size_t)j < site.an.size()) {
                                    if (auto rv = RootVar(site.an[j])) other_muts.push_back(Target(rv));
                                    else opaque_mut = true;
                                } else opaque_mut = true;
                            }
                            for (auto j : ef.intparams) {
                                if (j >= 0 && (size_t)j < site.an.size()) {
                                    if (auto rv = RootVar(site.an[j])) other_muts.push_back(Target(rv));
                                    else opaque_mut = true;
                                } else opaque_mut = true;
                            }
                            for (size_t j = 0; j < site.an.size() && j < cl->spec->argtypes.size(); j++) {
                                auto pt = cl->spec->argtypes[j];
                                if (!pt || pt->cq || ParamUnwrittenByClass(cl->spec, j)) continue;
                                if (ContainsRefOrSlice(pt)) {
                                    if (auto rv = RootVar(site.an[j])) other_muts.push_back(Target(rv));
                                    else opaque_mut = true;
                                }
                            }
                        }
                    } else {
                        opaque_mut = true;
                    }
                }
            }
            x->Children(scan);
        };
        scan(loopbody);
        if (opaque_mut || counter_mut || cands.empty()) return;

        // Filter out candidates touched by any other mutation or aliasing another candidate (blocks shifted-slice clobber).
        vector<HullCand> safe_cands;
        for (size_t ci = 0; ci < cands.size(); ci++) {
            auto &cc = cands[ci];
            bool bad = false;
            for (auto mv : other_muts) {
                // A non-global, non-param, non-ref, non-address-taken scalar local (including one from an inlined
                // helper whose `ownerspec != cur`) owns its own stack slot and cannot alias any non-byteview target.
                bool plain_scalar_local = mv && mv != cc.tv && !mv->isparam && !mv->isglobal && !mv->captured &&
                                          !mv->addrtaken && !cc.tv->ref.byteview && !cc.tv->contentbyteview &&
                                          mv->type && (mv->type->kind == TY_INT || mv->type->kind == TY_BOOL || mv->type->kind == TY_FLT);
                if (!plain_scalar_local && MayAlias(cc.tv, mv)) { bad = true; break; }
            }
            for (size_t cj = 0; !bad && cj < cands.size(); cj++)
                if (cj != ci && MayAlias(cc.tv, cands[cj].tv)) bad = true;
            if (!bad) safe_cands.push_back(cc);
        }
        if (safe_cands.empty()) return;

        // Prove `lo == 0` and `hi == pre_len` on `pre_loop` (without unproved asserts).
        State post_body_st = std::move(st);
        st = pre_loop;
        auto is_zero_lo = [&]() -> bool {
            uint64_t uv = 0;
            if (Z3_get_numeral_uint64(c, lo, &uv)) return uv == 0;
            auto eq0 = Z3_mk_eq(c, lo, Z3_mk_int64(c, 0, Z3_get_sort(c, lo)));
            return Query(eq0, nullptr) == 0 && ProvedWithoutUnprovedAsserts(eq0);
        };
        if (!is_zero_lo()) {
            st = std::move(post_body_st);
            return;
        }
        bool cnt_uns = IsIntT(f->vdef->type) && IsUnsigned(f->vdef->type->intstorage);
        Z3_ast hi64 = hi;
        if (Width(hi64) < 64)
            hi64 = cnt_uns ? Z3_mk_zero_ext(c, 64 - Width(hi64), hi64)
                           : Z3_mk_sign_ext(c, 64 - Width(hi64), hi64);
        vector<HullCand> full_cands;
        if (hi64 && IsBv(hi64) && Width(hi64) == 64) {
            for (auto &cc : safe_cands) {
                Z3_ast pre_len = LenOfExpr(cc.arr_obj);
                if (!pre_len || !IsBv(pre_len) || Width(pre_len) != 64) continue;
                uint64_t hu = 0, lu = 0;
                bool full = false;
                if (Z3_get_numeral_uint64(c, hi64, &hu) && Z3_get_numeral_uint64(c, pre_len, &lu)) {
                    full = (hu == lu);
                } else {
                    auto eq = Z3_mk_eq(c, hi64, pre_len);
                    full = Query(eq, nullptr) == 0 && ProvedWithoutUnprovedAsserts(eq);
                }
                if (full) full_cands.push_back(cc);
            }
        }
        st = std::move(post_body_st);
        if (full_cands.empty()) return;

        Z3_ast idx64 = counter;
        if (Width(idx64) < 64) {
            bool u = IsIntT(f->vdef->type) && IsUnsigned(f->vdef->type->intstorage);
            idx64 = u ? Z3_mk_zero_ext(c, 64 - Width(idx64), idx64)
                      : Z3_mk_sign_ext(c, 64 - Width(idx64), idx64);
        }
        if (Width(idx64) != 64) return;

        for (auto &cc : full_cands) {
            Z3_ast post_arr = nullptr;
            if (cc.fidx < 0) {
                auto it = st.arrs.find(cc.tv);
                if (it != st.arrs.end()) post_arr = it->second;
            } else {
                auto it = st.farrs.find({ cc.tv, cc.fidx });
                if (it != st.farrs.end()) post_arr = it->second;
            }
            if (!post_arr) continue;
            auto sel = Z3_simplify(c, Z3_mk_select(c, post_arr, idx64));
            ArrayValHull h;
            if (InferValHull(sel, cc.et, h))
                post_hulls.push_back({ { cc.tv, cc.fidx }, h });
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
            arrlen = LenOfExpr(f->iter);
        }
        // The invariants: the checks the parser put first in the body.
        Block *loopbody = w ? w->body : f ? f->body : static_cast<LoopExpr *>(n)->body;
        // Phase 29A: Z3 Spacer CHC fallback for non-k-inductive scalar loops (e.g. `y += x; x += 1`).
        auto try_loop_spacer = [&](const State &pre_st, const vector<IfExpr *> &invs,
                                   const vector<int> &entry, vector<int> &kept) {
            if (!w && !(f && (f->iterkind == IK_RANGE || f->iterkind == IK_COUNT))) return;
            // Collect scalar int/bool vars touched by cond, body, or invariants; reject unsupported ops.
            vector<VarDef *> svars;
            set<VarDef *> smap;
            bool ok = true;
            auto add_var = [&](VarDef *v) {
                if (!v || !v->type) { ok = false; return; }
                auto vt = v->type;
                if (vt->kind != TY_BOOL && !IsIntT(vt)) { ok = false; return; }
                if (smap.insert(v).second) svars.push_back(v);
            };
            if (f && f->vdef) add_var(f->vdef);
            function<void(Node *)> scan = [&](Node *x) {
                if (!ok || !x) return;
                switch (x->nkind) {
                    case NK_Block: {
                        auto b = static_cast<Block *>(x);
                        for (auto s : b->stmts) {
                            if (auto ie = Is<IfExpr>(s); ie && ie->contract == 3) continue;
                            scan(s);
                        }
                        if (b->tail) scan(b->tail);
                        return;
                    }
                    case NK_Ident: {
                        auto id = static_cast<Ident *>(x);
                        if (!id->vdef) { ok = false; return; }
                        add_var(Target(id->vdef));
                        return;
                    }
                    case NK_IntLit: case NK_BoolLit: return;
                    case NK_Unary: {
                        auto u = static_cast<Unary *>(x);
                        if (u->op != T_NOT && u->op != T_MINUS && u->op != T_PLUS) { ok = false; return; }
                        scan(u->child);
                        return;
                    }
                    case NK_Binary: {
                        auto b = static_cast<Binary *>(x);
                        switch (b->op) {
                            case T_PLUS: case T_MINUS: case T_MUL:
                            case T_EQ: case T_NEQ: case T_LT: case T_LTEQ: case T_GT: case T_GTEQ:
                            case T_ANDAND: case T_OROR:
                                scan(b->left); scan(b->right); return;
                            default: ok = false; return;
                        }
                    }
                    case NK_Assign: {
                        auto a = static_cast<Assign *>(x);
                        if (a->pointee) { ok = false; return; }
                        auto lid = Is<Ident>(a->lval);
                        if (!lid || !lid->vdef) { ok = false; return; }
                        if (a->op != T_ASSIGN && a->op != T_PLUSEQ && a->op != T_MINUSEQ) { ok = false; return; }
                        add_var(Target(lid->vdef));
                        scan(a->rhs);
                        return;
                    }
                    case NK_IncDec: {
                        auto d = static_cast<IncDec *>(x);
                        auto lid = Is<Ident>(d->lval);
                        if (!lid || !lid->vdef) { ok = false; return; }
                        add_var(Target(lid->vdef));
                        return;
                    }
                    case NK_VarDecl: {
                        auto d = static_cast<VarDecl *>(x);
                        if (!d->lowered_stmts.empty()) {
                            for (auto s : d->lowered_stmts) scan(s);
                            return;
                        }
                        if (d->byref || d->defs.size() != 1 || d->inits.size() != 1) { ok = false; return; }
                        add_var(d->defs[0]);
                        scan(d->inits[0]);
                        return;
                    }
                    case NK_IfExpr: {
                        auto ie = static_cast<IfExpr *>(x);
                        if (ie->lowered) { ok = false; return; }
                        scan(ie->cond);
                        scan(ie->thenb);
                        if (ie->elseb) scan(ie->elseb);
                        return;
                    }
                    default: ok = false; return;
                }
            };
            if (w) scan(w->cond);
            if (f && f->iterkind == IK_RANGE) {
                if (auto r = Is<RangeExpr>(f->iter)) { scan(r->lo); scan(r->hi); } else ok = false;
            } else if (f && f->iterkind == IK_COUNT) {
                scan(f->iter);
            }
            scan(loopbody);
            if (!ok || svars.empty() || svars.size() > 16) return;

            // Extract proved pre-loop scalar facts from main context `c` BEFORE creating isolated Spacer context `sc`.
            struct PreFact {
                bool has_bool = false, bval = false;
                bool has_int = false, is_uns = false;
                int64_t ival = 0; uint64_t uval = 0;
                bool ge_zero = false;
                bool has_hi = false; int64_t hi_lim = 0;
            };
            vector<PreFact> pfacts(svars.size());
            vector<pair<size_t, size_t>> eq_pairs;
            {
                auto saved_st = st;
                st = pre_st;
                if (f && f->vdef && lo) st.vals[f->vdef] = lo;
                vector<Z3_ast> bv_pre(svars.size(), nullptr);
                int64_t hi_probes[4] = { 10000ll, 1000000ll, 1000000000ll, 1ll << 40 };
                for (size_t i = 0; i < svars.size(); i++) {
                    auto it = st.vals.find(svars[i]);
                    auto bv = it != st.vals.end() ? it->second : ValOf(svars[i]);
                    bv_pre[i] = bv;
                    if (!bv) continue;
                    if (svars[i]->type->kind == TY_BOOL && IsBool(bv)) {
                        auto lval = Z3_get_bool_value(c, bv);
                        if (lval == Z3_L_TRUE) { pfacts[i].has_bool = true; pfacts[i].bval = true; }
                        else if (lval == Z3_L_FALSE) { pfacts[i].has_bool = true; pfacts[i].bval = false; }
                    } else if (IsIntT(svars[i]->type) && IsBv(bv)) {
                        bool uns = IsUnsigned(svars[i]->type->intstorage);
                        int64_t iv = 0; uint64_t uv = 0;
                        if (!uns && Z3_get_numeral_int64(c, bv, &iv)) {
                            unsigned bw = Width(bv);
                            if (bw < 64 && (iv & (1ll << (bw - 1)))) iv |= -(1ll << bw);
                            pfacts[i].has_int = true; pfacts[i].is_uns = false; pfacts[i].ival = iv;
                        } else if (uns && Z3_get_numeral_uint64(c, bv, &uv)) {
                            pfacts[i].has_int = true; pfacts[i].is_uns = true; pfacts[i].uval = uv;
                        } else {
                            auto ge0 = Z3_mk_bvsge(c, bv, Z3_mk_int64(c, 0, Z3_get_sort(c, bv)));
                            if (!uns && Query(ge0, nullptr) == 0 && ProvedWithoutUnprovedAsserts(ge0))
                                pfacts[i].ge_zero = true;
                            for (auto lim : hi_probes) {
                                if (Width(bv) < 64 && lim >= (1ll << (Width(bv) - 1))) continue;
                                auto lbv = Z3_mk_int64(c, lim, Z3_get_sort(c, bv));
                                auto cmp = uns ? Z3_mk_bvule(c, bv, lbv) : Z3_mk_bvsle(c, bv, lbv);
                                if (Query(cmp, nullptr) == 0 && ProvedWithoutUnprovedAsserts(cmp)) {
                                    pfacts[i].has_hi = true; pfacts[i].hi_lim = lim;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (svars.size() <= 8) {
                    for (size_t i = 0; i < svars.size(); i++) {
                        if (!IsBv(bv_pre[i])) continue;
                        for (size_t j = i + 1; j < svars.size(); j++) {
                            if (!IsBv(bv_pre[j]) || Width(bv_pre[i]) != Width(bv_pre[j])) continue;
                            if (IsUnsigned(svars[i]->type->intstorage) != IsUnsigned(svars[j]->type->intstorage)) continue;
                            auto eqf = Z3_mk_eq(c, bv_pre[i], bv_pre[j]);
                            if (Query(eqf, nullptr) == 0 && ProvedWithoutUnprovedAsserts(eqf))
                                eq_pairs.push_back({ i, j });
                        }
                    }
                }
                st = saved_st;
            }

            // Use an isolated Z3_context `sc` with deterministic rlimit (no wall-clock timeout).
            auto scfg = Z3_mk_config();
            unsigned eff_rl = rlimit ? rlimit : 2000000u;
            Z3_set_param_value(scfg, "rlimit", to_string(eff_rl).c_str());
            auto sc = Z3_mk_context(scfg);
            Z3_del_config(scfg);
            Z3_set_error_handler(sc, [](Z3_context, Z3_error_code) {});

            auto int_s = Z3_mk_int_sort(sc);
            auto bool_s = Z3_mk_bool_sort(sc);
            vector<Z3_sort> sorts;
            vector<Z3_ast> cur_v(svars.size()), nxt_v(svars.size());
            vector<Z3_app> cur_apps(svars.size()), all_apps;
            map<VarDef *, size_t> vidx;
            for (size_t i = 0; i < svars.size(); i++) {
                vidx[svars[i]] = i;
                auto srt = svars[i]->type->kind == TY_BOOL ? bool_s : int_s;
                sorts.push_back(srt);
                auto nm0 = cat("sp_", i);
                auto nm1 = cat("spn_", i);
                cur_v[i] = Z3_mk_const(sc, Z3_mk_string_symbol(sc, nm0.c_str()), srt);
                nxt_v[i] = Z3_mk_const(sc, Z3_mk_string_symbol(sc, nm1.c_str()), srt);
                cur_apps[i] = Z3_to_app(sc, cur_v[i]);
                all_apps.push_back(cur_apps[i]);
                all_apps.push_back(Z3_to_app(sc, nxt_v[i]));
            }

            vector<Z3_ast> ovf_disj;
            auto add_ovf_check = [&](Z3_ast val, TypeExpr *vt, Z3_ast guard) {
                if (!val || !IsIntT(vt)) return;
                int bits = IntBits(vt->intstorage);
                bool uns = IsUnsigned(vt->intstorage);
                Z3_ast lo_bad, hi_bad;
                if (uns) {
                    lo_bad = Z3_mk_lt(sc, val, Z3_mk_int64(sc, 0, int_s));
                    hi_bad = bits < 64 ? Z3_mk_gt(sc, val, Z3_mk_unsigned_int64(sc, (1ull << bits) - 1, int_s))
                                       : Z3_mk_gt(sc, val, Z3_mk_numeral(sc, "18446744073709551615", int_s));
                } else if (bits < 64) {
                    lo_bad = Z3_mk_lt(sc, val, Z3_mk_int64(sc, -(1ll << (bits - 1)), int_s));
                    hi_bad = Z3_mk_gt(sc, val, Z3_mk_int64(sc, (1ll << (bits - 1)) - 1, int_s));
                } else {
                    lo_bad = Z3_mk_lt(sc, val, Z3_mk_numeral(sc, "-9223372036854775808", int_s));
                    hi_bad = Z3_mk_gt(sc, val, Z3_mk_numeral(sc, "9223372036854775807", int_s));
                }
                Z3_ast bad2[2] = { lo_bad, hi_bad };
                Z3_ast bad = Z3_mk_or(sc, 2, bad2);
                if (guard) { Z3_ast ga[2] = { guard, bad }; bad = Z3_mk_and(sc, 2, ga); }
                ovf_disj.push_back(bad);
            };

            // Reject `for i in lo..hi` when `lo` or `hi` references any variable modified in the body.
            if (f && f->vdef) {
                set<VarDef *> body_assigned;
                function<void(Node *)> find_ass = [&](Node *x) {
                    if (!x) return;
                    if (auto a = Is<Assign>(x)) {
                        if (auto id = Is<Ident>(a->lval); id && id->vdef) body_assigned.insert(Target(id->vdef));
                    } else if (auto d = Is<IncDec>(x)) {
                        if (auto id = Is<Ident>(d->lval); id && id->vdef) body_assigned.insert(Target(id->vdef));
                    }
                    x->Children(find_ass);
                };
                find_ass(loopbody);
                bool bound_mut = false;
                function<void(Node *)> chk_mut = [&](Node *x) {
                    if (!x || bound_mut) return;
                    if (auto id = Is<Ident>(x); id && id->vdef && body_assigned.count(Target(id->vdef))) {
                        bound_mut = true; return;
                    }
                    x->Children(chk_mut);
                };
                if (f->iterkind == IK_RANGE) {
                    auto rng = static_cast<RangeExpr *>(f->iter);
                    chk_mut(rng->lo); chk_mut(rng->hi);
                } else {
                    chk_mut(f->iter);
                }
                if (bound_mut) { Z3_del_context(sc); return; }
            }

            function<Z3_ast(Node *, const vector<Z3_ast> &, Z3_ast)> lia_e =
                [&](Node *x, const vector<Z3_ast> &env, Z3_ast guard) -> Z3_ast {
                if (!x) return nullptr;
                switch (x->nkind) {
                    case NK_IntLit: {
                        auto il = static_cast<IntLit *>(x);
                        return il->uns ? Z3_mk_unsigned_int64(sc, il->val, int_s)
                                       : Z3_mk_int64(sc, (int64_t)il->val, int_s);
                    }
                    case NK_BoolLit: return static_cast<BoolLit *>(x)->val ? Z3_mk_true(sc) : Z3_mk_false(sc);
                    case NK_Ident: {
                        auto id = static_cast<Ident *>(x);
                        auto it = id->vdef ? vidx.find(Target(id->vdef)) : vidx.end();
                        return it != vidx.end() ? env[it->second] : nullptr;
                    }
                    case NK_Unary: {
                        auto u = static_cast<Unary *>(x);
                        auto a = lia_e(u->child, env, guard);
                        if (!a) return nullptr;
                        if (u->op == T_NOT) return Z3_mk_not(sc, a);
                        if (u->op == T_MINUS) {
                            auto res = Z3_mk_unary_minus(sc, a);
                            add_ovf_check(res, u->exprtype, guard);
                            return res;
                        }
                        return a;
                    }
                    case NK_Binary: {
                        auto b = static_cast<Binary *>(x);
                        auto l = lia_e(b->left, env, guard);
                        Z3_ast rguard = guard;
                        if (b->op == T_ANDAND && l) {
                            Z3_ast ga[2] = { guard ? guard : Z3_mk_true(sc), l };
                            rguard = guard ? Z3_mk_and(sc, 2, ga) : l;
                        } else if (b->op == T_OROR && l) {
                            auto nl = Z3_mk_not(sc, l);
                            Z3_ast ga[2] = { guard ? guard : Z3_mk_true(sc), nl };
                            rguard = guard ? Z3_mk_and(sc, 2, ga) : nl;
                        }
                        auto r = lia_e(b->right, env, rguard);
                        if (!l || !r) return nullptr;
                        Z3_ast args[2] = { l, r };
                        switch (b->op) {
                            case T_PLUS: { auto res = Z3_mk_add(sc, 2, args); add_ovf_check(res, b->exprtype, guard); return res; }
                            case T_MINUS: { auto res = Z3_mk_sub(sc, 2, args); add_ovf_check(res, b->exprtype, guard); return res; }
                            case T_MUL: { auto res = Z3_mk_mul(sc, 2, args); add_ovf_check(res, b->exprtype, guard); return res; }
                            case T_EQ: return Z3_mk_eq(sc, l, r);
                            case T_NEQ: return Z3_mk_not(sc, Z3_mk_eq(sc, l, r));
                            case T_LT: return Z3_mk_lt(sc, l, r);
                            case T_LTEQ: return Z3_mk_le(sc, l, r);
                            case T_GT: return Z3_mk_gt(sc, l, r);
                            case T_GTEQ: return Z3_mk_ge(sc, l, r);
                            case T_ANDAND: return Z3_mk_and(sc, 2, args);
                            case T_OROR: return Z3_mk_or(sc, 2, args);
                            default: return nullptr;
                        }
                    }
                    case NK_IfExpr: {
                        auto ie = static_cast<IfExpr *>(x);
                        if (!ie->elseb) return nullptr;
                        auto cc = lia_e(ie->cond, env, guard);
                        if (!cc) return nullptr;
                        Z3_ast tg_a[2] = { guard ? guard : Z3_mk_true(sc), cc };
                        Z3_ast eg_a[2] = { guard ? guard : Z3_mk_true(sc), Z3_mk_not(sc, cc) };
                        auto tg = guard ? Z3_mk_and(sc, 2, tg_a) : cc;
                        auto eg = guard ? Z3_mk_and(sc, 2, eg_a) : Z3_mk_not(sc, cc);
                        auto tv = lia_e(ie->thenb, env, tg);
                        auto ev = lia_e(ie->elseb, env, eg);
                        return (tv && ev) ? Z3_mk_ite(sc, cc, tv, ev) : nullptr;
                    }
                    case NK_Block: {
                        auto b = static_cast<Block *>(x);
                        return (b->stmts.empty() && b->tail) ? lia_e(b->tail, env, guard) : nullptr;
                    }
                    default: return nullptr;
                }
            };

            bool step_ok = true;
            function<void(Node *, vector<Z3_ast> &, Z3_ast)> lia_exec =
                [&](Node *x, vector<Z3_ast> &env, Z3_ast guard) {
                if (!step_ok || !x) return;
                switch (x->nkind) {
                    case NK_Block: {
                        auto b = static_cast<Block *>(x);
                        for (auto s : b->stmts) {
                            if (auto ie = Is<IfExpr>(s); ie && ie->contract == 3) continue;
                            lia_exec(s, env, guard);
                        }
                        if (b->tail) lia_exec(b->tail, env, guard);
                        return;
                    }
                    case NK_VarDecl: {
                        auto d = static_cast<VarDecl *>(x);
                        if (!d->lowered_stmts.empty()) {
                            for (auto s : d->lowered_stmts) lia_exec(s, env, guard);
                            return;
                        }
                        if (d->defs.empty() || d->inits.empty()) { step_ok = false; return; }
                        auto it = vidx.find(d->defs[0]);
                        auto val = lia_e(d->inits[0], env, guard);
                        if (it == vidx.end() || !val) { step_ok = false; return; }
                        env[it->second] = val;
                        return;
                    }
                    case NK_Assign: {
                        auto a = static_cast<Assign *>(x);
                        auto lid = Is<Ident>(a->lval);
                        auto it = lid && lid->vdef ? vidx.find(Target(lid->vdef)) : vidx.end();
                        auto rv = lia_e(a->rhs, env, guard);
                        if (it == vidx.end() || !rv) { step_ok = false; return; }
                        if (a->op == T_ASSIGN) env[it->second] = rv;
                        else {
                            Z3_ast args[2] = { env[it->second], rv };
                            env[it->second] = a->op == T_PLUSEQ ? Z3_mk_add(sc, 2, args) : Z3_mk_sub(sc, 2, args);
                            add_ovf_check(env[it->second], svars[it->second]->type, guard);
                        }
                        return;
                    }
                    case NK_IncDec: {
                        auto d = static_cast<IncDec *>(x);
                        auto lid = Is<Ident>(d->lval);
                        auto it = lid && lid->vdef ? vidx.find(Target(lid->vdef)) : vidx.end();
                        if (it == vidx.end()) { step_ok = false; return; }
                        Z3_ast args[2] = { env[it->second], Z3_mk_int64(sc, 1, int_s) };
                        env[it->second] = d->op == T_INC ? Z3_mk_add(sc, 2, args) : Z3_mk_sub(sc, 2, args);
                        add_ovf_check(env[it->second], svars[it->second]->type, guard);
                        return;
                    }
                    case NK_IfExpr: {
                        auto ie = static_cast<IfExpr *>(x);
                        auto cc = lia_e(ie->cond, env, guard);
                        if (!cc) { step_ok = false; return; }
                        Z3_ast tg_a[2] = { guard ? guard : Z3_mk_true(sc), cc };
                        Z3_ast eg_a[2] = { guard ? guard : Z3_mk_true(sc), Z3_mk_not(sc, cc) };
                        auto tg = guard ? Z3_mk_and(sc, 2, tg_a) : cc;
                        auto eg = guard ? Z3_mk_and(sc, 2, eg_a) : Z3_mk_not(sc, cc);
                        auto tenv = env, eenv = env;
                        lia_exec(ie->thenb, tenv, tg);
                        if (ie->elseb) lia_exec(ie->elseb, eenv, eg);
                        if (!step_ok) return;
                        for (size_t i = 0; i < env.size(); i++)
                            if (tenv[i] != eenv[i]) env[i] = Z3_mk_ite(sc, cc, tenv[i], eenv[i]);
                        return;
                    }
                    default: step_ok = false; return;
                }
            };

            Z3_ast cond_lia = nullptr;
            if (w) {
                cond_lia = lia_e(w->cond, cur_v, nullptr);
            } else if (f && f->vdef) {
                auto i_ast = cur_v[vidx[f->vdef]];
                Z3_ast lo_lia = f->iterkind == IK_RANGE ? lia_e(static_cast<RangeExpr *>(f->iter)->lo, cur_v, nullptr)
                                                        : Z3_mk_int64(sc, 0, int_s);
                Z3_ast hi_lia = f->iterkind == IK_RANGE ? lia_e(static_cast<RangeExpr *>(f->iter)->hi, cur_v, nullptr)
                                                        : lia_e(f->iter, cur_v, nullptr);
                if (lo_lia && hi_lia) {
                    Z3_ast ca[2] = { Z3_mk_le(sc, lo_lia, i_ast), Z3_mk_lt(sc, i_ast, hi_lia) };
                    cond_lia = Z3_mk_and(sc, 2, ca);
                }
            }
            vector<Z3_ast> out_env = cur_v;
            if (cond_lia) {
                lia_exec(loopbody, out_env, cond_lia);
                if (step_ok && f && f->vdef) {
                    Z3_ast inc[2] = { out_env[vidx[f->vdef]], Z3_mk_int64(sc, 1, int_s) };
                    out_env[vidx[f->vdef]] = Z3_mk_add(sc, 2, inc);
                    add_ovf_check(out_env[vidx[f->vdef]], f->vdef->type, cond_lia);
                }
            }
            if (!step_ok || !cond_lia) { Z3_del_context(sc); return; }

            vector<Z3_ast> init_conj;
            for (size_t i = 0; i < svars.size(); i++) {
                auto vt = svars[i]->type;
                if (IsIntT(vt)) {
                    int bits = IntBits(vt->intstorage);
                    bool uns = IsUnsigned(vt->intstorage);
                    if (uns) {
                        init_conj.push_back(Z3_mk_ge(sc, cur_v[i], Z3_mk_int64(sc, 0, int_s)));
                        if (bits < 64)
                            init_conj.push_back(Z3_mk_le(sc, cur_v[i], Z3_mk_unsigned_int64(sc, (1ull << bits) - 1, int_s)));
                    } else if (bits < 64) {
                        init_conj.push_back(Z3_mk_ge(sc, cur_v[i], Z3_mk_int64(sc, -(1ll << (bits - 1)), int_s)));
                        init_conj.push_back(Z3_mk_le(sc, cur_v[i], Z3_mk_int64(sc, (1ll << (bits - 1)) - 1, int_s)));
                    }
                }
                if (pfacts[i].has_bool)
                    init_conj.push_back(pfacts[i].bval ? cur_v[i] : Z3_mk_not(sc, cur_v[i]));
                if (pfacts[i].has_int)
                    init_conj.push_back(Z3_mk_eq(sc, cur_v[i],
                        pfacts[i].is_uns ? Z3_mk_unsigned_int64(sc, pfacts[i].uval, int_s)
                                         : Z3_mk_int64(sc, pfacts[i].ival, int_s)));
                if (pfacts[i].ge_zero) init_conj.push_back(Z3_mk_ge(sc, cur_v[i], Z3_mk_int64(sc, 0, int_s)));
                if (pfacts[i].has_hi) init_conj.push_back(Z3_mk_le(sc, cur_v[i], Z3_mk_int64(sc, pfacts[i].hi_lim, int_s)));
            }
            for (auto &[i, j] : eq_pairs) init_conj.push_back(Z3_mk_eq(sc, cur_v[i], cur_v[j]));
            if (f && f->vdef) {
                Z3_ast lo_lia = f->iterkind == IK_RANGE ? lia_e(static_cast<RangeExpr *>(f->iter)->lo, cur_v, nullptr)
                                                        : Z3_mk_int64(sc, 0, int_s);
                if (lo_lia) init_conj.push_back(Z3_mk_eq(sc, cur_v[vidx[f->vdef]], lo_lia));
            }

            // Also collect overflow checks for candidate invariant expressions themselves!
            vector<Z3_ast> inv_lias(invs.size(), nullptr);
            for (size_t k = 0; k < invs.size(); k++)
                if (entry[k] == 0 && kept[k] != 0) inv_lias[k] = lia_e(invs[k]->cond, cur_v, nullptr);

            auto fp = Z3_mk_fixedpoint(sc);
            Z3_fixedpoint_inc_ref(sc, fp);
            auto params = Z3_mk_params(sc);
            Z3_params_inc_ref(sc, params);
            Z3_params_set_symbol(sc, params, Z3_mk_string_symbol(sc, "engine"), Z3_mk_string_symbol(sc, "spacer"));
            Z3_params_set_bool(sc, params, Z3_mk_string_symbol(sc, "spacer.global"), true);
            Z3_fixedpoint_set_params(sc, fp, params);

            auto inv_decl = Z3_mk_func_decl(sc, Z3_mk_string_symbol(sc, "LoopInv"),
                                            (unsigned)sorts.size(), sorts.data(), bool_s);
            Z3_fixedpoint_register_relation(sc, fp, inv_decl);
            auto inv_cur = Z3_mk_app(sc, inv_decl, (unsigned)cur_v.size(), cur_v.data());
            auto inv_nxt = Z3_mk_app(sc, inv_decl, (unsigned)nxt_v.size(), nxt_v.data());

            auto init_body = init_conj.empty() ? Z3_mk_true(sc)
                                               : Z3_mk_and(sc, (unsigned)init_conj.size(), init_conj.data());
            auto r_init = Z3_mk_forall_const(sc, 0, (unsigned)cur_apps.size(), cur_apps.data(),
                                             0, nullptr, Z3_mk_implies(sc, init_body, inv_cur));
            Z3_fixedpoint_add_rule(sc, fp, r_init, Z3_mk_string_symbol(sc, "init"));

            vector<Z3_ast> tr_conj = { inv_cur, cond_lia };
            for (size_t i = 0; i < svars.size(); i++)
                tr_conj.push_back(Z3_mk_eq(sc, nxt_v[i], out_env[i]));
            auto tr_body = Z3_mk_and(sc, (unsigned)tr_conj.size(), tr_conj.data());
            auto r_step = Z3_mk_forall_const(sc, 0, (unsigned)all_apps.size(), all_apps.data(),
                                             0, nullptr, Z3_mk_implies(sc, tr_body, inv_nxt));
            Z3_fixedpoint_add_rule(sc, fp, r_step, Z3_mk_string_symbol(sc, "step"));

            // S7: Standalone QF_LIA verifier removing Spacer from the TCB!
            auto check_qf_lia = [&](const vector<Z3_ast> &conj, string *doc_out) -> bool {
                auto qs = Z3_mk_solver_for_logic(sc, Z3_mk_string_symbol(sc, "QF_LIA"));
                Z3_solver_inc_ref(sc, qs);
                for (auto a : conj) Z3_solver_assert(sc, qs, a);
                bool ok_u = (Z3_solver_check(sc, qs) == Z3_L_FALSE);
                if (ok_u && doc_out) {
                    auto sstr = Z3_solver_to_string(sc, qs);
                    *doc_out = cat("(set-logic QF_LIA)\n", sstr ? sstr : "", "\n(check-sat)\n");
                }
                Z3_solver_dec_ref(sc, qs);
                return ok_u;
            };
            auto extract_and_verify_spacer_inv = [&](Z3_ast bad_cond, vector<string> *docs_out) -> bool {
                Z3_ast inv_body = nullptr;
                if (auto ans = Z3_fixedpoint_get_answer(sc, fp)) {
                    function<void(Z3_ast)> find_inv = [&](Z3_ast e) {
                        if (!e || inv_body) return;
                        auto ek = Z3_get_ast_kind(sc, e);
                        if (ek == Z3_QUANTIFIER_AST) {
                            find_inv(Z3_get_quantifier_body(sc, e));
                            return;
                        }
                        if (ek == Z3_APP_AST) {
                            auto app = Z3_to_app(sc, e);
                            auto dk = Z3_get_decl_kind(sc, Z3_get_app_decl(sc, app));
                            unsigned na = Z3_get_app_num_args(sc, app);
                            if (dk == Z3_OP_AND) {
                                for (unsigned ai = 0; ai < na; ai++) find_inv(Z3_get_app_arg(sc, app, ai));
                                return;
                            }
                            if ((dk == Z3_OP_EQ || dk == Z3_OP_IMPLIES) && na == 2) {
                                auto lhs = Z3_get_app_arg(sc, app, 0);
                                auto rhs = Z3_get_app_arg(sc, app, 1);
                                if (Z3_get_ast_kind(sc, lhs) == Z3_APP_AST &&
                                    Z3_get_app_decl(sc, Z3_to_app(sc, lhs)) == inv_decl) {
                                    inv_body = rhs;
                                    return;
                                }
                                if (dk == Z3_OP_EQ && Z3_get_ast_kind(sc, rhs) == Z3_APP_AST &&
                                    Z3_get_app_decl(sc, Z3_to_app(sc, rhs)) == inv_decl) {
                                    inv_body = lhs;
                                    return;
                                }
                            }
                        }
                    };
                    find_inv(ans);
                }
                auto try_body = [&](Z3_ast body, bool rev_vars) -> bool {
                    if (!body) return false;
                    vector<Z3_ast> csub = cur_v, nsub = nxt_v;
                    if (rev_vars) {
                        std::reverse(csub.begin(), csub.end());
                        std::reverse(nsub.begin(), nsub.end());
                    }
                    auto i_cur = Z3_substitute_vars(sc, body, (unsigned)csub.size(), csub.data());
                    auto i_nxt = Z3_substitute_vars(sc, body, (unsigned)nsub.size(), nsub.data());
                    string d_init, d_step, d_safe;
                    bool want_doc = docs_out != nullptr;
                    vector<Z3_ast> q_init = init_conj;
                    q_init.push_back(Z3_mk_not(sc, i_cur));
                    if (!check_qf_lia(q_init, want_doc ? &d_init : nullptr)) return false;
                    vector<Z3_ast> q_step = { i_cur, cond_lia };
                    for (size_t i = 0; i < svars.size(); i++)
                        q_step.push_back(Z3_mk_eq(sc, nxt_v[i], out_env[i]));
                    q_step.push_back(Z3_mk_not(sc, i_nxt));
                    if (!check_qf_lia(q_step, want_doc ? &d_step : nullptr)) return false;
                    vector<Z3_ast> q_safe = { i_cur, bad_cond };
                    if (!check_qf_lia(q_safe, want_doc ? &d_safe : nullptr)) return false;
                    if (docs_out) {
                        docs_out->push_back(std::move(d_init));
                        docs_out->push_back(std::move(d_step));
                        docs_out->push_back(std::move(d_safe));
                    }
                    return true;
                };
                if (try_body(inv_body, true) || try_body(inv_body, false)) return true;
                auto cov = Z3_fixedpoint_get_cover_delta(sc, fp, -1, inv_decl);
                return try_body(cov, false) || try_body(cov, true);
            };
            bool want_sp_docs = !dump_smt_dir.empty() || (collect_claims && !dry);
            vector<string> ovf_docs;
            bool ovf_docs_emitted = false;
            // Soundness under release wraparound: prove every next-state integer AND every
            // intermediate arithmetic subexpression stays within its bit-width across all states.
            for (size_t i = 0; i < svars.size(); i++)
                add_ovf_check(out_env[i], svars[i]->type, cond_lia);
            bool ovf_free = true;
            if (!ovf_disj.empty()) {
                auto ovf_decl = Z3_mk_func_decl(sc, Z3_mk_string_symbol(sc, "loop_ovf"), 0, nullptr, bool_s);
                Z3_fixedpoint_register_relation(sc, fp, ovf_decl);
                auto ovf_app = Z3_mk_app(sc, ovf_decl, 0, nullptr);
                auto ovf_bad = Z3_mk_or(sc, (unsigned)ovf_disj.size(), ovf_disj.data());
                Z3_ast ocond[2] = { inv_cur, ovf_bad };
                auto r_ovf = Z3_mk_forall_const(sc, 0, (unsigned)cur_apps.size(), cur_apps.data(),
                                                0, nullptr, Z3_mk_implies(sc, Z3_mk_and(sc, 2, ocond), ovf_app));
                Z3_fixedpoint_add_rule(sc, fp, r_ovf, Z3_mk_string_symbol(sc, "ovf"));
                ovf_free = (Z3_fixedpoint_query(sc, fp, ovf_app) == Z3_L_FALSE) &&
                           extract_and_verify_spacer_inv(ovf_bad, want_sp_docs ? &ovf_docs : nullptr);
            }
            for (size_t k = 0; ovf_free && k < invs.size(); k++) {
                if (entry[k] != 0 || kept[k] == 0 || !inv_lias[k]) continue;
                auto bad_nm = cat("loop_bad_", k);
                auto bad_decl = Z3_mk_func_decl(sc, Z3_mk_string_symbol(sc, bad_nm.c_str()), 0, nullptr, bool_s);
                Z3_fixedpoint_register_relation(sc, fp, bad_decl);
                auto bad_app = Z3_mk_app(sc, bad_decl, 0, nullptr);
                auto bad_cond = Z3_mk_not(sc, inv_lias[k]);
                Z3_ast qa[2] = { inv_cur, bad_cond };
                auto r_bad = Z3_mk_forall_const(sc, 0, (unsigned)cur_apps.size(), cur_apps.data(),
                                                0, nullptr, Z3_mk_implies(sc, Z3_mk_and(sc, 2, qa), bad_app));
                Z3_fixedpoint_add_rule(sc, fp, r_bad, Z3_mk_string_symbol(sc, bad_nm.c_str()));
                vector<string> inv_docs;
                if (Z3_fixedpoint_query(sc, fp, bad_app) == Z3_L_FALSE &&
                    extract_and_verify_spacer_inv(bad_cond, want_sp_docs ? &inv_docs : nullptr)) {
                    kept[k] = 0;
                    if (want_sp_docs) {
                        auto &ol = invs[k]->Origin()->line;
                        auto emit_sp_doc = [&](const string &doc) {
                            if (doc.empty()) return;
                            string h = Blake3::HashHex(doc);
                            DumpSmtDocOnce(doc, h);
                            if (collect_claims && !dry)
                                z3_claims.push_back({ "invariant", ol.fileidx, ol.line, 0, { -1 }, std::move(h) });
                        };
                        if (!ovf_docs_emitted) {
                            ovf_docs_emitted = true;
                            for (auto &d : ovf_docs) emit_sp_doc(d);
                        }
                        for (auto &d : inv_docs) emit_sp_doc(d);
                    }
                }
            }
            Z3_params_dec_ref(sc, params);
            Z3_fixedpoint_dec_ref(sc, fp);
            Z3_del_context(sc);
        };

        vector<IfExpr *> invs;
        for (auto st0 : loopbody->stmts) {
            auto ie = Is<IfExpr>(st0);
            if (!ie || ie->contract != 3) break;
            invs.push_back(ie);
        }
        auto pre_loop = st;
        vector<int> entry(invs.size(), 3);
        vector<bool> entry_admitted(invs.size(), false);
        vector<pair<int, int>> inv_admit_loc(invs.size(), { 0, 0 });
        vector<string> models(invs.size());
        if (!invs.empty()) {
            // On entry: the state before the loop, a for's counter at its first value.
            if (f && f->vdef && lo) st.vals[f->vdef] = lo;
            for (size_t k = 0; k < invs.size(); k++) {
                auto p = EInv(invs[k]->cond);
                entry[k] = IsBool(p) ? Query(p, &models[k]) : 3;
                if (entry[k] == 0 && !st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(p)) {
                    entry_admitted[k] = true;
                    inv_admit_loc[k] = st.unproved_assert_pc_ids.begin()->second;
                }
            }
            st = pre_loop;
        }
        Havoc(n);
        if (f && f->vdef) st.vals.erase(f->vdef);
        if (f && f->idxdef) st.vals.erase(f->idxdef);
        auto saved = st;
        Node *body = nullptr;
        if (w) {
            auto cond = E(w->cond);
            if (IsBool(cond)) {
                if (w->line.line > 0) st.pc_lines[st.pc.size()] = { w->line.fileidx, w->line.line };
                st.pc.push_back(cond);
            }
            body = w->body;
        } else if (auto l = Is<LoopExpr>(n)) {
            body = l->body;
        } else {
            body = f->body;
            if (IsBv(lo) && IsBv(hi) && Width(lo) == Width(hi)) {
                auto i = f->vdef ? ValOf(Target(f->vdef)) : nullptr;
                if (IsBv(i) && Width(i) == Width(lo)) {
                    auto u = IsIntT(f->vdef->type) && IsUnsigned(f->vdef->type->intstorage);
                    st.pc.push_back(u ? Z3_mk_bvule(c, lo, i) : Z3_mk_bvsle(c, lo, i));
                    st.pc.push_back(u ? Z3_mk_bvult(c, i, hi) : Z3_mk_bvslt(c, i, hi));
                }
            }
            if (arrlen) {
                auto i = ValOf(Target(f->idxdef));
                if (IsBv(i) && Width(i) == 64) {
                    st.pc.push_back(Z3_mk_bvult(c, i, arrlen));
                    st.pc.push_back(Z3_mk_bvsge(c, i, Z3_mk_int64(c, 0, Z3_get_sort(c, i))));
                }
            }
        }
        auto counter = f && f->vdef ? ValOf(Target(f->vdef)) : nullptr;
        vector<size_t> inv_pc_idx(invs.size(), (size_t)-1);
        bool goes = true;
        if (!invs.empty() && loopbody) {
            for (size_t k = 0; k < invs.size(); k++) {
                auto p = EInv(invs[k]->cond);
                if (IsBool(p)) {
                    inv_pc_idx[k] = st.pc.size();
                    PushPcWithExplicitTaint(p, entry_admitted[k], inv_admit_loc[k]);
                }
            }
            for (size_t si = invs.size(); si < loopbody->stmts.size(); si++) {
                if (!Exec(loopbody->stmts[si])) { goes = false; break; }
            }
            if (goes && loopbody->tail) E(loopbody->tail);
        } else {
            goes = Exec(body);
        }
        bool body_tainted_unsat = goes && !st.unproved_assert_pc_ids.empty() &&
                                  Query(Z3_mk_false(c), nullptr, nullptr, nullptr, false) == 0 &&
                                  !ProvedWithoutUnprovedAsserts(Z3_mk_false(c));
        bool body_pruned = (!goes && st.pruned_by_abort) || body_tainted_unsat;
        pair<int, int> body_prune_loc = (!goes && st.pruned_by_abort)
                                            ? st.prune_loc
                                            : (body_tainted_unsat
                                                   ? st.unproved_assert_pc_ids.begin()->second
                                                   : pair<int, int>{ 0, 0 });
        vector<pair<pair<VarDef *, int>, ArrayValHull>> post_hulls;
        bool want_hulls = f && goes && !body_pruned && !snapping && !in_vacuous;
        State post_body_for_hulls;
        if (want_hulls) {
            if (invs.empty()) InferForLoopArrHulls(pre_loop, f, loopbody, lo, hi, counter, post_hulls);
            else post_body_for_hulls = st;
        }
        // Kept by the body: after one pass (the counter one further), each still holds.
        // A `continue` ends paths this walk does not follow back, so it is not proved then.
        vector<int> kept(invs.size(), 3);
        vector<bool> kept_admitted(invs.size(), false);
        vector<Z3_ast> kept_p(invs.size(), nullptr);
        if (!invs.empty() && goes && !HasNode<Continue>(body)) {
            if (f && f->vdef && IsBv(counter))
                st.vals[f->vdef] = Z3_mk_bvadd(c, counter, Z3_mk_int64(c, 1, Z3_get_sort(c, counter)));
            for (size_t k = 0; k < invs.size(); k++) {
                auto p = EInv(invs[k]->cond);
                kept_p[k] = p;
                string m;
                kept[k] = IsBool(p) ? Query(p, &m) : 3;
                if (kept[k] == 0 && !st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(p)) {
                    kept_admitted[k] = true;
                    if (inv_admit_loc[k].second == 0) inv_admit_loc[k] = st.unproved_assert_pc_ids.begin()->second;
                }
                if (models[k].empty()) models[k] = m;
            }
            // Mutual-invariant taint fixpoint: if inv_j became tainted, mark its head assumption
            // tainted and re-check any other untainted inv_k that may have relied on inv_j.
            while (true) {
                bool changed = false;
                for (size_t j = 0; j < invs.size(); j++) {
                    if ((entry_admitted[j] || kept_admitted[j]) && inv_pc_idx[j] != (size_t)-1 &&
                        !st.unproved_assert_pc_ids.count(inv_pc_idx[j])) {
                        st.unproved_assert_pc_ids[inv_pc_idx[j]] = inv_admit_loc[j];
                        changed = true;
                    }
                }
                if (!changed) break;
                for (size_t k = 0; k < invs.size(); k++) {
                    if (kept[k] == 0 && !kept_admitted[k] && IsBool(kept_p[k]) && !ProvedWithoutUnprovedAsserts(kept_p[k])) {
                        kept_admitted[k] = true;
                        if (inv_admit_loc[k].second == 0 && !st.unproved_assert_pc_ids.empty())
                            inv_admit_loc[k] = st.unproved_assert_pc_ids.begin()->second;
                    }
                }
            }
            // Phase 29A: Bounded mutual k-induction (k = 2..4) + Spacer CHC fallback when 1-induction fails.
            bool any_unproved = false;
            for (size_t k = 0; k < invs.size(); k++)
                if (entry[k] == 0 && kept[k] != 0) any_unproved = true;
            if (any_unproved && !HasLoopBreak(body) &&
                (w || Is<LoopExpr>(n) || (f && (f->iterkind == IK_RANGE || f->iterkind == IK_COUNT)))) {
                set<IfExpr *> dummy_dry;
                struct DryGuard {
                    set<IfExpr *> *&slot;
                    set<IfExpr *> *saved;
                    ~DryGuard() { slot = saved; }
                } dry_guard { dry, dry };
                dry = &dummy_dry;
                auto exec_body_no_inv = [&]() -> bool {
                    for (auto s : loopbody->stmts) {
                        if (auto ie = Is<IfExpr>(s); ie && ie->contract == 3) continue;
                        if (!Exec(s)) return false;
                    }
                    if (loopbody->tail) E(loopbody->tail);
                    return true;
                };
                auto assume_step_cond = [&]() {
                    if (w) {
                        auto cc = E(w->cond);
                        if (IsBool(cc)) st.pc.push_back(cc);
                    } else if (f && f->vdef && IsBv(lo) && IsBv(hi) && Width(lo) == Width(hi)) {
                        auto iv = ValOf(Target(f->vdef));
                        if (IsBv(iv) && Width(iv) == Width(lo)) {
                            auto u = IsIntT(f->vdef->type) && IsUnsigned(f->vdef->type->intstorage);
                            st.pc.push_back(u ? Z3_mk_bvule(c, lo, iv) : Z3_mk_bvsle(c, lo, iv));
                            st.pc.push_back(u ? Z3_mk_bvult(c, iv, hi) : Z3_mk_bvslt(c, iv, hi));
                        }
                    }
                };
                auto advance_counter = [&]() {
                    if (f && f->vdef) {
                        auto iv = ValOf(Target(f->vdef));
                        if (IsBv(iv))
                            st.vals[f->vdef] = Z3_mk_bvadd(c, iv, Z3_mk_int64(c, 1, Z3_get_sort(c, iv)));
                    }
                };
                vector<size_t> cand;
                for (size_t k = 0; k < invs.size(); k++)
                    if (entry[k] == 0) cand.push_back(k);
                int fn_fuel = cur ? Z3FuelOf(cur, -1) : -1;
                int max_k = fn_fuel >= 0 ? min(12, fn_fuel) : 4;
                for (int K = 2; K <= max_k && !cand.empty(); K++) {
                    bool need = false;
                    for (auto j : cand) if (kept[j] != 0) need = true;
                    if (!need) break;
                    // Base cases: check invs hold at steps 1..K-1 from pre_loop.
                    st = pre_loop;
                    if (f && f->vdef && lo) st.vals[f->vdef] = lo;
                    vector<size_t> base_ok = cand;
                    vector<bool> base_tainted(invs.size(), false);
                    vector<pair<int, int>> base_loc(invs.size(), { 0, 0 });
                    for (int t = 0; t < K - 1 && !base_ok.empty(); t++) {
                        assume_step_cond();
                        if (!exec_body_no_inv()) break;
                        advance_counter();
                        vector<size_t> next_ok;
                        for (auto j : base_ok) {
                            auto p = EInv(invs[j]->cond);
                            if (IsBool(p) && Query(p, nullptr) == 0) {
                                next_ok.push_back(j);
                                if (!st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(p)) {
                                    base_tainted[j] = true;
                                    base_loc[j] = st.unproved_assert_pc_ids.begin()->second;
                                }
                            }
                        }
                        base_ok = std::move(next_ok);
                    }
                    cand = base_ok;
                    bool still_need = false;
                    for (auto j : cand) if (kept[j] != 0) still_need = true;
                    if (!still_need) continue;
                    // Mutual K-inductive step fixpoint on `active`.
                    vector<size_t> active = cand;
                    while (!active.empty()) {
                        st = saved;
                        vector<vector<size_t>> k_inv_pc_ids(invs.size());
                        bool reached_end = true;
                        for (int t = 0; t < K; t++) {
                            assume_step_cond();
                            for (auto j : active) {
                                auto p = EInv(invs[j]->cond);
                                if (IsBool(p)) {
                                    k_inv_pc_ids[j].push_back(st.pc.size());
                                    bool j_tainted = entry_admitted[j] || base_tainted[j] || kept_admitted[j];
                                    auto j_loc = inv_admit_loc[j].second ? inv_admit_loc[j] : base_loc[j];
                                    PushPcWithExplicitTaint(p, j_tainted, j_loc);
                                }
                            }
                            if (!exec_body_no_inv()) { reached_end = false; break; }
                            advance_counter();
                        }
                        if (!reached_end) {
                            for (auto j : active) {
                                if (kept[j] != 0) {
                                    kept[j] = 0;
                                    if (base_tainted[j] || !st.unproved_assert_pc_ids.empty()) {
                                        kept_admitted[j] = true;
                                        if (inv_admit_loc[j].second == 0)
                                            inv_admit_loc[j] = !st.unproved_assert_pc_ids.empty()
                                                                   ? st.unproved_assert_pc_ids.begin()->second
                                                                   : base_loc[j];
                                    }
                                }
                            }
                            break;
                        }
                        vector<size_t> next_active;
                        vector<Z3_ast> step_p(invs.size(), nullptr);
                        vector<bool> step_tainted(invs.size(), false);
                        vector<pair<int, int>> step_loc(invs.size(), { 0, 0 });
                        for (auto j : active) {
                            auto p = EInv(invs[j]->cond);
                            step_p[j] = p;
                            if (IsBool(p) && Query(p, nullptr) == 0) {
                                next_active.push_back(j);
                                if (!st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(p)) {
                                    step_tainted[j] = true;
                                    step_loc[j] = st.unproved_assert_pc_ids.begin()->second;
                                }
                            }
                        }
                        if (next_active.size() == active.size()) {
                            while (true) {
                                bool changed = false;
                                for (auto j : active) {
                                    if (entry_admitted[j] || base_tainted[j] || kept_admitted[j] || step_tainted[j]) {
                                        auto j_loc = step_tainted[j] ? step_loc[j]
                                                   : inv_admit_loc[j].second ? inv_admit_loc[j] : base_loc[j];
                                        for (auto pidx : k_inv_pc_ids[j]) {
                                            if (!st.unproved_assert_pc_ids.count(pidx)) {
                                                st.unproved_assert_pc_ids[pidx] = j_loc;
                                                changed = true;
                                            }
                                        }
                                    }
                                }
                                if (!changed) break;
                                for (auto j : active) {
                                    if (!step_tainted[j] && IsBool(step_p[j]) && !ProvedWithoutUnprovedAsserts(step_p[j])) {
                                        step_tainted[j] = true;
                                        if (!st.unproved_assert_pc_ids.empty())
                                            step_loc[j] = st.unproved_assert_pc_ids.begin()->second;
                                    }
                                }
                            }
                            for (auto j : active) {
                                if (kept[j] != 0) kept[j] = 0;
                                if (base_tainted[j] || step_tainted[j]) {
                                    kept_admitted[j] = true;
                                    if (inv_admit_loc[j].second == 0)
                                        inv_admit_loc[j] = step_tainted[j] ? step_loc[j] : base_loc[j];
                                }
                            }
                            break;
                        }
                        active = std::move(next_active);
                    }
                }
                dry = dry_guard.saved;
                // If any invariant still unproved after k=4, try Z3 Spacer CHC invariant synthesis.
                bool still_unproved = false;
                for (size_t k = 0; k < invs.size(); k++)
                    if (entry[k] == 0 && kept[k] != 0) still_unproved = true;
                if (still_unproved && !dry) try_loop_spacer(pre_loop, invs, entry, kept);
            }
        }
        if (want_hulls && !invs.empty()) {
            // Only treat invariants proved untainted on BOTH entry and preservation as clean hypotheses.
            for (size_t k = 0; k < invs.size(); k++) {
                if (inv_pc_idx[k] == (size_t)-1) continue;
                bool clean_proved = (entry[k] == 0 && kept[k] == 0 && !entry_admitted[k] && !kept_admitted[k]);
                if (!clean_proved)
                    post_body_for_hulls.unproved_assert_pc_ids[inv_pc_idx[k]] = inv_admit_loc[k];
            }
            st = std::move(post_body_for_hulls);
            InferForLoopArrHulls(pre_loop, f, loopbody, lo, hi, counter, post_hulls);
        }
        st = saved;
        Havoc(n);
        for (auto &[hk, hv] : post_hulls) st.arr_hulls[hk] = hv;
        auto nobreak = !HasLoopBreak(body);
        if (w && nobreak) {
            auto cond = E(w->cond);
            if (IsBool(cond)) PushPcWithExplicitTaint(Z3_mk_not(c, cond), body_pruned, body_prune_loc);
        }
        // After the loop a proved invariant still holds, a for's counter at its end. Read
        // before the verdicts: a proved check's condition becomes `true`.
        if (f && f->vdef && hi) {
            if (IsBv(lo) && IsBv(hi) && Width(lo) == Width(hi)) {
                auto u = IsIntT(f->vdef->type) && IsUnsigned(f->vdef->type->intstorage);
                auto le = u ? Z3_mk_bvule(c, lo, hi) : Z3_mk_bvsle(c, lo, hi);
                st.vals[f->vdef] = Z3_mk_ite(c, le, hi, lo);
            } else {
                st.vals[f->vdef] = hi;
            }
        }
        for (size_t k = 0; k < invs.size(); k++)
            if (entry[k] == 0 && kept[k] == 0 && nobreak) {
                auto p = EInv(invs[k]->cond);
                if (IsBool(p))
                    PushPcWithExplicitTaint(p, entry_admitted[k] || kept_admitted[k], inv_admit_loc[k]);
            }
        for (size_t k = 0; k < invs.size(); k++) {
            auto ok = entry[k] == 0 && kept[k] == 0;
            bool inv_adm = ok && (entry_admitted[k] || kept_admitted[k]);
            if (inv_adm && !dry) {
                admitted_by_assert++;
                auto &l = invs[k]->Origin()->line;
                vitems.push_back({ l.fileidx, l.line, l.col,
                                   "goose/contract/admitted-by-assert", "error",
                                   cat("invariant relies on unproved assert at line ", inv_admit_loc[k].second) });
                NoteBadge(l.fileidx, l.line, "⚠ admitted", true);
            }
            Verdict(invs[k], ok ? 0 : max(entry[k], kept[k]), models[k],
                    ok || max(entry[k], kept[k]) != 1 ? nullptr : entry[k] != 0 ? "kept (not proved on entry)" : "kept (not proved kept by the body)");
        }
        return true;
    }

    template<class T> static bool HasNode(Node *n) {
        auto found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (Is<T>(x)) { found = true; return; }
            x->Children(walk);
        };
        walk(n);
        return found;
    }

    static bool HasLoopBreak(Node *n) {
        auto found = false;
        function<void(Node *)> walk = [&](Node *x) {
            if (found || !x) return;
            if (auto br = Is<Break>(x); br && !br->pm_exit) { found = true; return; }
            if (Is<While>(x) || Is<LoopExpr>(x) || Is<ForLoop>(x)) return;
            if (auto eb = Is<EarlyBlock>(x); eb && !eb->pm_block) return;
            x->Children(walk);
        };
        walk(n);
        return found;
    }

    // A branch of an if or match: false when its path ends; v gets its value (null if none).
    bool Branch(Node *b, Z3_ast &v) {
        v = nullptr;
        if (!b) return true;
        if (auto blk = Is<Block>(b)) {
            for (auto s : blk->stmts) if (!Exec(s)) return false;
            if (blk->tail && !Branch(blk->tail, v)) return false;
            HavocBlockDefers(blk);
            return true;
        }
        if (auto ei = Is<IfExpr>(b)) {
            auto goes = true;
            v = ei->lowered ? MatchValue(ei->lowered, goes) : IfValue(ei, goes);
            return goes;
        }
        if (auto em = Is<MatchExpr>(b)) {
            if (em->lowered) return Branch(em->lowered, v);
            auto goes = true;
            v = MatchValue(em, goes);
            return goes;
        }
        if (Is<Return>(b) || Is<Break>(b) || Is<Continue>(b) || Is<Assign>(b) ||
            Is<IncDec>(b) || Is<VarDecl>(b) || Is<While>(b) || Is<ForLoop>(b) || Is<EarlyBlock>(b))
            return Exec(b);
        v = E(b);
        return true;
    }

    // An if, as a statement or a value: both branches walked, the states merged, and the
    // value ite(cond, then, else) where both branches have one.
    Z3_ast IfValue(IfExpr *ife, bool &goes) {
        goes = true;
        auto cond = (worker_readonly_ast && local_elided_ifs.count(ife)) ? Z3_mk_true(c) : E(ife->cond);
        if (!ife->contract && ife == mutate_flip_if && IsBool(cond)) cond = Z3_mk_not(c, cond);
        if (ife->contract == 3) {   // an invariant at its loop's head: Loop judges it
            if (IsBool(cond)) st.pc.push_back(cond);
            return nullptr;
        }
        if (ife->contract) {
            size_t prev_pc = st.pc.size();
            bool proved_z3 = Judge(ife, cond);
            if (IsBool(cond)) {
                auto &ol = ife->Origin()->line;
                PushPcWithAdmitPropagation(cond, false, ol.fileidx, ol.line);   // the program aborts otherwise
                if (proved_z3 && st.pc_reach == 1 && st.pc_reach_len == prev_pc && st.pc.size() == prev_pc + 1)
                    st.pc_reach_len = st.pc.size();
            }
            return nullptr;
        }
        auto capture_branch_sv = [&](Node *br, StructVal &out) -> bool {
            if (!br) return false;
            Node *expr = br;
            if (auto blk = Is<Block>(br); blk && blk->tail) expr = blk->tail;
            if (auto id = Is<Ident>(StripRef(expr)); id && id->vdef && StructInstOf(id->vdef->type))
                return CaptureStructVal(id->vdef, out);
            if (last_snode == expr && last_sval.si) { out = last_sval; return true; }
            return false;
        };
        auto before = st;
        size_t then_cond_idx = st.pc.size();
        if (IsBool(cond)) {
            auto &ol = ife->Origin()->line;
            if (ol.line > 0) st.pc_lines[then_cond_idx] = { ol.fileidx, ol.line };
            st.pc.push_back(cond);
        }
        Z3_ast tv = nullptr, ev = nullptr;
        StructVal tsv, esv;
        bool has_tsv = false, has_esv = false;
        auto thengoes = Branch(ife->thenb, tv);
        if (thengoes && StructInstOf(ife->exprtype)) has_tsv = capture_branch_sv(ife->thenb, tsv);
        if (tv && ife->thenb) tv = WidenTo(tv, ife->thenb, ife->exprtype);
        auto thenst = st;
        st = before;
        size_t else_cond_idx = st.pc.size();
        if (IsBool(cond)) {
            auto &ol = ife->Origin()->line;
            if (ol.line > 0) st.pc_lines[else_cond_idx] = { ol.fileidx, ol.line };
            st.pc.push_back(Z3_mk_not(c, cond));
        }
        auto elsegoes = Branch(ife->elseb, ev);
        if (elsegoes && StructInstOf(ife->exprtype)) has_esv = capture_branch_sv(ife->elseb, esv);
        if (ev && ife->elseb) ev = WidenTo(ev, ife->elseb, ife->exprtype);
        if (!thengoes && !elsegoes) {
            if (thenst.pruned_by_abort || st.pruned_by_abort) {
                st.pruned_by_abort = true;
                st.prune_loc = thenst.pruned_by_abort ? thenst.prune_loc : st.prune_loc;
            }
            goes = false;
            return nullptr;
        }
        if (!thengoes) {
            if (thenst.pruned_by_abort && IsBool(cond))
                st.unproved_assert_pc_ids[else_cond_idx] = thenst.prune_loc;
            if (has_esv) { last_snode = ife; last_sval = std::move(esv); }
            return ev;              // the else state goes on
        }
        if (!elsegoes) {
            if (st.pruned_by_abort && IsBool(cond))
                thenst.unproved_assert_pc_ids[then_cond_idx] = st.prune_loc;
            st = thenst;
            if (has_tsv) { last_snode = ife; last_sval = std::move(tsv); }
            return tv;
        }
        // Both go on: a variable keeps a value only where both branches know it.
        MergeStates(before, thenst, st, cond);
        if (has_tsv && has_esv && tsv.si == esv.si && IsBool(cond)) {
            StructVal msv;
            msv.si = tsv.si;
            for (auto &[fi, a] : tsv.fields) {
                auto it = esv.fields.find(fi);
                if (it != esv.fields.end() && SameSort(a, it->second))
                    msv.fields[fi] = a == it->second ? a : Z3_mk_ite(c, cond, a, it->second);
            }
            for (auto &[fi, a] : tsv.flens) {
                auto it = esv.flens.find(fi);
                if (it != esv.flens.end() && SameSort(a, it->second))
                    msv.flens[fi] = a == it->second ? a : Z3_mk_ite(c, cond, a, it->second);
            }
            if (!msv.fields.empty() || !msv.flens.empty()) {
                last_snode = ife;
                last_sval = std::move(msv);
            }
        }
        if (tv && ev && IsBool(cond) && Z3_get_sort(c, tv) == Z3_get_sort(c, ev))
            return tv == ev ? tv : Z3_mk_ite(c, cond, tv, ev);
        return nullptr;
    }

    // A match, as a statement or a value: each arm runs under first-match complement
    // narrowing (!C_0 && ... && !C_{k-1} && C_k), surviving arm states and values merge
    // via nested ite. Works for both integer ranges/literals and enum variants.
    Z3_ast MatchValue(MatchExpr *m, bool &goes) {
        if (m->lowered) {
            Z3_ast lv = nullptr;
            goes = Branch(m->lowered, lv);
            return lv;
        }
        goes = true;
        auto sv = E(m->scrutinee);
        auto stt = m->scrutinee->exprtype;
        TypeExpr *et = nullptr;
        if (stt && stt->kind == TY_REF && stt->ref && stt->ref->sub && stt->ref->sub->kind == TY_ENUM)
            et = stt->ref->sub;
        else if (stt && stt->kind == TY_ENUM)
            et = stt;
        auto isint = !et && IsBv(sv) && stt && IsIntT(stt);
        auto uns = isint && IsUnsigned(stt->intstorage);
        auto svsort = isint ? Z3_get_sort(c, sv) : nullptr;
        Z3_ast etag = nullptr;
        Z3_sort esort = nullptr;
        auto en = et && et->enu ? et->enu->en : nullptr;
        if (en && !en->variants.empty()) {
            esort = Z3_mk_bv_sort(c, 64);
            etag = Z3_mk_fresh_const(c, "tag", esort);
            if (freshlog) freshlog->push_back(etag);
            st.pc.push_back(Z3_mk_bvult(c, etag, Z3_mk_unsigned_int64(c, (uint64_t)en->variants.size(), esort)));
        }
        auto before = st;
        auto mkint = [&](int64_t v) {
            return uns ? Z3_mk_unsigned_int64(c, (uint64_t)v, svsort)
                       : Z3_mk_int64(c, v, svsort);
        };
        auto andall = [&](const vector<Z3_ast> &xs) -> Z3_ast {
            if (xs.empty()) return Z3_mk_true(c);
            if (xs.size() == 1) return xs[0];
            return Z3_mk_and(c, (unsigned)xs.size(), xs.data());
        };
        struct ArmRes { Z3_ast guard; State st; size_t basepc; Z3_ast val; };
        vector<ArmRes> surv;
        vector<Z3_ast> negated;
        bool any_pruned_arm = false;
        pair<int, int> pruned_arm_loc = { 0, 0 };
        auto allguarded = isint || etag != nullptr;
        for (auto &arm : m->arms) {
            Z3_ast cond = nullptr;
            if (arm.pat.kind == P_WILDCARD) {
                cond = Z3_mk_true(c);
            } else if (isint) {
                vector<Z3_ast> disj;
                for (auto &r : arm.ranges) {
                    if (r.lo == r.hi) disj.push_back(Z3_mk_eq(c, sv, mkint(r.lo)));
                    else disj.push_back(And(
                        uns ? Z3_mk_bvuge(c, sv, mkint(r.lo)) : Z3_mk_bvsge(c, sv, mkint(r.lo)),
                        uns ? Z3_mk_bvule(c, sv, mkint(r.hi)) : Z3_mk_bvsle(c, sv, mkint(r.hi))));
                }
                if (disj.size() == 1) cond = disj[0];
                else if (disj.size() > 1) cond = Z3_mk_or(c, (unsigned)disj.size(), disj.data());
            } else if (etag && en) {
                vector<Z3_ast> disj;
                for (auto *v : arm.variants) {
                    auto vi = en->VariantIndex(v);
                    disj.push_back(Z3_mk_eq(c, etag, Z3_mk_unsigned_int64(c, (uint64_t)vi, esort)));
                }
                if (disj.size() == 1) cond = disj[0];
                else if (disj.size() > 1) cond = Z3_mk_or(c, (unsigned)disj.size(), disj.data());
            }
            st = before;
            if (arm.binder) {
                EraseVar(arm.binder);
                st.alias.erase(arm.binder);
            }
            for (auto cap : arm.captures) {
                EraseVar(cap);
                st.alias.erase(cap);
            }
            vector<Z3_ast> gparts = negated;
            if (arm.pat.kind != P_WILDCARD && IsBool(cond)) gparts.push_back(cond);
            for (auto g : gparts) st.pc.push_back(g);
            if (arm.guard) {
                auto gc = E(arm.guard);
                if (IsBool(gc)) {
                    gparts.push_back(gc);
                    st.pc.push_back(gc);
                } else {
                    allguarded = false;
                }
            }
            auto guard = allguarded ? andall(gparts) : nullptr;
            auto basepc = st.pc.size();
            Z3_ast av = nullptr;
            auto agoes = Branch(arm.body, av);
            if (av && arm.body) av = WidenTo(av, arm.body, m->exprtype);
            if (agoes) surv.push_back({ guard, st, basepc, av });
            else if (st.pruned_by_abort) {
                any_pruned_arm = true;
                if (pruned_arm_loc.second == 0) pruned_arm_loc = st.prune_loc;
            }
            if (arm.guard) {
                // Guarded arm: only narrow complement if guard was pure & expressible
                // (`!(pat && guard)`), else stay sound by not narrowing.
                auto gc = IsBool(gparts.empty() ? nullptr : gparts.back()) &&
                          (arm.pat.kind == P_WILDCARD ? gparts.size() > negated.size()
                                                      : gparts.size() > negated.size() + 1)
                              ? gparts.back() : nullptr;
                if (gc && (arm.pat.kind == P_WILDCARD || IsBool(cond))) {
                    auto both = arm.pat.kind == P_WILDCARD ? gc : And(cond, gc);
                    negated.push_back(Z3_mk_not(c, both));
                } else {
                    allguarded = false;
                }
            } else if (arm.pat.kind != P_WILDCARD) {
                if (IsBool(cond)) negated.push_back(Z3_mk_not(c, cond));
                else allguarded = false;
            }
        }
        if (surv.empty()) {
            if (any_pruned_arm) { st.pruned_by_abort = true; st.prune_loc = pruned_arm_loc; }
            goes = false;
            return nullptr;
        }
        if (surv.size() == 1) {
            if (any_pruned_arm) {
                for (size_t gi = before.pc.size(); gi < surv[0].basepc; gi++)
                    surv[0].st.unproved_assert_pc_ids[gi] = pruned_arm_loc;
            }
            st = std::move(surv[0].st);
            return surv[0].val;
        }
        State ms;
        ms.pc = before.pc;
        ms.pc_lines = before.pc_lines;
        ms.unproved_assert_pc_ids = before.unproved_assert_pc_ids;
        ms.has_uf = before.has_uf;
        for (auto &a : surv) if (a.st.has_uf) ms.has_uf = true;
        if (allguarded && surv.size() < m->arms.size()) {
            vector<Z3_ast> sgs;
            for (auto &a : surv) sgs.push_back(a.guard);
            size_t disj_idx = ms.pc.size();
            ms.pc.push_back(Z3_mk_or(c, (unsigned)sgs.size(), sgs.data()));
            if (any_pruned_arm) ms.unproved_assert_pc_ids[disj_idx] = pruned_arm_loc;
        }
        for (auto &a : surv) {
            if (allguarded && a.st.pc.size() > a.basepc) {
                vector<Z3_ast> clean_c, tainted_c;
                pair<int, int> tloc = { 0, 0 };
                for (size_t i = a.basepc; i < a.st.pc.size(); i++) {
                    auto it = a.st.unproved_assert_pc_ids.find(i);
                    if (it != a.st.unproved_assert_pc_ids.end()) {
                        if (tainted_c.empty()) tloc = it->second;
                        tainted_c.push_back(a.st.pc[i]);
                    } else {
                        clean_c.push_back(a.st.pc[i]);
                    }
                }
                if (!clean_c.empty())
                    ms.pc.push_back(Z3_mk_implies(c, a.guard, Z3_mk_and(c, (unsigned)clean_c.size(), clean_c.data())));
                if (!tainted_c.empty()) {
                    size_t dst_idx = ms.pc.size();
                    ms.pc.push_back(Z3_mk_implies(c, a.guard, Z3_mk_and(c, (unsigned)tainted_c.size(), tainted_c.data())));
                    ms.unproved_assert_pc_ids[dst_idx] = tloc;
                }
            }
        }
        auto merge_map = [&](auto getmap, auto &dst) {
            auto &first = getmap(surv[0].st);
            for (auto &[v, x0] : first) {
                auto same = true, ok = true;
                auto s0 = Z3_get_sort(c, x0);
                for (size_t k = 1; k < surv.size(); k++) {
                    auto &mp = getmap(surv[k].st);
                    auto it = mp.find(v);
                    if (it == mp.end() || Z3_get_sort(c, it->second) != s0) { ok = false; break; }
                    if (it->second != x0) same = false;
                }
                if (!ok) continue;
                if (same) { dst[v] = x0; continue; }
                if (!allguarded) continue;
                auto acc = getmap(surv.back().st).at(v);
                for (size_t k = surv.size() - 1; k-- > 0;)
                    acc = Z3_mk_ite(c, surv[k].guard, getmap(surv[k].st).at(v), acc);
                dst[v] = acc;
            }
        };
        merge_map([](State &s) -> auto & { return s.vals; }, ms.vals);
        merge_map([](State &s) -> auto & { return s.lens; }, ms.lens);
        merge_map([](State &s) -> auto & { return s.flens; }, ms.flens);
        merge_map([](State &s) -> auto & { return s.fields; }, ms.fields);
        merge_map([](State &s) -> auto & { return s.arrs; }, ms.arrs);
        merge_map([](State &s) -> auto & { return s.u128s; }, ms.u128s);
        merge_map([](State &s) -> auto & { return s.farrs; }, ms.farrs);
        for (auto &[k, h0] : surv[0].st.arr_hulls) {
            ArrayValHull acc = h0;
            bool ok = true;
            for (size_t i = 1; i < surv.size(); i++) {
                auto it = surv[i].st.arr_hulls.find(k);
                if (it == surv[i].st.arr_hulls.end() || !JoinArrHull(acc, it->second, acc)) { ok = false; break; }
            }
            if (ok) ms.arr_hulls[k] = acc;
        }
        for (auto &[v, a0] : surv[0].st.alias) {
            auto same = true;
            for (size_t k = 1; k < surv.size(); k++) {
                auto it = surv[k].st.alias.find(v);
                if (it == surv[k].st.alias.end() || it->second != a0) { same = false; break; }
            }
            if (same) ms.alias[v] = a0;
        }
        st = std::move(ms);
        if (surv[0].val) {
            auto same = true, ok = true;
            auto s0 = Z3_get_sort(c, surv[0].val);
            for (size_t k = 1; k < surv.size(); k++) {
                if (!surv[k].val || Z3_get_sort(c, surv[k].val) != s0) { ok = false; break; }
                if (surv[k].val != surv[0].val) same = false;
            }
            if (ok && same) return surv[0].val;
            if (ok && allguarded) {
                auto acc = surv.back().val;
                for (size_t k = surv.size() - 1; k-- > 0;)
                    acc = Z3_mk_ite(c, surv[k].guard, surv[k].val, acc);
                return acc;
            }
        }
        return nullptr;
    }

    // A bounds check BCE kept: proved from the path's facts (requires, invariants, loop
    // ranges), codegen drops it, and a loop without kept checks can vectorize
    // (research_simd_parallel.md). Kept, it holds after: the program aborts otherwise.
    int idxtotal = 0, idxproved = 0;
    int poptotal = 0, popproved = 0;
    int slicetotal = 0, sliceproved = 0;
    int assertproved = 0;
    SliceExpr *lastslice = nullptr;
    Z3_ast lastslicelen = nullptr;
    map<pair<int, int>, pair<int, int>> idxlines;   // (file, line) -> (proved, kept), for z3: annotations

    // Strict allowlist of total, trap-free, control-flow-free expressions safe to drop when B_ASSERT is proved.
    bool IsSideEffectFree(Node *n) {
        if (!n) return false;
        switch (n->nkind) {
            case NK_IntLit: case NK_BoolLit: case NK_Ident: return true;
            case NK_Unary: {
                auto u = static_cast<Unary *>(n);
                if (u->op == T_MINUS) {
                    auto t = u->exprtype;
                    if (!t || !IsIntT(t) || !IsUnsigned(t->intstorage)) return false;
                }
                return IsSideEffectFree(u->child);
            }
            case NK_AsCast: {
                auto ac = static_cast<AsCast *>(n);
                if (ac->totype && ac->totype->ix && !ac->nobc) return false;
                if (!ac->unchecked) {
                    auto ft = ac->child ? ac->child->exprtype : nullptr;
                    auto tt = ac->totype ? ac->totype : ac->exprtype;
                    if (!ft || !tt) return false;
                    if (ft->kind == TY_BOOL && IsIntT(tt)) { /* total */ }
                    else if (IsIntT(ft) && tt->kind == TY_FLT) { /* total */ }
                    else if (IsIntT(ft) && IsIntT(tt)) {
                        auto fu = IsUnsigned(ft->intstorage), tu = IsUnsigned(tt->intstorage);
                        auto fb = IntBits(ft->intstorage), tb = IntBits(tt->intstorage);
                        bool total = (fu == tu && tb >= fb) || (fu && !tu && tb > fb);
                        if (!total) return false;
                    } else {
                        return false;
                    }
                }
                return IsSideEffectFree(ac->child);
            }
            case NK_Binary: {
                auto b = static_cast<Binary *>(n);
                if (b->op == T_DIV || b->op == T_MOD) return false;
                if ((b->op == T_PLUS || b->op == T_MINUS || b->op == T_MUL) &&
                    b->exprtype && IsIntT(b->exprtype) && !IsUnsigned(b->exprtype->intstorage) && !b->nochk)
                    return false;
                return IsSideEffectFree(b->left) && IsSideEffectFree(b->right);
            }
            case NK_Dot: {
                auto d = static_cast<Dot *>(n);
                if (!d->IsField() && d->member != B_LEN && d->member != B_CAP) return false;
                return IsSideEffectFree(d->obj);
            }
            case NK_Index: {
                auto ix = static_cast<Index *>(n);
                return ix->nobc && IsSideEffectFree(ix->obj) && IsSideEffectFree(ix->idx);
            }
            case NK_Call: {
                auto cl = static_cast<Call *>(n);
                if (cl->builtin < 0 && cl->spec && cl->spec->sf && cl->spec->sf->ns.empty() &&
                    ast.StdlibFile(cl->spec->sf->line.fileidx) &&
                    (cl->spec->sf->name == "u128_eq" || cl->spec->sf->name == "u128_lt" ||
                     cl->spec->sf->name == "u128_le" || cl->spec->sf->name == "u128_cmp" ||
                     cl->spec->sf->name == "u128_add" || cl->spec->sf->name == "u128_sub" ||
                     cl->spec->sf->name == "u128_mul" || cl->spec->sf->name == "u128_zero" ||
                     cl->spec->sf->name == "u128_from")) {
                    for (auto a : cl->args) if (!IsSideEffectFree(a)) return false;
                    return true;
                }
                return false;
            }
            case NK_InlineBlock: {
                auto ib = static_cast<InlineBlock *>(n);
                if (ib->spec && ib->spec->sf && ib->spec->sf->ns.empty() &&
                    ast.StdlibFile(ib->spec->sf->line.fileidx) &&
                    (ib->spec->sf->name == "u128_eq" || ib->spec->sf->name == "u128_lt" ||
                     ib->spec->sf->name == "u128_le" || ib->spec->sf->name == "u128_cmp" ||
                     ib->spec->sf->name == "u128_add" || ib->spec->sf->name == "u128_sub" ||
                     ib->spec->sf->name == "u128_mul" || ib->spec->sf->name == "u128_zero" ||
                     ib->spec->sf->name == "u128_from")) {
                    if (!ib->body) return false;
                    for (auto s0 : ib->body->stmts) {
                        if (auto d = Is<VarDecl>(s0); d && d->inline_arg) {
                            for (auto ini : d->inits) if (!IsSideEffectFree(ini)) return false;
                        } else break;
                    }
                    return true;
                }
                return false;
            }
            default: return false;
        }
    }

    void ProveBound(Node *n, bool &nobc, Z3_ast cond, int &tot, int &prv) {
        if (dry || IsNoBc(n, nobc) || !WantBoundNode(n)) return;
        tot++;
        auto ok = Query(cond, nullptr) == 0;
        if (ok) { MarkNoBc(n, nobc); prv++; }
        auto &l = n->Origin()->line;
        auto &o = idxlines[{ l.fileidx, l.line }];
        (ok ? o.first : o.second)++;
    }

    Z3_ast IndexCheck(Index *ix) {
        auto i = To64(E(ix->idx), ix->idx);
        auto t = ix->obj->exprtype;
        if (t && t->kind == TY_REF && t->ref) t = t->ref->sub;
        if (ix->nobc || !IsBv(i) || !t || (t->kind != TY_ARRAY && t->kind != TY_SLICE)) return i;
        auto len = LenOfExpr(ix->obj);
        if (!len) return i;
        auto in = And(Z3_mk_bvsge(c, i, Z3_mk_int64(c, 0, Z3_get_sort(c, i))), Z3_mk_bvslt(c, i, len));
        ProveBound(ix, ix->nobc, in, idxtotal, idxproved);
        PushPcWithAdmitPropagation(in, false, 0, 0);
        return i;
    }

    void SliceCheck(SliceExpr *se) {
        Z3_ast len = CanLenObj(se->obj) ? LenOfExpr(se->obj) : nullptr;
        if (!len) E(se->obj);
        auto bv64 = Z3_mk_bv_sort(c, 64);
        auto zero = Z3_mk_int64(c, 0, bv64);
        auto lo_raw = se->lo ? To64(E(se->lo), se->lo) : zero;
        auto hi_raw = se->hi ? To64(E(se->hi), se->hi) : len;
        // End-relative `^k` bounds are conservatively skipped rather than misread as 0-based.
        if (se->lo_from_end || se->hi_from_end || !len || !IsBv(lo_raw) || !IsBv(hi_raw)) return;
        auto in = And(And(Z3_mk_bvsge(c, lo_raw, zero), Z3_mk_bvsle(c, lo_raw, hi_raw)),
                      Z3_mk_bvsle(c, hi_raw, len));
        ProveBound(se, se->nobc, in, slicetotal, sliceproved);
        PushPcWithAdmitPropagation(in, false, 0, 0);
        lastslice = se;
        lastslicelen = Z3_mk_bvsub(c, hi_raw, lo_raw);
    }

    // In-process + on-disk SMT verification-condition cache keyed by
    // (Z3 version, rlimit, want_model, canonical solver assertions).
    struct VcCacheEntry { int code = 0; string payload; uint64_t rl_used = 0; };
    unordered_map<string, VcCacheEntry> vc_cache;

    void RecordRlimitStat(uint64_t used) {
        if (!cur || !cur->sf || dry || rlimit == 0) return;
        auto &fs = fn_z3_stats[cur];
        if (fs.name.empty()) {
            fs.name = string(cur->sf->qname);
            fs.file = cur->sf->line.fileidx;
            fs.line = cur->sf->line.line;
        }
        fs.queries++;
        fs.total_rl += used;
        if (used > fs.max_rl) fs.max_rl = used;
        if ((spec_audit || z3_stats) && !fs.warned && used * 10 > (uint64_t)rlimit * 7) {
            fs.warned = true;
            rlimit_headroom_warns++;
            vitems.push_back({ fs.file, fs.line, cur->sf->line.col,
                               "goose/z3/rlimit-headroom", "warning",
                               cat("Z3 rlimit headroom >70% in ", fs.name, " (", used, "/", rlimit,
                                   " = ", (used * 100 / rlimit), "%)") });
        }
    }

    static uint64_t ReadSolverRlimit(Z3_context ctx, Z3_solver slv) {
        uint64_t out_rl = 0;
        auto zst = Z3_solver_get_statistics(ctx, slv);
        Z3_stats_inc_ref(ctx, zst);
        unsigned n = Z3_stats_size(ctx, zst);
        for (unsigned i = 0; i < n; i++) {
            const char *k = Z3_stats_get_key(ctx, zst, i);
            if (k && strcmp(k, "rlimit count") == 0) {
                out_rl = Z3_stats_is_uint(ctx, zst, i)
                             ? (uint64_t)Z3_stats_get_uint_value(ctx, zst, i)
                             : (uint64_t)Z3_stats_get_double_value(ctx, zst, i);
                break;
            }
        }
        Z3_stats_dec_ref(ctx, zst);
        return out_rl;
    }

    void PushPcWithExplicitTaint(Z3_ast fact, bool tainted, pair<int, int> loc) {
        size_t idx = st.pc.size();
        st.pc.push_back(fact);
        if (loc.second > 0) st.pc_lines[idx] = loc;
        if (tainted) st.unproved_assert_pc_ids[idx] = loc;
    }

    void PushPcWithAdmitPropagation(Z3_ast fact, bool force_unproved, int fileidx, int line) {
        bool tainted = false;
        pair<int, int> tloc = { fileidx, line };
        if (force_unproved) {
            tainted = true;
        } else if (!st.unproved_assert_pc_ids.empty() && !ProvedWithoutUnprovedAsserts(fact)) {
            tainted = true;
            tloc = st.unproved_assert_pc_ids.begin()->second;
        }
        size_t idx = st.pc.size();
        st.pc.push_back(fact);
        if (line > 0) st.pc_lines[idx] = { fileidx, line };
        if (tainted) st.unproved_assert_pc_ids[idx] = tloc;
    }

    // CP-138d: O(V+E) wide-BV (>64 bit) check before creating a second Z3 context.
    bool HasWideBv(const vector<Z3_ast> &asserts, Z3_ast neg_goal) const {
        unordered_set<Z3_ast> vis;
        vector<Z3_ast> stk;
        stk.reserve(asserts.size() + 1);
        for (auto a : asserts) if (a) stk.push_back(a);
        if (neg_goal) stk.push_back(neg_goal);
        while (!stk.empty()) {
            auto e = stk.back();
            stk.pop_back();
            if (!vis.insert(e).second) continue;
            auto srt = Z3_get_sort(c, e);
            if (Z3_get_sort_kind(c, srt) == Z3_BV_SORT && Z3_get_bv_sort_size(c, srt) > 64) return true;
            if (Z3_get_ast_kind(c, e) == Z3_APP_AST) {
                auto app = Z3_to_app(c, e);
                unsigned na = Z3_get_app_num_args(c, app);
                for (unsigned i = 0; i < na; i++) stk.push_back(Z3_get_app_arg(c, app, i));
            }
        }
        return false;
    }

    // CP-138d: Deterministic Cone-of-Influence (COI) slice of `pc` relative to `neg_goal`.
    // Returns indices into `pc` reachable via shared 0-arity symbols (plus 0-symbol conjuncts).
    vector<int> SlicePcByCoi(const vector<Z3_ast> &pc, Z3_ast neg_goal) const {
        auto collect_syms = [&](Z3_ast root, unordered_set<Z3_ast> &out_s) {
            unordered_set<Z3_ast> vis;
            vector<Z3_ast> stk = { root };
            while (!stk.empty()) {
                auto e = stk.back();
                stk.pop_back();
                if (!e || !vis.insert(e).second) continue;
                if (Z3_get_ast_kind(c, e) == Z3_APP_AST) {
                    auto app = Z3_to_app(c, e);
                    unsigned na = Z3_get_app_num_args(c, app);
                    if (na == 0) {
                        auto dk = Z3_get_decl_kind(c, Z3_get_app_decl(c, app));
                        if (dk == Z3_OP_UNINTERPRETED) out_s.insert(e);
                    } else {
                        for (unsigned i = 0; i < na; i++) stk.push_back(Z3_get_app_arg(c, app, i));
                    }
                }
            }
        };
        unordered_set<Z3_ast> reach;
        collect_syms(neg_goal, reach);
        vector<unordered_set<Z3_ast>> psyms(pc.size());
        vector<uint8_t> kept(pc.size(), 0);
        for (size_t i = 0; i < pc.size(); i++) {
            collect_syms(pc[i], psyms[i]);
            if (psyms[i].empty()) kept[i] = 1;
        }
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t i = 0; i < pc.size(); i++) {
                if (kept[i]) continue;
                bool hit = false;
                for (auto sym : psyms[i]) if (reach.count(sym)) { hit = true; break; }
                if (hit) {
                    kept[i] = 1;
                    for (auto sym : psyms[i]) reach.insert(sym);
                    changed = true;
                }
            }
        }
        vector<int> idxs;
        idxs.reserve(pc.size());
        for (size_t i = 0; i < pc.size(); i++) if (kept[i]) idxs.push_back((int)i);
        return idxs;
    }

    // Track 39B-F*: Exact sound modular-Int (QF_LIA) UNSAT solver for wide BV128/U256 arithmetic.
    // Translates bitvector add/sub/unsigned-cmp/concat/extract/zero_ext bit-exactly to [0, 2^W),
    // and sounds-abstracts any bitwise/non-linear leaf to a fresh bounded Int (ONLY accepts UNSAT!).
    int TryBvToModInt(const vector<Z3_ast> &asserts, Z3_ast neg_goal, unsigned rl_cap,
                      uint64_t &rl_out, unsigned seed = 0, vector<int> *core_out = nullptr) {
        rl_out = 0;
        if (!HasWideBv(asserts, neg_goal)) return 2;
        auto mcfg = Z3_mk_config();
        auto mc = Z3_mk_context(mcfg);
        Z3_del_config(mcfg);
        Z3_set_error_handler(mc, [](Z3_context, Z3_error_code) {});
        auto int_s = Z3_mk_int_sort(mc);
        auto pow2_str = [](unsigned w) -> string {
            if (w == 64) return "18446744073709551616";
            if (w == 128) return "340282366920938463463374607431768211456";
            if (w < 64) return to_string(1ull << w);
            // Compute exact decimal 2^w for 64 < w <= 128.
            vector<uint32_t> dig = { 1 };
            for (unsigned i = 0; i < w; i++) {
                uint32_t carry = 0;
                for (auto &d : dig) { uint32_t v = d * 2 + carry; d = v % 10; carry = v / 10; }
                if (carry) dig.push_back(carry);
            }
            string s;
            for (auto it = dig.rbegin(); it != dig.rend(); ++it) s.push_back((char)('0' + *it));
            return s;
        };
        auto mk_pow2 = [&](unsigned w) -> Z3_ast {
            return Z3_mk_numeral(mc, pow2_str(w).c_str(), int_s);
        };
        vector<Z3_ast> range_ax;
        unordered_map<Z3_ast, Z3_ast> memo;
        int fresh_id = 0;
        bool has_wide_bv = false;
        auto fresh_bounded = [&](unsigned w, uint64_t hi_mask = 0, bool has_hi = false) -> Z3_ast {
            auto v = Z3_mk_const(mc, Z3_mk_string_symbol(mc, cat("__mi_", fresh_id++).c_str()), int_s);
            range_ax.push_back(Z3_mk_ge(mc, v, Z3_mk_int64(mc, 0, int_s)));
            if (has_hi)
                range_ax.push_back(Z3_mk_le(mc, v, Z3_mk_unsigned_int64(mc, hi_mask, int_s)));
            else
                range_ax.push_back(Z3_mk_lt(mc, v, mk_pow2(w)));
            return v;
        };
        function<Z3_ast(Z3_ast)> tr = [&](Z3_ast e) -> Z3_ast {
            if (!e) return nullptr;
            if (auto it = memo.find(e); it != memo.end()) return it->second;
            auto k = Z3_get_ast_kind(c, e);
            if (k == Z3_NUMERAL_AST) {
                auto srt = Z3_get_sort(c, e);
                if (Z3_get_sort_kind(c, srt) != Z3_BV_SORT) return nullptr;
                unsigned w = Z3_get_bv_sort_size(c, srt);
                if (w > 128) return nullptr;
                if (w > 64) has_wide_bv = true;
                auto res = Z3_mk_numeral(mc, Z3_get_numeral_string(c, e), int_s);
                return memo[e] = res;
            }
            if (k != Z3_APP_AST) return nullptr;
            auto app = Z3_to_app(c, e);
            auto decl = Z3_get_app_decl(c, app);
            auto dk = Z3_get_decl_kind(c, decl);
            unsigned na = Z3_get_app_num_args(c, app);
            auto esrt = Z3_get_sort(c, e);
            auto esk = Z3_get_sort_kind(c, esrt);
            unsigned ew = esk == Z3_BV_SORT ? Z3_get_bv_sort_size(c, esrt) : 0;
            if (ew > 128) return nullptr;
            if (ew > 64) has_wide_bv = true;
            if (dk == Z3_OP_TRUE) return memo[e] = Z3_mk_true(mc);
            if (dk == Z3_OP_FALSE) return memo[e] = Z3_mk_false(mc);
            if (dk == Z3_OP_UNINTERPRETED && na == 0) {
                if (esk == Z3_BOOL_SORT)
                    return memo[e] = Z3_mk_const(mc, Z3_mk_string_symbol(mc, cat("__mb_", fresh_id++).c_str()), Z3_mk_bool_sort(mc));
                if (esk == Z3_BV_SORT)
                    return memo[e] = fresh_bounded(ew);
                return nullptr;
            }
            if (dk == Z3_OP_NOT && na == 1) {
                auto a = tr(Z3_get_app_arg(c, app, 0));
                return a ? (memo[e] = Z3_mk_not(mc, a)) : nullptr;
            }
            if ((dk == Z3_OP_AND || dk == Z3_OP_OR) && na >= 1) {
                vector<Z3_ast> args(na);
                for (unsigned i = 0; i < na; i++) { args[i] = tr(Z3_get_app_arg(c, app, i)); if (!args[i]) return nullptr; }
                return memo[e] = (dk == Z3_OP_AND ? Z3_mk_and(mc, na, args.data()) : Z3_mk_or(mc, na, args.data()));
            }
            if ((dk == Z3_OP_IMPLIES || dk == Z3_OP_IFF || dk == Z3_OP_XOR) && na == 2) {
                auto a = tr(Z3_get_app_arg(c, app, 0)), b = tr(Z3_get_app_arg(c, app, 1));
                if (!a || !b) return nullptr;
                if (dk == Z3_OP_IMPLIES) return memo[e] = Z3_mk_implies(mc, a, b);
                if (dk == Z3_OP_IFF) return memo[e] = Z3_mk_iff(mc, a, b);
                return memo[e] = Z3_mk_xor(mc, a, b);
            }
            if (dk == Z3_OP_ITE && na == 3) {
                auto cc = tr(Z3_get_app_arg(c, app, 0)), t = tr(Z3_get_app_arg(c, app, 1)), f = tr(Z3_get_app_arg(c, app, 2));
                if (!cc || !t || !f) return nullptr;
                return memo[e] = Z3_mk_ite(mc, cc, t, f);
            }
            if (dk == Z3_OP_EQ && na == 2) {
                auto a = tr(Z3_get_app_arg(c, app, 0)), b = tr(Z3_get_app_arg(c, app, 1));
                if (!a || !b) return nullptr;
                return memo[e] = Z3_mk_eq(mc, a, b);
            }
            if ((dk == Z3_OP_ULEQ || dk == Z3_OP_ULT || dk == Z3_OP_UGEQ || dk == Z3_OP_UGT) && na == 2) {
                auto a = tr(Z3_get_app_arg(c, app, 0)), b = tr(Z3_get_app_arg(c, app, 1));
                if (!a || !b) return nullptr;
                if (dk == Z3_OP_ULEQ) return memo[e] = Z3_mk_le(mc, a, b);
                if (dk == Z3_OP_ULT)  return memo[e] = Z3_mk_lt(mc, a, b);
                if (dk == Z3_OP_UGEQ) return memo[e] = Z3_mk_ge(mc, a, b);
                return memo[e] = Z3_mk_gt(mc, a, b);
            }
            if (dk == Z3_OP_BADD && na == 2) {
                auto a = tr(Z3_get_app_arg(c, app, 0)), b = tr(Z3_get_app_arg(c, app, 1));
                if (!a || !b) return nullptr;
                Z3_ast ab[2] = { a, b };
                auto sum = Z3_mk_add(mc, 2, ab);
                auto mod = mk_pow2(ew);
                Z3_ast sub[2] = { sum, mod };
                return memo[e] = Z3_mk_ite(mc, Z3_mk_lt(mc, sum, mod), sum, Z3_mk_sub(mc, 2, sub));
            }
            if (dk == Z3_OP_BSUB && na == 2) {
                auto a = tr(Z3_get_app_arg(c, app, 0)), b = tr(Z3_get_app_arg(c, app, 1));
                if (!a || !b) return nullptr;
                Z3_ast ab[2] = { a, b };
                auto diff = Z3_mk_sub(mc, 2, ab);
                Z3_ast addm[2] = { diff, mk_pow2(ew) };
                return memo[e] = Z3_mk_ite(mc, Z3_mk_ge(mc, a, b), diff, Z3_mk_add(mc, 2, addm));
            }
            if (dk == Z3_OP_ZERO_EXT && na == 1) {
                auto a = tr(Z3_get_app_arg(c, app, 0));
                return a ? (memo[e] = a) : nullptr;
            }
            if (dk == Z3_OP_CONCAT && na == 2) {
                auto a0 = Z3_get_app_arg(c, app, 0), a1 = Z3_get_app_arg(c, app, 1);
                auto hi = tr(a0), lo = tr(a1);
                if (!hi || !lo) return nullptr;
                unsigned lw = Z3_get_bv_sort_size(c, Z3_get_sort(c, a1));
                Z3_ast mul[2] = { hi, mk_pow2(lw) };
                Z3_ast add[2] = { Z3_mk_mul(mc, 2, mul), lo };
                return memo[e] = Z3_mk_add(mc, 2, add);
            }
            if (dk == Z3_OP_EXTRACT && na == 1) {
                auto src = Z3_get_app_arg(c, app, 0);
                unsigned hi_b = (unsigned)Z3_get_decl_int_parameter(c, decl, 0);
                unsigned lo_b = (unsigned)Z3_get_decl_int_parameter(c, decl, 1);
                unsigned sw = Z3_get_bv_sort_size(c, Z3_get_sort(c, src));
                auto a = tr(src);
                if (!a) return nullptr;
                if (lo_b == 0 && hi_b + 1 == sw) return memo[e] = a;
                Z3_ast q = lo_b > 0 ? Z3_mk_div(mc, a, mk_pow2(lo_b)) : a;
                if (hi_b + 1 == sw) return memo[e] = q;
                return memo[e] = Z3_mk_mod(mc, q, mk_pow2(hi_b - lo_b + 1));
            }
            // Sound over-approximation for bitwise BV leaves (e.g. `x & 65535`, `x ^ k`, `x >> 16`):
            // fresh bounded Int in [0, mask] (or [0, 2^W)) — strictly preserves UNSAT soundness!
            if (esk == Z3_BV_SORT && ew <= 64) {
                if (dk == Z3_OP_BAND && na == 2) {
                    auto rarg = Z3_get_app_arg(c, app, 1);
                    uint64_t mask = 0;
                    if (Z3_get_ast_kind(c, rarg) == Z3_NUMERAL_AST && Z3_get_numeral_uint64(c, rarg, &mask))
                        return memo[e] = fresh_bounded(ew, mask, true);
                }
                return memo[e] = fresh_bounded(ew);
            }
            return nullptr;
        };
        vector<Z3_ast> ma;
        for (auto a : asserts) {
            auto ta = tr(a);
            if (!ta) { Z3_del_context(mc); return 2; }
            ma.push_back(ta);
        }
        auto tng = tr(neg_goal);
        if (!tng || !has_wide_bv) { Z3_del_context(mc); return 2; }
        auto ms = Z3_mk_solver_for_logic(mc, Z3_mk_string_symbol(mc, "QF_LIA"));
        Z3_solver_inc_ref(mc, ms);
        auto mp = Z3_mk_params(mc);
        Z3_params_inc_ref(mc, mp);
        Z3_params_set_uint(mc, mp, Z3_mk_string_symbol(mc, "rlimit"), rl_cap);
        if (seed > 0) {
            Z3_params_set_uint(mc, mp, Z3_mk_string_symbol(mc, "random_seed"), seed);
            Z3_params_set_uint(mc, mp, Z3_mk_string_symbol(mc, "smt.random_seed"), seed);
        }
        Z3_solver_set_params(mc, ms, mp);
        for (auto ax : range_ax) Z3_solver_assert(mc, ms, ax);
        if (seed > 0 && !ma.empty()) {
            auto perm = QuakePerm(ma.size(), seed);
            if (seed & 1u) Z3_solver_assert(mc, ms, tng);
            for (size_t idx : perm) Z3_solver_assert(mc, ms, ma[idx]);
            if (!(seed & 1u)) Z3_solver_assert(mc, ms, tng);
        } else {
            for (auto a : ma) Z3_solver_assert(mc, ms, a);
            Z3_solver_assert(mc, ms, tng);
        }
        auto mr = Z3_solver_check(mc, ms);
        rl_out = ReadSolverRlimit(mc, ms);
        bool ok_ctx = (Z3_get_error_code(mc) == Z3_OK);
        if (mr == Z3_L_FALSE && ok_ctx && core_out) {
            core_out->clear();
            auto cms = Z3_mk_solver_for_logic(mc, Z3_mk_string_symbol(mc, "QF_LIA"));
            Z3_solver_inc_ref(mc, cms);
            auto cmp = Z3_mk_params(mc);
            Z3_params_inc_ref(mc, cmp);
            Z3_params_set_uint(mc, cmp, Z3_mk_string_symbol(mc, "rlimit"), rl_cap);
            Z3_params_set_bool(mc, cmp, Z3_mk_string_symbol(mc, "core.minimize"), true);
            Z3_solver_set_params(mc, cms, cmp);
            for (auto ax : range_ax) Z3_solver_assert(mc, cms, ax);
            unordered_map<Z3_ast, int> mlit;
            auto bsort = Z3_mk_bool_sort(mc);
            for (size_t i = 0; i < ma.size(); i++) {
                auto lit = Z3_mk_const(mc, Z3_mk_string_symbol(mc, cat("__mi_uc_", i).c_str()), bsort);
                mlit[lit] = (int)i;
                Z3_solver_assert_and_track(mc, cms, ma[i], lit);
            }
            auto glit = Z3_mk_const(mc, Z3_mk_string_symbol(mc, "__mi_uc_goal"), bsort);
            mlit[glit] = -1;
            Z3_solver_assert_and_track(mc, cms, tng, glit);
            if (Z3_solver_check(mc, cms) == Z3_L_FALSE) {
                auto core = Z3_solver_get_unsat_core(mc, cms);
                Z3_ast_vector_inc_ref(mc, core);
                unsigned n = Z3_ast_vector_size(mc, core);
                for (unsigned j = 0; j < n; j++) {
                    auto a = Z3_ast_vector_get(mc, core, j);
                    if (auto it = mlit.find(a); it != mlit.end()) core_out->push_back(it->second);
                }
                Z3_ast_vector_dec_ref(mc, core);
            }
            Z3_params_dec_ref(mc, cmp);
            Z3_solver_dec_ref(mc, cms);
        }
        Z3_params_dec_ref(mc, mp);
        Z3_solver_dec_ref(mc, ms);
        Z3_del_context(mc);
        return (mr == Z3_L_FALSE && ok_ctx) ? 0 : 2;
    }

    // Exact sound check: does `st.pc` WITHOUT `unproved_assert_pc_ids` still imply `cond`?
    bool ProvedWithoutUnprovedAsserts(Z3_ast cond) {
        if (st.unproved_assert_pc_ids.empty()) return true;
        vector<Z3_ast> clean_pc;
        clean_pc.reserve(st.pc.size());
        for (size_t i = 0; i < st.pc.size(); i++)
            if (!st.unproved_assert_pc_ids.count(i)) clean_pc.push_back(st.pc[i]);
        auto ng = Z3_mk_not(c, cond);
        uint64_t dummy_rl = 0;
        if (TryBvToModInt(clean_pc, ng, min(rlimit, 200000u), dummy_rl) == 0) return true;
        bool use_qfbv = st.arrs.empty() && st.farrs.empty() && !st.has_uf;
        auto s = Z3_mk_solver_for_logic(c, use_qfbv ? qf_bv_sym : qf_aufbv_sym);
        Z3_solver_inc_ref(c, s);
        auto p = Z3_mk_params(c);
        Z3_params_inc_ref(c, p);
        Z3_params_set_uint(c, p, rlimit_sym, rlimit);
        Z3_solver_set_params(c, s, p);
        for (auto a : clean_pc) Z3_solver_assert(c, s, a);
        Z3_solver_assert(c, s, ng);
        auto r = Z3_solver_check(c, s);
        prev_ctx_rlimit = ReadSolverRlimit(c, s);
        Z3_params_dec_ref(c, p);
        Z3_solver_dec_ref(c, s);
        return r == Z3_L_FALSE;
    }

    // Does the path condition imply cond? 0 proved, 1 not (model: one the abstraction
    // allows), 2 unknown (rlimit). Primary proof ALWAYS uses non-tracked `Z3_solver_assert`
    // (plus exact modular-Int QF_LIA fast-path for wide BV128+) so `--verdict=claims|full`
    // never suffers tracking-literal bit-blasting slowdowns!
    void ExtractModelBindings(Z3_model zm, map<string, string> &out) {
        auto fmt_ast = [&](Z3_ast expr, bool is_unsigned) -> string {
            if (!expr) return "";
            Z3_ast ev = nullptr;
            if (!Z3_model_eval(c, zm, expr, true, &ev) || !ev) return "";
            if (IsBool(ev)) {
                auto bv = Z3_get_bool_value(c, ev);
                if (bv == Z3_L_TRUE) return "true";
                if (bv == Z3_L_FALSE) return "false";
                return "";
            }
            if (IsBv(ev)) {
                unsigned w = Width(ev);
                uint64_t uv = 0;
                if (Z3_get_numeral_uint64(c, ev, &uv)) {
                    if (!is_unsigned && w <= 64) {
                        if (w < 64 && (uv & (1ULL << (w - 1)))) uv |= (~0ULL << w);
                        return cat((int64_t)uv);
                    }
                    return cat(uv);
                }
                if (auto ns = Z3_get_numeral_string(c, ev)) return string(ns);
            }
            return "";
        };
        for (auto &[v, ast_v] : st.vals) {
            if (!v || v->name.empty() || v->name.rfind("__", 0) == 0) continue;
            auto vt = v->type;
            if (vt && vt->kind == TY_REF && vt->ref) vt = vt->ref->sub;
            bool uns = vt && IsIntT(vt) && IsUnsigned(vt->intstorage);
            auto s = fmt_ast(ast_v, uns);
            if (!s.empty()) out[string(v->name)] = std::move(s);
        }
        for (auto &[v, ast_l] : st.lens) {
            if (!v || v->name.empty() || v->name.rfind("__", 0) == 0) continue;
            auto s = fmt_ast(ast_l, false);
            if (!s.empty()) out[cat(v->name, ".len")] = std::move(s);
        }
        for (auto &[kf, ast_f] : st.fields) {
            auto v = kf.first;
            int fi = kf.second;
            if (!v || v->name.empty() || v->name.rfind("__", 0) == 0) continue;
            auto si = StructInstOf(v->type);
            if (!si || fi < 0 || fi >= (int)si->st->fields.size() || fi >= (int)si->ftypes.size()) continue;
            bool uns = si->ftypes[fi] && IsIntT(si->ftypes[fi]) && IsUnsigned(si->ftypes[fi]->intstorage);
            auto s = fmt_ast(ast_f, uns);
            if (!s.empty()) out[cat(v->name, ".", si->st->fields[fi].name)] = std::move(s);
        }
    }

    static vector<size_t> QuakePerm(size_t n, unsigned seed) {
        vector<size_t> perm(n);
        std::iota(perm.begin(), perm.end(), 0);
        if (seed == 1) std::reverse(perm.begin(), perm.end());
        else if (n > 1) {
            uint64_t rng = 0x9E3779B97F4A7C15ULL * (uint64_t)seed + 0xBF58476D1CE4E5B9ULL;
            for (size_t pi = n; pi-- > 1;) {
                rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
                size_t pj = (size_t)((rng * 0x2545F4914F6CDD1DULL) % (pi + 1));
                std::swap(perm[pi], perm[pj]);
            }
        }
        return perm;
    }

    static void FlattenAndAst(Z3_context ctx, Z3_ast a, vector<Z3_ast> &out, int depth = 0) {
        if (!a) return;
        if (depth < 16 && out.size() < 32 && Z3_get_ast_kind(ctx, a) == Z3_APP_AST) {
            auto app = Z3_to_app(ctx, a);
            if (Z3_get_decl_kind(ctx, Z3_get_app_decl(ctx, app)) == Z3_OP_AND) {
                unsigned na = Z3_get_app_num_args(ctx, app);
                for (unsigned ai = 0; ai < na; ai++) FlattenAndAst(ctx, Z3_get_app_arg(ctx, app, ai), out, depth + 1);
                return;
            }
        }
        out.push_back(a);
    }

    int Query(Z3_ast cond, string *model, vector<int> *core_out = nullptr, string *smt_hash_out = nullptr,
              bool track_stats = true, map<string, string> *bindings_out = nullptr, bool allow_split = true) {
        if (ast.cancel && ast.cancel->load(std::memory_order_relaxed)) throw Cancelled {};
        // Step 43-0 (CP-119): O(1) trivial-true / direct `st.pc` hit fast-path before solver creation!
        if (!smt_hash_out && !(z3_quake > 0 && track_stats && !dry)) {
            if (Z3_get_bool_value(c, cond) == Z3_L_TRUE) {
                if (core_out) *core_out = { -1 };
                if (track_stats) RecordRlimitStat(0);
                return 0;
            }
            int hit_idx = -1;
            bool hit_false = false;
            for (size_t i = 0; i < st.pc.size(); i++) {
                bool is_f = Z3_get_bool_value(c, st.pc[i]) == Z3_L_FALSE;
                if (st.pc[i] == cond || is_f) {
                    bool clean = !core_out || st.unproved_assert_pc_ids.find(i) == st.unproved_assert_pc_ids.end();
                    if (hit_idx < 0 || clean) { hit_idx = (int)i; hit_false = is_f; }
                    if (clean) break;
                }
            }
            if (hit_idx >= 0) {
                if (core_out) {
                    core_out->clear();
                    if (!hit_false) core_out->push_back(-1);
                    core_out->push_back(hit_idx);
                }
                if (track_stats) RecordRlimitStat(0);
                return 0;
            }
        }
        bool use_qfbv = st.arrs.empty() && st.farrs.empty() && !st.has_uf;
        auto ng = Z3_mk_not(c, cond);

        // CP-138d: Sound COI slice when st.pc has >= 8 conjuncts; if UNSAT, proven with exact mapped core!
        // On SAT/UNKNOWN, fall back transparently to full st.pc so dead-branch completeness is 100% preserved.
        vector<int> coi_idxs;
        vector<Z3_ast> eff_pc;
        bool using_coi = false;
        if (st.pc.size() >= 8) {
            coi_idxs = SlicePcByCoi(st.pc, ng);
            if (coi_idxs.size() < st.pc.size()) {
                eff_pc.reserve(coi_idxs.size());
                for (int idx : coi_idxs) eff_pc.push_back(st.pc[(size_t)idx]);
                using_coi = true;
            }
        }
        auto run_query_pc = [&](const vector<Z3_ast> &qpc, const vector<int> *idx_map, bool is_coi_try) -> int {
            auto s = Z3_mk_solver_for_logic(c, use_qfbv ? qf_bv_sym : qf_aufbv_sym);
            Z3_solver_inc_ref(c, s);
            auto p = Z3_mk_params(c);
            Z3_params_inc_ref(c, p);
            Z3_params_set_uint(c, p, rlimit_sym, rlimit);
            Z3_solver_set_params(c, s, p);
            for (auto a : qpc) Z3_solver_assert(c, s, a);
            Z3_solver_assert(c, s, ng);

            bool need_smt_str = (smt_hash_out != nullptr) || !cache_dir.empty() || !dump_smt_dir.empty();
            string_view smt_sv;
            string smt2_doc, smt_file_hash;
            string key_canon, key_exact;
            if (need_smt_str) {
                auto smt = Z3_solver_to_string(c, s);
                smt_sv = smt ? smt : "";
                if ((smt_hash_out != nullptr) || !dump_smt_dir.empty()) {
                    smt2_doc = cat("(set-logic ", use_qfbv ? "QF_BV" : "QF_AUFBV", ")\n", smt_sv, "\n(check-sat)\n");
                    smt_file_hash = Blake3::HashHex(smt2_doc);
                }
                auto canon_smt = ast_hash::CanonicalizeSmtForCas(smt_sv);
                auto meta_n = cat(z3_ver, "|", rlimit, core_out ? "|C2" : "|N2");
                key_canon = cas::KeyHex2("z3", meta_n, canon_smt);
                if (smt_hash_out && !is_coi_try) *smt_hash_out = smt_file_hash;
            }
            auto map_core = [&](vector<int> &raw_c) {
                if (!idx_map) return;
                for (int &id : raw_c)
                    if (id >= 0 && id < (int)idx_map->size()) id = (*idx_map)[(size_t)id];
            };
            auto parse_core = [&](const string &csv) {
                if (!core_out) return;
                core_out->clear();
                size_t pos = 0;
                while (pos < csv.size()) {
                    size_t comma = csv.find(',', pos);
                    auto tok = csv.substr(pos, comma == string::npos ? string::npos : comma - pos);
                    if (!tok.empty()) core_out->push_back(atoi(tok.c_str()));
                    if (comma == string::npos) break;
                    pos = comma + 1;
                }
                map_core(*core_out);
                std::sort(core_out->begin(), core_out->end());
            };
            auto split_rl = [](const string &raw, string &body, uint64_t &rl) {
                rl = 0;
                auto tab = raw.rfind('\t');
                if (tab != string::npos && tab + 1 < raw.size()) {
                    bool digits = true;
                    for (size_t i = tab + 1; i < raw.size(); i++)
                        if (raw[i] < '0' || raw[i] > '9') { digits = false; break; }
                    if (digits) {
                        rl = strtoull(raw.c_str() + tab + 1, nullptr, 10);
                        body = raw.substr(0, tab);
                        return;
                    }
                }
                body = raw;
            };
            auto check_cached = [&](const string &k, bool allow_refuted_without_model) -> int {
                if (k.empty() || (z3_quake > 0 && track_stats)) return -1;
                if (auto it = vc_cache.find(k); it != vc_cache.end()) {
                    if (is_coi_try && it->second.code != 0) return -1;
                    if (it->second.code != 1 || allow_refuted_without_model || !model) {
                        if (core_out && it->second.code == 0) parse_core(it->second.payload);
                        else if (model && it->second.code == 1) *model = it->second.payload;
                        if (it->second.code == 0) {
                            if (smt_hash_out) *smt_hash_out = smt_file_hash;
                            DumpSmtDocOnce(smt2_doc, smt_file_hash);
                        }
                        if (track_stats) RecordRlimitStat(it->second.rl_used);
                        return it->second.code;
                    }
                }
                if (!cache_dir.empty()) {
                    string saved;
                    if (cas::Get(k, saved, "z3") && !saved.empty() && saved[0] >= '0' && saved[0] <= '2') {
                        int code = saved[0] - '0';
                        string raw = saved.size() > 1 ? saved.substr(1) : string();
                        string m;
                        uint64_t rl_used = 0;
                        if (code != 1) split_rl(raw, m, rl_used);
                        else m = std::move(raw);
                        vc_cache.emplace(k, VcCacheEntry { code, m, rl_used });
                        if (is_coi_try && code != 0) return -1;
                        if (code != 1 || allow_refuted_without_model || !model) {
                            if (core_out && code == 0) parse_core(m);
                            else if (model && code == 1) *model = std::move(m);
                            if (code == 0) {
                                if (smt_hash_out) *smt_hash_out = smt_file_hash;
                                DumpSmtDocOnce(smt2_doc, smt_file_hash);
                            }
                            if (track_stats) RecordRlimitStat(rl_used);
                            return code;
                        }
                    }
                }
                return -1;
            };
            if (!key_canon.empty()) {
                if (int hit = check_cached(key_canon, false); hit >= 0) {
                    Z3_params_dec_ref(c, p);
                    Z3_solver_dec_ref(c, s);
                    return hit;
                }
                if (!is_coi_try && model && !bindings_out) {
                    key_exact = cas::KeyHex2("z3", cat(z3_ver, "|", rlimit, "|M"), smt_sv);
                    if (int hit = check_cached(key_exact, true); hit >= 0) {
                        Z3_params_dec_ref(c, p);
                        Z3_solver_dec_ref(c, s);
                        return hit;
                    }
                }
            }

            uint64_t rl_used = 0;
            Z3_lbool r = Z3_L_UNDEF;
            bool solved_by_modint = false;
            vector<int> modint_core;
            if (use_qfbv && TryBvToModInt(qpc, ng, min(rlimit, 200000u), rl_used, 0, core_out ? &modint_core : nullptr) == 0) {
                r = Z3_L_FALSE;
                solved_by_modint = true;
            } else {
                r = Z3_solver_check(c, s);
                uint64_t cur_ctx_rl = ReadSolverRlimit(c, s);
                rl_used = cur_ctx_rl >= prev_ctx_rlimit ? (cur_ctx_rl - prev_ctx_rlimit) : cur_ctx_rl;
                prev_ctx_rlimit = cur_ctx_rl;
            }
            int code = r == Z3_L_FALSE ? 0 : r == Z3_L_TRUE ? 1 : 2;
            if (is_coi_try && code != 0) {
                Z3_params_dec_ref(c, p);
                Z3_solver_dec_ref(c, s);
                return -1; // fallback to full st.pc
            }
            if (code == 0) {
                DumpSmtDocOnce(smt2_doc, smt_file_hash);
                if (smt_hash_out) *smt_hash_out = smt_file_hash;
            }
            if (track_stats) RecordRlimitStat(rl_used);
            if (code == 0 && z3_quake > 0 && track_stats && !dry) {
                auto rseed_sym = Z3_mk_string_symbol(c, "random_seed");
                auto sseed_sym = Z3_mk_string_symbol(c, "smt.random_seed");
                bool all_ok = true;
                for (unsigned q = 1; q <= z3_quake; q++) {
                    if (ast.cancel && ast.cancel->load(std::memory_order_relaxed)) {
                        Z3_params_dec_ref(c, p);
                        Z3_solver_dec_ref(c, s);
                        throw Cancelled {};
                    }
                    if (solved_by_modint) {
                        uint64_t qrl = 0;
                        if (TryBvToModInt(qpc, ng, min(rlimit, 200000u), qrl, q) != 0) { all_ok = false; break; }
                        continue;
                    }
                    auto qs = Z3_mk_solver_for_logic(c, use_qfbv ? qf_bv_sym : qf_aufbv_sym);
                    Z3_solver_inc_ref(c, qs);
                    auto qp = Z3_mk_params(c);
                    Z3_params_inc_ref(c, qp);
                    Z3_params_set_uint(c, qp, rlimit_sym, rlimit);
                    Z3_params_set_uint(c, qp, rseed_sym, q);
                    Z3_params_set_uint(c, qp, sseed_sym, q);
                    Z3_solver_set_params(c, qs, qp);
                    // Generalized assertion-order quake: permute `qpc` + flip `ng` placement per seed.
                    auto perm = QuakePerm(qpc.size(), q);
                    if (q & 1u) Z3_solver_assert(c, qs, ng);
                    for (size_t idx : perm) Z3_solver_assert(c, qs, qpc[idx]);
                    if (!(q & 1u)) Z3_solver_assert(c, qs, ng);
                    auto qr = Z3_solver_check(c, qs);
                    prev_ctx_rlimit = ReadSolverRlimit(c, qs);
                    Z3_params_dec_ref(c, qp);
                    Z3_solver_dec_ref(c, qs);
                    if (qr != Z3_L_FALSE) { all_ok = false; break; }
                }
                quake_total++;
                if (all_ok) quake_passed++;
                else {
                    quake_flaky++;
                    if (cur && cur->sf)
                        vitems.push_back({ cur->sf->line.fileidx, cur->sf->line.line, cur->sf->line.col,
                                           "goose/z3/quake-flaky", "error",
                                           cat("Z3 proof in ", cur->sf->qname, " failed under --z3-quake=", z3_quake) });
                }
            }
            string m;
            string core_csv;
            if (r == Z3_L_FALSE && core_out) {
                vector<int> raw_core;
                bool got_core = false;
                if (qpc.empty()) {
                    raw_core.push_back(-1);
                    got_core = true;
                } else if (solved_by_modint && !modint_core.empty()) {
                    raw_core = std::move(modint_core);
                    got_core = true;
                } else if (!solved_by_modint) {
                    auto cs = Z3_mk_solver_for_logic(c, use_qfbv ? qf_bv_sym : qf_aufbv_sym);
                    Z3_solver_inc_ref(c, cs);
                    auto cp = Z3_mk_params(c);
                    Z3_params_inc_ref(c, cp);
                    Z3_params_set_uint(c, cp, rlimit_sym, min(rlimit, 500000u));
                    if (qpc.size() > 1 || collect_claims || spec_audit)
                        Z3_params_set_bool(c, cp, core_min_sym, true);
                    Z3_solver_set_params(c, cs, cp);
                    unordered_map<Z3_ast, int> lit_idx;
                    auto bsort = Z3_mk_bool_sort(c);
                    for (size_t i = 0; i < qpc.size(); i++) {
                        auto lit = Z3_mk_const(c, Z3_mk_string_symbol(c, cat("__gs_uc_p_", i).c_str()), bsort);
                        lit_idx[lit] = (int)i;
                        Z3_solver_assert_and_track(c, cs, qpc[i], lit);
                    }
                    auto glit = Z3_mk_const(c, Z3_mk_string_symbol(c, "__gs_uc_goal"), bsort);
                    lit_idx[glit] = -1;
                    Z3_solver_assert_and_track(c, cs, ng, glit);
                    if (Z3_solver_check(c, cs) == Z3_L_FALSE) {
                        auto core = Z3_solver_get_unsat_core(c, cs);
                        Z3_ast_vector_inc_ref(c, core);
                        unsigned n = Z3_ast_vector_size(c, core);
                        for (unsigned j = 0; j < n; j++) {
                            auto a = Z3_ast_vector_get(c, core, j);
                            if (auto it = lit_idx.find(a); it != lit_idx.end()) raw_core.push_back(it->second);
                        }
                        Z3_ast_vector_dec_ref(c, core);
                        got_core = true;
                    }
                    prev_ctx_rlimit = ReadSolverRlimit(c, cs);
                    Z3_params_dec_ref(c, cp);
                    Z3_solver_dec_ref(c, cs);
                }
                if (!got_core) {
                    raw_core.push_back(-1);
                    for (size_t i = 0; i < qpc.size(); i++) raw_core.push_back((int)i);
                }
                std::sort(raw_core.begin(), raw_core.end());
                for (size_t j = 0; j < raw_core.size(); j++)
                    Append(core_csv, j ? "," : "", raw_core[j]);
                *core_out = raw_core;
                map_core(*core_out);
                std::sort(core_out->begin(), core_out->end());
            } else if (r == Z3_L_TRUE && (model || bindings_out)) {
                auto zm = Z3_solver_get_model(c, s);
                Z3_model_inc_ref(c, zm);
                if (model) m = Z3_model_to_string(c, zm);
                if (bindings_out) ExtractModelBindings(zm, *bindings_out);
                Z3_model_dec_ref(c, zm);
                if (model) *model = m;
            }
            if (!key_canon.empty() && (code != 1 || !model)) {
                vc_cache.emplace(key_canon, VcCacheEntry { code, core_out && code == 0 ? core_csv : string(), rl_used });
                if (!cache_dir.empty()) {
                    string payload(1, (char)('0' + code));
                    if (core_out && code == 0) payload += core_csv;
                    Append(payload, "\t", rl_used);
                    cas::Put(key_canon, payload, "z3");
                }
            } else if (!key_exact.empty()) {
                vc_cache.emplace(key_exact, VcCacheEntry { code, m, rl_used });
                if (!cache_dir.empty()) {
                    string payload;
                    payload.push_back('1');
                    payload += m;
                    cas::Put(key_exact, payload, "z3");
                }
            }
            Z3_params_dec_ref(c, p);
            Z3_solver_dec_ref(c, s);
            return code;
        };

        if (using_coi) {
            int cr = run_query_pc(eff_pc, &coi_idxs, true);
            if (cr == 0) return 0;
        }
        int res_code = run_query_pc(st.pc, nullptr, false);
        // `54A-Z3-DBC-CHECK-DEEP`: Conjunctive VC Split fallback on `Z3_L_UNDEF` (`res_code == 2`).
        // Sound by `(P => A /\ B) <=> (P => A) /\ (P => B)`; skips when caller wants a single `smt_hash_out`
        // (handled per-conjunct in `Judge()` so every `z3_claims` entry binds an exact UNSAT `.smt2`).
        if (res_code == 2 && allow_split && !smt_hash_out && IsBool(cond)) {
            vector<Z3_ast> conjs;
            FlattenAndAst(c, cond, conjs);
            if (conjs.size() >= 2) {
                vector<int> merged_core;
                bool all_ok = true;
                for (auto cj : conjs) {
                    vector<int> sub_core;
                    int sr = Query(cj, model, core_out ? &sub_core : nullptr, nullptr, track_stats, bindings_out, false);
                    if (sr == 1) return 1;
                    if (sr != 0) all_ok = false;
                    else if (core_out) merged_core.insert(merged_core.end(), sub_core.begin(), sub_core.end());
                }
                if (all_ok) {
                    if (core_out) {
                        std::sort(merged_core.begin(), merged_core.end());
                        merged_core.erase(std::unique(merged_core.begin(), merged_core.end()), merged_core.end());
                        *core_out = std::move(merged_core);
                    }
                    return 0;
                }
            }
        }
        return res_code;
    }

    // Record a check's outcome: proved drops it (its condition becomes true).
    void Verdict(IfExpr *ife, int r, const string &model, const char *why = nullptr, bool atcalls = false) {
        if (dry) {
            if (r == 1) dry->insert(ife);
            return;
        }
        total++;
        const char *what = ife->contract == 1 ? "requires" : ife->contract == 2 ? "ensures" : "invariant";
        if (r == 0) {
            proven++;
            auto v = Vacuous(ife);
            MarkContractProved(ife);
            Note(ife, true);
            if (v != 2) vacuous++;
            auto &l = ife->Origin()->line;
            vacuity[{ l.fileidx, l.line }][v]++;
            const char *msg = v == 0 ? "proved vacuously: the clause holds for any values"
                            : v == 1 ? "proved vacuously: the check is unreachable"
                            : atcalls ? "proved at every call" : "proved";
            string full_msg(msg);
            // `53B-CSR-VERIFY-BLAME`: Cold Vacuous==1 minimal unsat-core line blame (0.0% tax on normal VCs!).
            if (v == 1 && !st.pc.empty()) {
                vector<int> vcore;
                if (Query(Z3_mk_false(c), nullptr, &vcore, nullptr, false) == 0 && !vcore.empty()) {
                    set<pair<int, int>> locs;
                    for (int ci : vcore) {
                        if (ci < 0) continue;
                        if (auto it = st.pc_lines.find((size_t)ci); it != st.pc_lines.end() && it->second.second > 0)
                            locs.insert(it->second);
                        else if (auto ait = st.unproved_assert_pc_ids.find((size_t)ci);
                                 ait != st.unproved_assert_pc_ids.end() && ait->second.second > 0)
                            locs.insert(ait->second);
                    }
                    if (!locs.empty()) {
                        full_msg += " (contradicting lines: ";
                        bool first = true;
                        for (auto &[fi, ln] : locs) {
                            if (!first) full_msg += ", ";
                            first = false;
                            if (fi != l.fileidx && fi >= 0 && fi < (int)ast.sources.size()) {
                                const string &fp = ast.sources[fi].first;
                                auto slash = fp.find_last_of("/\\");
                                full_msg += (slash == string::npos) ? fp : fp.substr(slash + 1);
                                full_msg += ":";
                            }
                            Append(full_msg, ln);
                        }
                        full_msg += ")";
                    }
                }
            }
            vitems.push_back({ l.fileidx, l.line, l.col,
                               v != 2 ? "goose/contract/vacuous" : "goose/contract/proved",
                               v != 2 ? "warning" : "note",
                               cat(what, " ", full_msg) });
            NoteBadge(l.fileidx, l.line, v != 2 ? "⚠ vacuous" : "✓ proved", v != 2);
            Report(ife, what, full_msg.c_str(), nullptr);
            return;
        }
        (r == 1 ? refuted : unknown)++;
        Note(ife, false);
        auto &l = ife->Origin()->line;
        auto verdict = why ? why : r == 1 ? "kept (not proved)" : r == 2 ? "kept (unknown: rlimit)" : "kept (not modeled)";
        string flatm = model;
        for (auto &ch : flatm) if (ch == '\n') ch = ' ';
        vitems.push_back({ l.fileidx, l.line, l.col,
                           r == 2 ? "goose/contract/unknown" : "goose/contract/kept",
                           "warning",
                           flatm.empty() ? cat(what, " ", verdict) : cat(what, " ", verdict, ": ", flatm) });
        NoteBadge(l.fileidx, l.line, r == 2 ? "⚠ unknown" : "⚠ kept", true);
        Report(ife, what, verdict, model.empty() ? nullptr : model.c_str());
    }

    // Is the clause implied by the path condition? Proven: the check's condition becomes true.
    bool Judge(IfExpr *ife, Z3_ast cond) {
        if (assume_entry_req && ife->contract == 1 && !inl) {
            if (!dry && cur && cur->sf && cur->sf->checkfree) cf_entry_checks.push_back({ cur, ife });
            return false;
        }
        // Step 42-0: honor BCE-discharged `requires` (`ife->nobc`) without waking Z3!
        if (ife->contract == 1 && ife->nobc && !dry && !collect_claims && !spec_audit &&
            st.unproved_assert_pc_ids.empty()) {
            Verdict(ife, 0, "");
            return false;
        }
        string model;
        map<string, string> binds;
        vector<int> core_ids;
        string smt_hash;
        bool want_claims = !dry && (collect_claims || spec_audit);
        bool want_core = want_claims || (!dry && !st.unproved_assert_pc_ids.empty());
        auto r = IsBool(cond) ? Query(cond, &model, want_core ? &core_ids : nullptr,
                                      want_claims ? &smt_hash : nullptr, true, !dry ? &binds : nullptr,
                                      false) : 3;
        // `54A-Z3-DBC-CHECK-DEEP` (`EXP-VF3a`): Conjunctive VC Splitting on `Z3_L_UNDEF` (`r == 2`).
        // Splits `A && B && ...` into independent conjuncts so 1 hard conjunct never kills N-1 easy ones,
        // recording exact per-conjunct `z3_claims` hashes & pinpointing the exact failing/unknown conjunct.
        if (!dry && r == 2 && IsBool(cond) && !(ife->contract == 1 && !inl && cur && Closed(cur))) {
            vector<Z3_ast> conjs;
            FlattenAndAst(c, cond, conjs);
            if (conjs.size() >= 2) {
                int n_ok = 0, n_adm = 0;
                vector<Z3Claim> sub_claims;
                vector<tuple<int, string, map<string, string>, Z3_ast>> sub_fails;
                auto &ol = ife->Origin()->line;
                const char *what = ife->contract == 1 ? "requires" : ife->contract == 2 ? "ensures" : "invariant";
                for (size_t ci = 0; ci < conjs.size(); ci++) {
                    string cm;
                    map<string, string> cbinds;
                    vector<int> ccore;
                    string chash;
                    int cr = Query(conjs[ci], &cm, want_core ? &ccore : nullptr,
                                   want_claims ? &chash : nullptr, true, &cbinds, false);
                    if (cr == 0) {
                        bool cadm = false;
                        pair<int, int> cadm_loc { -1, 0 };
                        if (want_core) {
                            for (int id : ccore) {
                                if (id >= 0) {
                                    auto ait = st.unproved_assert_pc_ids.find((size_t)id);
                                    if (ait != st.unproved_assert_pc_ids.end()) {
                                        cadm = true;
                                        cadm_loc = ait->second;
                                        break;
                                    }
                                }
                            }
                            if (cadm && ProvedWithoutUnprovedAsserts(conjs[ci])) cadm = false;
                        }
                        if (cadm) {
                            n_adm++;
                            admitted_by_assert++;
                            vitems.push_back({ ol.fileidx, ol.line, ol.col,
                                               "goose/contract/admitted-by-assert", "error",
                                               cat(what, " conjunct #", ci + 1, " relies on unproved assert at line ", cadm_loc.second) });
                            NoteBadge(ol.fileidx, ol.line, "⚠ admitted", true);
                        }
                        if (want_claims) {
                            sub_claims.push_back({ what, ol.fileidx, ol.line, (int)st.pc.size(), std::move(ccore), std::move(chash) });
                        }
                        n_ok++;
                    } else {
                        sub_fails.push_back({ cr, std::move(cm), std::move(cbinds), conjs[ci] });
                    }
                }
                for (auto &sc : sub_claims) z3_claims.push_back(std::move(sc));
                if (n_ok == (int)conjs.size()) {
                    if (inl > 0 && ife->contract == 1 && !active_specs.empty() &&
                        active_specs.back()->sf && active_specs.back()->sf->checkfree && n_adm > 0) {
                        auto callee_q = string(active_specs.back()->sf->qname);
                        ReportCheckfreeReqError(ol, cat("inlined call to checkfree fn `", callee_q,
                                                        "` fails to discharge requires (relies on unproved assert)"));
                        RecordFailureDiag(ol, "checkfree_requires", ife->cond, 1, {}, callee_q);
                        return false;
                    }
                    Verdict(ife, 0, "");
                    return true;
                }
                // Partial split progress (`0/1 -> k/N` proved, isolating exact hard/refuted conjuncts!).
                for (int pi = 0; pi < n_ok; pi++) {
                    total++;
                    proven++;
                    vitems.push_back({ ol.fileidx, ol.line, ol.col, "goose/contract/proved", "note",
                                       cat(what, " conjunct proved (VC split ", pi + 1, "/", conjs.size(), ")") });
                }
                for (auto &[fr, fm, fb, fast_c] : sub_fails) {
                    total++;
                    (fr == 1 ? refuted : unknown)++;
                    Note(ife, false);
                    RecordFailureDiag(ol, what, ife->cond, fr, fb, "", fast_c);
                    string flatm = fm;
                    for (auto &ch : flatm) if (ch == '\n') ch = ' ';
                    auto vstr = fr == 1 ? "kept (not proved, VC split)" : fr == 2 ? "kept (unknown: rlimit, VC split)" : "kept (not modeled, VC split)";
                    vitems.push_back({ ol.fileidx, ol.line, ol.col,
                                       fr == 2 ? "goose/contract/unknown" : "goose/contract/kept",
                                       "warning", flatm.empty() ? cat(what, " ", vstr) : cat(what, " ", vstr, ": ", flatm) });
                    NoteBadge(ol.fileidx, ol.line, fr == 2 ? "⚠ unknown" : "⚠ kept", true);
                    Report(ife, what, vstr, fm.empty() ? nullptr : fm.c_str());
                    if (fr == 1 && check_refute_user && cur && cur->sf &&
                        !ast.StdlibFile(cur->sf->line.fileidx) && !ast.StdlibFile(ol.fileidx)) {
                        bool must_fail = (!inl && ife->contract == 2) ||
                                         ((ife->contract == 1 || ife->contract == 3) && IsBool(fast_c) &&
                                          Query(Z3_mk_not(c, fast_c), nullptr) == 0);
                        if (must_fail)
                            ReportCheckRefuteError(ol, flatm.empty()
                                ? cat(what, " conjunct in `", cur->sf->qname, "` refuted by Z3")
                                : cat(what, " conjunct in `", cur->sf->qname, "` refuted by Z3 (", flatm, ")"));
                    }
                }
                if (inl > 0 && ife->contract == 1 && !active_specs.empty() &&
                    active_specs.back()->sf && active_specs.back()->sf->checkfree) {
                    auto callee_q = string(active_specs.back()->sf->qname);
                    ReportCheckfreeReqError(ol, cat("inlined call to checkfree fn `", callee_q,
                                                    "` fails to discharge requires (VC split ", n_ok, "/", conjs.size(), ")"));
                }
                return false;
            }
        }
        bool admitted = false;
        pair<int, int> admit_loc { -1, 0 };
        if (r == 0 && want_core) {
            for (int id : core_ids) {
                if (id >= 0) {
                    auto ait = st.unproved_assert_pc_ids.find((size_t)id);
                    if (ait != st.unproved_assert_pc_ids.end()) {
                        admitted = true;
                        admit_loc = ait->second;
                        break;
                    }
                }
            }
            if (admitted && ProvedWithoutUnprovedAsserts(cond)) admitted = false;
            if (admitted) {
                admitted_by_assert++;
                auto &ol = ife->Origin()->line;
                const char *what = ife->contract == 1 ? "requires" : ife->contract == 2 ? "ensures" : "invariant";
                vitems.push_back({ ol.fileidx, ol.line, ol.col,
                                   "goose/contract/admitted-by-assert", "error",
                                   cat(what, " relies on unproved assert at line ", admit_loc.second) });
                NoteBadge(ol.fileidx, ol.line, "⚠ admitted", true);
            }
            if (want_claims) {
                int used_pc = 0;
                for (int id : core_ids) if (id >= 0) used_pc++;
                int pc_tot = (int)st.pc.size();
                auto &ol = ife->Origin()->line;
                if (pc_tot > used_pc) {
                    unused_assumptions_total += (pc_tot - used_pc);
                    if (spec_audit)
                        vitems.push_back({ ol.fileidx, ol.line, ol.col,
                                           "goose/z3/unused-assumption", "note",
                                           cat(pc_tot - used_pc, " of ", pc_tot, " path assumption(s) unused in unsat core") });
                }
                z3_claims.push_back({
                    ife->contract == 1 ? "requires" : ife->contract == 2 ? "ensures" : "invariant",
                    ol.fileidx, ol.line, pc_tot, std::move(core_ids), std::move(smt_hash)
                });
            }
        }
        // Step 42-0 (G3): enforce caller-discharged `requires` on -O1/-O2 inlined `checkfree` callees!
        if (!dry && inl > 0 && ife->contract == 1 && !active_specs.empty() &&
            active_specs.back()->sf && active_specs.back()->sf->checkfree && (r != 0 || admitted)) {
            auto callee_q = string(active_specs.back()->sf->qname);
            auto &ol = ife->Origin()->line;
            string flatm = model;
            for (auto &ch : flatm) if (ch == '\n') ch = ' ';
            ReportCheckfreeReqError(ol,
                cat("inlined call to checkfree fn `", callee_q, "` fails to discharge requires",
                    r == 3 ? " (not modeled by Z3)" : admitted ? " (relies on unproved assert)" : "",
                    flatm.empty() ? "" : cat(" (", flatm, ")")));
            RecordFailureDiag(ol, "checkfree_requires", ife->cond, admitted ? 1 : r, binds, callee_q);
            return false;
        }
        // A function's own entry check waits for the verdicts of its calls (Finish).
        if (r != 0 && ife->contract == 1 && !inl && !dry && cur && Closed(cur)) {
            entries.push_back({ cur, ife, r, model });
            return false;
        }
        if (r != 0 && !dry) {
            const char *what = ife->contract == 1 ? "requires" : ife->contract == 2 ? "ensures" : "invariant";
            RecordFailureDiag(ife->Origin()->line, what, ife->cond, r, binds, "", cond);
            if (r == 1 && check_refute_user && cur && cur->sf &&
                !ast.StdlibFile(cur->sf->line.fileidx) &&
                !ast.StdlibFile(ife->Origin()->line.fileidx)) {
                bool must_fail = (!inl && ife->contract == 2) ||
                                 ((ife->contract == 1 || ife->contract == 3) && IsBool(cond) &&
                                  Query(Z3_mk_not(c, cond), nullptr) == 0);
                if (must_fail) {
                    string flatm = model;
                    for (auto &ch : flatm) if (ch == '\n') ch = ' ';
                    ReportCheckRefuteError(ife->Origin()->line, flatm.empty()
                        ? cat(what, " contract in `", cur->sf->qname, "` refuted by Z3")
                        : cat(what, " contract in `", cur->sf->qname, "` refuted by Z3 (", flatm, ")"));
                }
            }
        }
        Verdict(ife, r, model);
        return r == 0;
    }

    // A proof that says nothing (design note 1.6, V1): the check point is unreachable, or the
    // clause holds for any values of what it names, read before the body gave them values.
    // 0: holds for any values, 1: unreachable, 2: not vacuous (the index into `vacuity`).
    int Vacuous(IfExpr *ife) {
        if (!st.pc.empty()) {
            if (st.pc_reach == 0 && st.pc.size() >= st.pc_reach_len) return 1;
            if ((st.pc_reach == 1 || st.pc_reach == 2) && st.pc.size() == st.pc_reach_len) {
                // Cached reachable/unknown for exact same path condition prefix.
            } else {
                int qr = Query(Z3_mk_false(c), nullptr, nullptr, nullptr, false);
                st.pc_reach = (int8_t)qr;
                st.pc_reach_len = st.pc.size();
                if (qr == 0) return 1;
            }
        }
        auto keep = st;
        st = State {};
        ovfoff++;
        in_vacuous = true;
        auto q = E(ife->cond);
        in_vacuous = false;
        ovfoff--;
        auto r = IsBool(q) ? Query(q, nullptr, nullptr, nullptr, false) : 1;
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
                auto check_pair = [&](const char *yes_tag, const char *no_tag,
                                      const map<pair<int, int>, pair<int, int>> &tbl) {
                    auto w = sv.find(yes_tag) != string_view::npos ? 1
                           : sv.find(no_tag) != string_view::npos ? 2 : 0;
                    if (!w) return;
                    auto it = tbl.find({ (int)fi, line });
                    auto pr = it == tbl.end() ? 0 : it->second.first;
                    auto kp = it == tbl.end() ? 0 : it->second.second;
                    if (w == 1 ? pr == 0 || kp != 0 : kp == 0 || pr != 0) {
                        fprintf(stderr, "contracts-test: %s:%d: annotated %s, but %d proved / %d kept\n",
                                ast.sources[fi].first.c_str(), line, w == 1 ? yes_tag : no_tag, pr, kp);
                        fails++;
                    }
                };
                check_pair("z3:elide", "z3:keep", idxlines);
                check_pair("z3:nochk", "z3:chk", ovflines);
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

    void SaveVerdictBadges() {
        for (size_t fi = 0; fi < ast.sources.size(); fi++) {
            if (ast.StdlibFile((int)fi) || !ast.sources[fi].second) continue;
            map<int, string> merged;
            if (auto it = file_badges.find((int)fi); it != file_badges.end()) merged = it->second;
            if (auto sit = ast.spec_badges.find((int)fi); sit != ast.spec_badges.end()) {
                for (auto &[ln, badge] : sit->second) MergeVerdictBadge(merged, ln, badge);
            }
            ast_hash::SaveCasVerdictBadges(ast, (int)fi, merged);
        }
    }

    int FinishAndReport(const BceSummary *bce_sum, const Z3RunConfig &cfg) {
        SaveVerdictBadges();
        int mut_total = (int)mutants.size(), mut_killed = 0;
        for (auto &m : mutants) mut_killed += m.killed;
        int mut_survived = mut_total - mut_killed;
        int unbroken = 0;
        for (auto &b : breaks) unbroken += (b.second == 0);
        if (cfg.stats) {
            if (total)
                fprintf(cfg.msgs, "contracts: %d check(s), %d proved by z3 (%d vacuously), %d not proved, "
                        "%d unknown, %d function(s) over budget\n", total, proven,
                        vacuous, refuted, unknown, overbudget);
            if (lawtotal)
                fprintf(cfg.msgs, "laws: %d of %d algebraic law(s) proved by z3 (%d failed)\n",
                        lawproven, lawtotal, lawfailed);
            if (sitetotal)
                fprintf(cfg.msgs, "calls: %d of %d requires judged at a call that is not inlined proved\n",
                        siteproven, sitetotal);
            if (ovftotal)
                fprintf(cfg.msgs, "overflow: %d of %d signed +, - and * the debug build checks proved free of overflow\n",
                        ovfproved, ovftotal);
            if (idxtotal || poptotal || slicetotal || assertproved)
                fprintf(cfg.msgs, "z3 bounds: %d of %d index, %d of %d pop, %d of %d slice check(s) BCE kept proved (%d assert elided)\n",
                        idxproved, idxtotal, popproved, poptotal, sliceproved, slicetotal, assertproved);
            if (mut_total) {
                fprintf(cfg.msgs, "mutants: %d made, %d killed, %d survived; %d of %d clause(s) no mutant breaks\n",
                        mut_total, mut_killed, mut_survived, unbroken, (int)breaks.size());
            }
            if (z3fn_hits || z3fn_misses || z3fn_uncacheable || z3fn_precheck)
                fprintf(cfg.msgs, "z3fn14: %d hit, %d miss, %d uncacheable, %d precheck\n",
                        z3fn_hits, z3fn_misses, z3fn_uncacheable, z3fn_precheck);
        }
        if (cfg.z3_stats) {
            vector<const FnZ3Stat *> rows;
            for (auto &[sp, fs] : fn_z3_stats) rows.push_back(&fs);
            std::sort(rows.begin(), rows.end(), [](const FnZ3Stat *a, const FnZ3Stat *b) {
                return a->max_rl != b->max_rl ? a->max_rl > b->max_rl : a->name < b->name;
            });
            size_t total_rows = rows.size();
            if (cfg.z3_stats_top > 0 && rows.size() > (size_t)cfg.z3_stats_top)
                rows.resize((size_t)cfg.z3_stats_top);
            for (auto fs : rows) {
                unsigned pct = rlimit > 0 ? (unsigned)((fs->max_rl * 100) / rlimit) : 0;
                fprintf(cfg.msgs, "z3-stats: %s queries=%d max_rlimit=%llu/%u (%u%%) total_rlimit=%llu%s\n",
                        fs->name.c_str(), fs->queries, (unsigned long long)fs->max_rl, rlimit, pct,
                        (unsigned long long)fs->total_rl, fs->warned ? " [HEADROOM>70%]" : "");
            }
            if (cfg.z3_stats_top > 0 && total_rows > rows.size()) {
                fprintf(cfg.msgs, "z3-stats: showing top %zu of %zu functions (--top=0 for all)\n",
                        rows.size(), total_rows);
            }
        }
        if (cfg.z3_quake > 0)
            fprintf(cfg.msgs, "z3-quake: %d/%d queries robust across %u seeds (%d flaky)\n",
                    quake_passed, quake_total, cfg.z3_quake, quake_flaky);
        auto collect_fn_modifies = [&](FnSpec *sp) -> vector<string> {
            vector<string> mods;
            if (!bce_sum || !sp) return mods;
            auto eit = bce_sum->effects.find(sp);
            if (eit == bce_sum->effects.end()) return mods;
            auto &ef = eit->second;
            if (ef.opaque || ef.intopaque) { mods.push_back("*"); return mods; }
            set<string> uniq;
            for (int pi : ef.params)
                if (pi >= 0 && (size_t)pi < sp->params.size() && sp->params[pi])
                    uniq.insert(string(sp->params[pi]->name));
            for (int pi : ef.intparams)
                if (pi >= 0 && (size_t)pi < sp->params.size() && sp->params[pi])
                    uniq.insert(string(sp->params[pi]->name));
            for (auto v : ef.vars) if (v) uniq.insert(cat("global::", v->name));
            for (auto v : ef.intvars) if (v) uniq.insert(cat("global::", v->name));
            if (sp->sf && !sp->sf->ispure) {
                for (size_t pi = 0; pi < sp->params.size() && pi < sp->argtypes.size(); pi++) {
                    auto pt = sp->argtypes[pi];
                    if (!pt || pt->cq || !sp->params[pi]) continue;
                    if (ParamUnwrittenByClass(sp, pi)) continue;
                    bool mut_slice = pt->kind == TY_SLICE && (!pt->sub || !pt->sub->cq);
                    if (mut_slice || (pt->kind != TY_INT && pt->kind != TY_BOOL && pt->kind != TY_FLT && ContainsRefOrSlice(pt)))
                        uniq.insert(string(sp->params[pi]->name));
                }
            }
            mods.assign(uniq.begin(), uniq.end());
            return mods;
        };
        map<string, vector<string>> modifies_map;
        if ((cfg.report || cfg.verdict) && bce_sum) {
            for (auto sp : ast.fnspecs) {
                if (!sp || !sp->live || !sp->sf || ast.StdlibFile(sp->sf->line.fileidx)) continue;
                bool has_c = !sp->sf->requires_.empty() || !sp->sf->ensures_.empty() ||
                             sp->sf->clause != nullptr || sp->sf->promise != nullptr;
                if (!has_c) continue;
                auto ms = collect_fn_modifies(sp);
                auto &dst = modifies_map[string(sp->sf->qname)];
                dst.insert(dst.end(), ms.begin(), ms.end());
                std::sort(dst.begin(), dst.end());
                dst.erase(std::unique(dst.begin(), dst.end()), dst.end());
                if (std::find(dst.begin(), dst.end(), "*") != dst.end()) dst = { "*" };
            }
            if (cfg.report && cfg.msgs) {
                for (auto &[fn_nm, mods] : modifies_map) {
                    fprintf(cfg.msgs, "modifies %s: ", fn_nm.c_str());
                    if (mods.empty()) fprintf(cfg.msgs, "none\n");
                    else {
                        for (size_t mi = 0; mi < mods.size(); mi++)
                            fprintf(cfg.msgs, "%s%s", mi ? ", " : "", mods[mi].c_str());
                        fprintf(cfg.msgs, "\n");
                    }
                }
            }
        }
        if (cfg.verdict) {
            // Stage 38A F5: Detect constant-folded statically-false contracts (`requires false` / `ensures false`)
            // that Optimizer lowered into unconditional `B_ABORT("requires failed: ...")` erasing the IfExpr!
            int folded_false_contracts = 0;
            auto bucket_of = [&](int fi) -> int {
                if (fi < 0 || fi >= (int)ast.sources.size()) return 0;
                if (ast.StdlibFile(fi)) return 2;
                if ((fi < (int)ast.filepkg.size() && ast.filepkg[fi] > 0) || ast.FetchedOrBuiltinFile(fi)) return 1;
                return 0;
            };
            int ext_b[3] = { 0, 0, 0 }, trusted_b[3] = { 0, 0, 0 }, narrow_b[3] = { 0, 0, 0 };
            struct TrapSite { int kind_id; const char *kind; int file, line, col; int bucket; };
            vector<TrapSite> trap_sites;
            set<tuple<int, int, int, int>> trap_seen;
            int trap_counts_b[3][5] = {}; // [bucket][0=bounds, 1=div, 2=overflow, 3=assert, 4=abort]
            auto add_trap = [&](int kid, const char *kname, const Line &ln) {
                if (ln.fileidx < 0 || ln.fileidx >= (int)ast.sources.size()) return;
                if (trap_seen.insert({ kid, ln.fileidx, ln.line, ln.col }).second) {
                    int bk = bucket_of(ln.fileidx);
                    trap_counts_b[bk][kid]++;
                    if (bk != 2) trap_sites.push_back({ kid, kname, ln.fileidx, ln.line, ln.col, bk });
                }
            };
            set<SFunction *> seen_fn;
            vector<SFunction *> shadow_fns;
            for (auto sf : ast.functions)
                if (sf && sf->shadow_tested) shadow_fns.push_back(sf);
            set<pair<int, int>> folded_seen;
            function<void(Node *)> scan_folded_false = [&](Node *n) {
                if (!n) return;
                if (auto cl = Is<Call>(n); cl && cl->builtin == B_ABORT && cl->from_contract) {
                    if (bucket_of(cl->line.fileidx) == 0 &&
                        folded_seen.insert({ cl->line.fileidx, cl->line.line }).second) {
                        string msg_s = (!cl->args.empty() && Is<StrLit>(cl->args[0]))
                                           ? string(Is<StrLit>(cl->args[0])->val) : string("contract failed");
                        folded_false_contracts++;
                        vitems.push_back({ cl->line.fileidx, cl->line.line, cl->line.col,
                                           "goose/contract/folded-false", "error",
                                           cat("statically-false contract lowered to unconditional abort: ", msg_s) });
                    }
                }
                // Do not descend into live contract `IfExpr::elseb` (only unconditional folded aborts count!).
                if (auto ie = Is<IfExpr>(n); ie && ie->contract) {
                    scan_folded_false(ie->cond);
                    scan_folded_false(ie->thenb);
                    return;
                }
                RunChildren(n, scan_folded_false);
            };
            set<tuple<int, int, int>> narrow_seen;
            vector<string> assumed_extern_fns, trusted_fns, comptime_tcb_fns;
            auto record_fn_escape = [&](SFunction *sf) {
                if (!sf) return;
                if (seen_fn.insert(sf).second) {
                    int bk = bucket_of(sf->line.fileidx);
                    ext_b[bk] += sf->isextern;
                    trusted_b[bk] += sf->trusted;
                    if (bk != 2) {
                        if (sf->isextern) assumed_extern_fns.push_back(string(sf->qname));
                        if (sf->trusted) trusted_fns.push_back(string(sf->qname));
                    }
                }
            };
            function<void(Node *)> scan_inlined_escapes = [&](Node *n) {
                if (!n) return;
                if (auto ib = Is<InlineBlock>(n); ib && ib->spec && ib->spec->sf)
                    record_fn_escape(ib->spec->sf);
                if (auto cl = Is<Call>(n); cl && cl->spec && cl->spec->sf)
                    record_fn_escape(cl->spec->sf);
                RunChildren(n, scan_inlined_escapes);
            };
            int lossy_f2i_count = 0;
            set<tuple<int, int, int>> lossy_f2i_seen;
            bool has_unresolved_abortfree = false;
            for (auto sp : ast.fnspecs) {
                if (!sp->sf) continue;
                // Catch inlined-and-unwrapped program/package `trusted` fns (whose `sp->live` became false).
                if (sp->sf->trusted && bucket_of(sp->sf->line.fileidx) != 2)
                    record_fn_escape(sp->sf);
                if (!sp->live) continue;
                record_fn_escape(sp->sf);
                if (sp->body) {
                    ScanBodyTraps(sp->body, add_trap, [&](const Line &ln) {
                        if (narrow_seen.insert({ ln.fileidx, ln.line, ln.col }).second)
                            narrow_b[bucket_of(ln.fileidx)]++;
                    });
                    // `53C-VERIF-P999-SOUNDS` (V5): Flag checked `float as int` casts in user code that trap
                    // on NaN/Inf/fractional in debug/checked but silently wrap to 0 in `--release`!
                    if (bucket_of(sp->sf->line.fileidx) == 0) {
                        function<void(Node *, bool)> scan_f2i = [&](Node *nd, bool allowed) {
                            if (!nd) return;
                            if (auto ie = Is<IfExpr>(nd)) {
                                if (ie->lowered) { scan_f2i(ie->lowered, allowed); return; }
                                if (auto bl = Is<BoolLit>(ie->cond)) {
                                    if (bl->val) scan_f2i(ie->thenb, allowed);
                                    else if (ie->elseb) scan_f2i(ie->elseb, allowed);
                                    return;
                                }
                            }
                            if (auto ib = Is<InlineBlock>(nd)) {
                                bool sub_allow = allowed || (ib->spec && ib->spec->sf && AllowsLossyF2I(ib->spec->sf));
                                if (ib->body) scan_f2i(ib->body, sub_allow);
                                return;
                            }
                            if (!allowed) {
                                if (auto ac = Is<AsCast>(nd); ac && !ac->unchecked && !ac->nochk &&
                                    ac->child && ac->child->exprtype && ac->child->exprtype->kind == TY_FLT &&
                                    ac->totype && ac->totype->kind == TY_INT && ac->totype->intstorage != IS_VARINT &&
                                    bucket_of(ac->line.fileidx) == 0 &&
                                    lossy_f2i_seen.insert({ ac->line.fileidx, ac->line.line, ac->line.col }).second) {
                                    lossy_f2i_count++;
                                    vitems.push_back({ ac->line.fileidx, ac->line.line, ac->line.col,
                                                       "goose/float/lossy-f2i",
                                                       cfg.verdict_mode == "full" ? "error" : "warning",
                                                       "checked float-to-int 'as' traps on NaN/Inf/fractional in debug/checked but silently wraps to 0 in --release; guard finiteness/range or use explicit 'as!'" });
                                }
                            }
                            RunChildren(nd, [&](Node *ch) { scan_f2i(ch, allowed); });
                        };
                        scan_f2i(sp->body, AllowsLossyF2I(sp->sf));
                    }
                    // `53C-VERIF-P999-SOUNDS`: Bridge upstream `abortfree fn` (both standalone AND `-O2`-inlined!) into `--verdict=full`!
                    auto check_af_body = [&](SFunction *af_sf, Node *af_body) {
                        ScanBodyTraps(af_body, [&](int, const char *kname, const Line &ln) {
                            has_unresolved_abortfree = true;
                            vitems.push_back({ ln.fileidx, ln.line, ln.col,
                                               "goose/abortfree/trap", "error",
                                               cat("abortfree fn `", af_sf->qname, "` has surviving runtime ", kname, " trap") });
                        }, [&](const Line &) {});
                    };
                    if (sp->sf->abortfree) check_af_body(sp->sf, sp->body);
                    else {
                        function<void(Node *)> scan_af_inlined = [&](Node *nd) {
                            if (!nd) return;
                            if (auto ib = Is<InlineBlock>(nd); ib && ib->spec && ib->spec->sf && ib->spec->sf->abortfree && ib->body) {
                                check_af_body(ib->spec->sf, ib->body);
                                return;
                            }
                            RunChildren(nd, scan_af_inlined);
                        };
                        scan_af_inlined(sp->body);
                    }
                    scan_folded_false(sp->body);
                    scan_inlined_escapes(sp->body);
                }
            }
            // Stage 38A: Deterministic BLAKE3 spec-lock digest over top-level program decl_fns + clauses + struct invariants + @spec::* notes
            // (matches `ComptimeDeclTables` & `checks::spec_lock_digest` 100%).
            string spec_lock_in;
            for (auto d : ast.topdecls) {
                if (auto fd = Is<FnDecl>(d); fd && fd->sf) {
                    auto sf = fd->sf;
                    if (bucket_of(sf->line.fileidx) != 0) continue;
                    if (sf->qname.rfind("__gs", 0) == 0) continue;
                    Append(spec_lock_in, "fn:", sf->qname, "\n");
                    if (sf->clause) {
                        string cs; sf->clause->Dump(cs, 0);
                        Append(spec_lock_in, "req:", cs, "\n");
                    }
                    for (auto &c_s : sf->requires_src) Append(spec_lock_in, "req:", c_s, "\n");
                    if (sf->promise) {
                        string ps; sf->promise->Dump(ps, 0);
                        Append(spec_lock_in, "ens:", ps, "\n");
                    }
                    for (auto &c_s : sf->ensures_src) Append(spec_lock_in, "ens:", c_s, "\n");
                    for (auto &nt : sf->notes)
                        if (nt.name.rfind("spec::", 0) == 0 || nt.name == "monoid" || nt.name == "associative" || nt.name == "commutative")
                            Append(spec_lock_in, "note:", nt.name, "(", nt.args, ")\n");
                }
            }
            for (auto d : ast.topdecls) {
                if (auto sd = Is<StructDecl>(d); sd && sd->st) {
                    auto st_d = sd->st;
                    if (st_d->isanon || bucket_of(st_d->line.fileidx) != 0) continue;
                    for (auto inv : st_d->invariants) {
                        string itxt;
                        bool prev_dw = dumpwritten;
                        dumpwritten = true;
                        inv->Dump(itxt, 0);
                        dumpwritten = prev_dw;
                        Append(spec_lock_in, "inv:", st_d->qname, ":", itxt, "\n");
                    }
                    for (auto &nt : st_d->notes)
                        if (nt.name.rfind("spec::", 0) == 0)
                            Append(spec_lock_in, "snote:", st_d->qname, ":", nt.name, "(", nt.args, ")\n");
                }
            }
            auto spec_lock_hex = Blake3::HashHex(spec_lock_in);
            // Track 39B-AC: Hardened anti-cheating spec-lock digest covering program + local packages
            // (canonical param/ret/field/variant types & notes, linear/sealed/let/trusted/extern/pure/checkfree,
            // extern ABI cname/dylib, const_requires, const globals, @verify::shadow/@law::*/@scenario/@constant_time/
            // @expect/@z3::*/#secret/#pii/@boundary/#const_check/#mono/#gpu::*, #check #run, #assert,
            // transitive AstSemanticHasher bodies of contract helper fns, and escape-delta counts).
            string hlock_in;
            Append(hlock_in, "v5\nbase:", spec_lock_hex, "\n");
            auto strip_root = [](string_view s) -> string_view {
                if (s.size() >= 2 && s[0] == ':' && s[1] == ':') s.remove_prefix(2);
                return s;
            };
            auto want_hardened_note = [&](const goose::Note &nt) -> bool {
                if (nt.kind == NK_VERIFY) return true;
                string_view nn = strip_root(nt.name);
                string_view ns = strip_root(nt.ns);
                if (ns == "gpu" || ns == "spec" || ns == "law" || ns == "verify" || ns == "vopr" || ns == "z3")
                    return true;
                return nn.rfind("spec::", 0) == 0 || nn.rfind("law::", 0) == 0 ||
                       nn.rfind("verify::", 0) == 0 || nn.rfind("vopr::", 0) == 0 ||
                       nn.rfind("z3::", 0) == 0 || nn.rfind("gpu::", 0) == 0 ||
                       nn == "gpu_kernel" || nn == "monoid" || nn == "associative" || nn == "commutative" ||
                       nn == "scenario" || nn == "constant_time" || nn == "expect" || nn == "sometimes" ||
                       nn == "secret" || nn == "pii" || nn == "boundary" || nn == "const_check" || nn == "mono";
            };
            auto append_note_canon = [&](const char *tag, string_view owner_nm, const goose::Note &nt) {
                Append(hlock_in, tag, owner_nm, ":", (int)nt.kind, ":", nt.ns, "::", nt.name,
                       "(", nt.args, "|", nt.expr_src, ")\n");
            };
            auto dump_type_canon = [](const TypeExpr *t) -> string {
                if (!t) return "_";
                string s;
                bool prev_dw = dumpwritten;
                dumpwritten = true;
                t->Dump(s);
                dumpwritten = prev_dw;
                return s;
            };
            auto dump_node_canon = [](const Node *nd) -> string {
                if (!nd) return "";
                string s;
                bool prev_dw = dumpwritten;
                dumpwritten = true;
                nd->Dump(s, 0);
                dumpwritten = prev_dw;
                return s;
            };
            auto dump_generics_canon = [&](const vector<GenericParam> &gs) {
                if (gs.empty()) return;
                hlock_in.push_back('<');
                for (size_t gi = 0; gi < gs.size(); gi++) {
                    if (gi) hlock_in.push_back(',');
                    Append(hlock_in, gs[gi].isconst ? "c:" : gs[gi].integer ? "i:" : "t:", gs[gi].name);
                    if (gs[gi].bound) Append(hlock_in, ":", dump_type_canon(gs[gi].bound));
                }
                hlock_in.push_back('>');
            };
            // Collect transitive helper callees referenced in parsed requires/ensures/olds/invariant/
            // const_requires/#assert/#check #run/@verify::shadow/defaultval ASTs
            // (immune to Optimizer constant-folding `valid(x) -> true` AND Z3 `ie->cond = true` elision!).
            unordered_map<string_view, vector<SFunction *>> fn_by_qname, fn_by_name;
            for (auto sf : ast.functions) {
                if (!sf || bucket_of(sf->line.fileidx) == 2) continue;
                fn_by_qname[sf->qname].push_back(sf);
                fn_by_name[sf->name].push_back(sf);
            }
            set<const SFunction *> contract_helpers;
            vector<const SFunction *> helper_work_sf;
            auto enqueue_helper_sf = [&](const SFunction *hsf) {
                if (!hsf || bucket_of(hsf->line.fileidx) == 2) return;
                if (contract_helpers.insert(hsf).second) helper_work_sf.push_back(hsf);
            };
            auto enqueue_by_name = [&](string_view nm, string_view cur_ns, int cur_fi) {
                while (!nm.empty() && (nm.front() == ' ' || nm.front() == '\t')) nm.remove_prefix(1);
                while (!nm.empty() && (nm.back() == ' ' || nm.back() == '\t')) nm.remove_suffix(1);
                if (nm.empty()) return;
                bool root_qual = (nm.size() >= 2 && nm[0] == ':' && nm[1] == ':');
                if (root_qual) nm.remove_prefix(2);
                if (!root_qual && !cur_ns.empty() && nm.find("::") == string_view::npos) {
                    string q = cat(cur_ns, "::", nm);
                    if (auto it = fn_by_qname.find(q); it != fn_by_qname.end())
                        for (auto h : it->second) enqueue_helper_sf(h);
                }
                if (auto pos = nm.find("::"); pos != string_view::npos && pos > 0) {
                    string_view ans = ast.ResolveNsAlias(cur_fi, nm.substr(0, pos));
                    string q = cat(ans, nm.substr(pos));
                    if (auto it = fn_by_qname.find(q); it != fn_by_qname.end())
                        for (auto h : it->second) enqueue_helper_sf(h);
                }
                if (auto it = fn_by_qname.find(nm); it != fn_by_qname.end())
                    for (auto h : it->second) enqueue_helper_sf(h);
                if (auto it = fn_by_name.find(nm); it != fn_by_name.end())
                    for (auto h : it->second) enqueue_helper_sf(h);
            };
            auto scan_parsed_calls = [&](Node *root, string_view cur_ns, int cur_fi,
                                         const unordered_set<string_view> *skip_locals = nullptr) {
                unordered_set<string_view> locals;
                if (skip_locals) locals = *skip_locals;
                function<void(Node *)> w = [&](Node *x) {
                    if (!x) return;
                    if (auto vd = Is<VarDecl>(x)) {
                        for (auto &nm : vd->names) locals.insert(nm);
                    } else if (auto fl = Is<ForLoop>(x)) {
                        if (!fl->var.empty()) locals.insert(fl->var);
                        if (!fl->idxvar.empty()) locals.insert(fl->idxvar);
                    }
                    if (auto cl = Is<Call>(x); cl && cl->builtin < 0) {
                        if (cl->spec && cl->spec->sf) enqueue_helper_sf(cl->spec->sf);
                        if (auto id = Is<Ident>(cl->callee)) {
                            enqueue_by_name(id->name, cur_ns, cur_fi);
                        } else if (auto dt = Is<Dot>(cl->callee)) {
                            if (auto it = fn_by_name.find(dt->name); it != fn_by_name.end())
                                for (auto h : it->second) enqueue_helper_sf(h);
                        }
                    } else if (auto id = Is<Ident>(x)) {
                        if (id->fnref) enqueue_helper_sf(id->fnref);
                        else if (!id->vdef && !locals.count(id->name))
                            enqueue_by_name(id->name, cur_ns, cur_fi);
                    }
                    if (auto ib = Is<InlineBlock>(x); ib && ib->spec && ib->spec->sf)
                        enqueue_helper_sf(ib->spec->sf);
                    RunChildren(x, w);
                };
                w(root);
            };
            for (auto d : ast.topdecls) {
                if (auto fd = Is<FnDecl>(d); fd && fd->sf) {
                    auto sf = fd->sf;
                    int bk = bucket_of(sf->line.fileidx);
                    if (bk == 2 || sf->qname.rfind("__gs", 0) == 0) continue;
                    unordered_set<string_view> pnames;
                    for (auto &pm : sf->params) pnames.insert(pm.name);
                    Append(hlock_in, "fn:", bk, ":", sf->qname);
                    dump_generics_canon(sf->generics);
                    Append(hlock_in,
                           "|p=", sf->ispure ? 1 : 0, "|t=", sf->trusted ? 1 : 0,
                           "|e=", sf->isextern ? 1 : 0, "|x=", sf->isexport ? 1 : 0,
                           "|cf=", sf->checkfree ? 1 : 0,
                           "|sh=", sf->shadow_tested ? 1 : 0, ":", sf->shadow_ref);
                    if (sf->isextern || sf->isexport) Append(hlock_in, "|abi=", sf->cname, "@", sf->dylib);
                    hlock_in.push_back('(');
                    for (size_t pi = 0; pi < sf->params.size(); pi++) {
                        if (pi) hlock_in.push_back(',');
                        Append(hlock_in, sf->params[pi].isvar ? "var " : "", dump_type_canon(sf->params[pi].type));
                        if (sf->params[pi].defaultval) {
                            Append(hlock_in, "=", dump_node_canon(sf->params[pi].defaultval));
                            scan_parsed_calls(sf->params[pi].defaultval, sf->ns, sf->line.fileidx, &pnames);
                        }
                        for (auto &pnt : sf->params[pi].notes)
                            if (want_hardened_note(pnt))
                                Append(hlock_in, "[pn:", (int)pnt.kind, ":", pnt.ns, "::", pnt.name,
                                       "(", pnt.args, "|", pnt.expr_src, ")]");
                    }
                    hlock_in.append(")->");
                    for (size_t ri = 0; ri < sf->rets.size(); ri++) {
                        if (ri) hlock_in.push_back(',');
                        Append(hlock_in, dump_type_canon(sf->rets[ri]));
                    }
                    hlock_in.push_back('\n');
                    for (auto ca : sf->const_requires)
                        if (ca && ca->cond) {
                            Append(hlock_in, "creq:", dump_node_canon(ca->cond), "\n");
                            scan_parsed_calls(ca->cond, sf->ns, sf->line.fileidx, &pnames);
                        }
                    if (sf->clause) {
                        Append(hlock_in, "req:", dump_node_canon(sf->clause), "\n");
                        scan_parsed_calls(sf->clause, sf->ns, sf->line.fileidx, &pnames);
                    }
                    for (auto &c_s : sf->requires_src) Append(hlock_in, "req:", c_s, "\n");
                    if (sf->promise) {
                        Append(hlock_in, "ens:", dump_node_canon(sf->promise), "\n");
                        scan_parsed_calls(sf->promise, sf->ns, sf->line.fileidx, &pnames);
                    }
                    for (auto &c_s : sf->ensures_src) Append(hlock_in, "ens:", c_s, "\n");
                    for (auto rn : sf->requires_) scan_parsed_calls(rn, sf->ns, sf->line.fileidx, &pnames);
                    for (auto en : sf->ensures_) scan_parsed_calls(en, sf->ns, sf->line.fileidx, &pnames);
                    for (auto ol : sf->olds) scan_parsed_calls(ol, sf->ns, sf->line.fileidx, &pnames);
                    // `54A-Z3-DBC-CHECK-DEEP` (`EXP-VF2a`): Hash pre-elision loop `invariant` clauses (`IfExpr::contract == 3`)
                    // into `hardened_spec_lock_blake3` and enqueue their callees into `contract_helpers`.
                    {
                        set<tuple<int, int, int>> seen_linv;
                        function<void(Node *)> scan_linv = [&](Node *x) {
                            if (!x || Is<InlineBlock>(x)) return;
                            if (auto ie = Is<IfExpr>(x); ie && ie->contract == 3 && ie->cond) {
                                auto &ol = ie->Origin()->line;
                                if (seen_linv.insert({ ol.fileidx, ol.line, ol.col }).second) {
                                    Node *cnd = ie->cond;
                                    if (auto oit = orig_contract_cond.find(ie); oit != orig_contract_cond.end() && oit->second)
                                        cnd = oit->second;
                                    Append(hlock_in, "linv:", sf->qname, ":", dump_node_canon(cnd), "\n");
                                    scan_parsed_calls(cnd, sf->ns, sf->line.fileidx, &pnames);
                                }
                            }
                            RunChildren(x, scan_linv);
                        };
                        if (sf->body) scan_linv(sf->body);
                        else {
                            for (auto sp : sf->specs)
                                if (sp && sp->body) scan_linv(sp->body);
                        }
                    }
                    if (!sf->shadow_ref.empty()) enqueue_by_name(sf->shadow_ref, sf->ns, sf->line.fileidx);
                    for (auto &nt : sf->notes) {
                        if (want_hardened_note(nt)) append_note_canon("note:", sf->qname, nt);
                        string_view nn = strip_root(nt.name), nns = strip_root(nt.ns);
                        if (nn == "expect" || nn == "scenario" || nn == "const_check")
                            enqueue_helper_sf(sf);
                        bool is_oracle_note =
                            nn == "verify::shadow" || (nns == "verify" && nn == "shadow") ||
                            nn == "law::roundtrip" || nn == "law::non_malleable" ||
                            nn == "law::equiv" || nn == "law::conservation" ||
                            (nns == "law" && (nn == "roundtrip" || nn == "non_malleable" ||
                                              nn == "equiv" || nn == "conservation"));
                        if (is_oracle_note) {
                            string_view a = nt.args;
                            while (!a.empty() && (a.front() == ' ' || a.front() == '"' || a.front() == '(')) a.remove_prefix(1);
                            while (!a.empty() && (a.back() == ' ' || a.back() == '"' || a.back() == ')')) a.remove_suffix(1);
                            if (auto comma = a.find(','); comma != string_view::npos) {
                                a = a.substr(0, comma);
                                while (!a.empty() && (a.back() == ' ' || a.back() == '"')) a.remove_suffix(1);
                            }
                            if (!a.empty()) enqueue_by_name(a, sf->ns, sf->line.fileidx);
                        }
                    }
                } else if (auto sd = Is<StructDecl>(d); sd && sd->st) {
                    auto st_d = sd->st;
                    int bk = bucket_of(st_d->line.fileidx);
                    if (st_d->isanon || bk == 2) continue;
                    Append(hlock_in, "st:", bk, ":", st_d->qname);
                    dump_generics_canon(st_d->generics);
                    Append(hlock_in, "|sealed=", st_d->issealed ? 1 : 0, "\n");
                    for (auto &fl : st_d->fields) {
                        if (fl.hidden) continue;
                        Append(hlock_in, "fld:", st_d->qname, ".", fl.name, ":", dump_type_canon(fl.type),
                               "|let=", fl.isconst ? 1 : 0, "|seal=", fl.sealed ? 1 : 0);
                        if (fl.defaultval) {
                            Append(hlock_in, "=", dump_node_canon(fl.defaultval));
                            scan_parsed_calls(fl.defaultval, st_d->ns, st_d->line.fileidx);
                        }
                        hlock_in.push_back('\n');
                        for (auto &fnt : fl.notes)
                            if (want_hardened_note(fnt)) append_note_canon("fnote:", fl.name, fnt);
                    }
                    for (auto ca : st_d->const_requires)
                        if (ca && ca->cond) {
                            Append(hlock_in, "screq:", st_d->qname, ":", dump_node_canon(ca->cond), "\n");
                            scan_parsed_calls(ca->cond, st_d->ns, st_d->line.fileidx);
                        }
                    for (auto inv : st_d->invariants) {
                        Append(hlock_in, "inv:", st_d->qname, ":", dump_node_canon(inv), "\n");
                        scan_parsed_calls(inv, st_d->ns, st_d->line.fileidx);
                    }
                    for (auto inst : st_d->insts)
                        for (auto inv : inst->invariants) scan_parsed_calls(inv, st_d->ns, st_d->line.fileidx);
                    for (auto &nt : st_d->notes)
                        if (want_hardened_note(nt)) append_note_canon("snote:", st_d->qname, nt);
                } else if (auto ed = Is<EnumDecl>(d); ed && ed->en) {
                    auto en = ed->en;
                    int bk = bucket_of(en->line.fileidx);
                    if (bk == 2) continue;
                    Append(hlock_in, "en:", bk, ":", en->qname);
                    dump_generics_canon(en->generics);
                    hlock_in.push_back('\n');
                    for (auto &nt : en->notes)
                        if (want_hardened_note(nt)) append_note_canon("enote:", en->qname, nt);
                    for (auto cr : en->const_requires)
                        Append(hlock_in, "ereq:", en->qname, ":", dump_node_canon(cr->cond), "\n");
                    for (auto &v : en->variants) {
                        Append(hlock_in, "var:", en->qname, ".", v.name, "|pay=", v.has_payload ? 1 : 0, "\n");
                        for (auto &vnt : v.notes)
                            if (want_hardened_note(vnt)) append_note_canon("vnote:", v.name, vnt);
                        for (auto &fl : v.fields) {
                            Append(hlock_in, "vfld:", v.name, ".", fl.name, ":", dump_type_canon(fl.type), "\n");
                            for (auto &fnt : fl.notes)
                                if (want_hardened_note(fnt)) append_note_canon("vfnote:", fl.name, fnt);
                        }
                    }
                } else if (auto vd = Is<VarDecl>(d); vd) {
                    int bk = bucket_of(vd->line.fileidx);
                    if (bk == 2) continue;
                    const char *vtag = vd->isconst ? "c" : vd->isvar ? "v" : "l";
                    for (size_t vi = 0; vi < vd->defs.size(); vi++) {
                        auto def = vd->defs[vi];
                        if (!def) continue;
                        Node *ini = vi < vd->inits.size() ? vd->inits[vi] : nullptr;
                        Append(hlock_in, "glob:", bk, ":", vtag, ":");
                        if (!vd->ns.empty()) Append(hlock_in, vd->ns, "::");
                        Append(hlock_in, def->name, ":", dump_type_canon(def->type),
                               "=", dump_node_canon(ini), "\n");
                        if (ini) scan_parsed_calls(ini, vd->ns, vd->line.fileidx);
                    }
                    for (auto &vnt : vd->notes)
                        if (want_hardened_note(vnt))
                            append_note_canon("gnote:", !vd->names.empty() ? vd->names[0] : string_view(""), vnt);
                }
            }
            for (auto &nt : ast.standalone_notes) {
                if (bucket_of(nt.line.fileidx) == 2) continue;
                if (want_hardened_note(nt)) append_note_canon("mnote:", "", nt);
            }
            // Hash #check #run and top-level #assert inventory (program + local packages) and enqueue their callees.
            for (auto &rq : ast.check_requests) {
                if (bucket_of(rq.line.fileidx) == 2) continue;
                Append(hlock_in, "check_run:", rq.call, "\n");
                string_view rc = rq.call;
                auto lp = rc.find('(');
                if (lp != string_view::npos) rc = rc.substr(0, lp);
                enqueue_by_name(rc, "", rq.line.fileidx);
            }
            for (auto ca : ast.top_const_asserts) {
                if (!ca || bucket_of(ca->line.fileidx) == 2) continue;
                Append(hlock_in, "const_assert:", dump_node_canon(ca->cond), "\n");
                scan_parsed_calls(ca->cond, "", ca->line.fileidx);
            }
            while (!helper_work_sf.empty()) {
                auto hsf = helper_work_sf.back();
                helper_work_sf.pop_back();
                unordered_set<string_view> hpnames;
                for (auto &pm : hsf->params) hpnames.insert(pm.name);
                if (hsf->body) scan_parsed_calls(hsf->body, hsf->ns, hsf->line.fileidx, &hpnames);
                for (auto sp : hsf->specs)
                    if (sp && sp->body) scan_parsed_calls(sp->body, hsf->ns, hsf->line.fileidx, &hpnames);
            }
            vector<pair<string, string>> helper_digests;
            unique_ptr<ast_hash::AstSemanticHasher> h_hasher;
            for (auto hsf : contract_helpers) {
                string hdig;
                if (auto it = ast.pre_opt_fn_hashes.find(hsf); it != ast.pre_opt_fn_hashes.end()) {
                    hdig = it->second;
                } else {
                    if (!h_hasher) h_hasher = make_unique<ast_hash::AstSemanticHasher>(ast);
                    hdig = h_hasher->HashFunction(hsf);
                }
                helper_digests.push_back({ string(hsf->qname), std::move(hdig) });
            }
            std::sort(helper_digests.begin(), helper_digests.end());
            for (auto &[hnm, hdig] : helper_digests) Append(hlock_in, "helper:", hnm, ":", hdig, "\n");
            // Bind escape-delta baseline counts so refactors/evolvers cannot smuggle new escapes.
            Append(hlock_in, "escapes:p_ext=", ext_b[0], ",p_tr=", trusted_b[0], ",p_nar=", narrow_b[0],
                   ",k_ext=", ext_b[1], ",k_tr=", trusted_b[1], ",k_nar=", narrow_b[1], "\n");
            auto hardened_spec_lock_hex = Blake3::HashHex(hlock_in);
            bool fail_spec_lock = (!cfg.spec_lock_expected.empty() &&
                                   hardened_spec_lock_hex != cfg.spec_lock_expected);
            if (fail_spec_lock) {
                vitems.push_back({ 0, 1, 1, "goose/spec-lock/mismatch", "error",
                                   cat("--spec-lock drift: expected ", cfg.spec_lock_expected,
                                       ", got ", hardened_spec_lock_hex) });
            }
            std::sort(trap_sites.begin(), trap_sites.end(), [](const TrapSite &a, const TrapSite &b) {
                return tie(a.file, a.line, a.col, a.kind_id) < tie(b.file, b.line, b.col, b.kind_id);
            });
            int trap_counts[5] = {};
            for (int k = 0; k < 5; k++) trap_counts[k] = trap_counts_b[0][k] + trap_counts_b[1][k];
            int trap_total = trap_counts[0] + trap_counts[1] + trap_counts[2] + trap_counts[3] + trap_counts[4];
            int ext_cnt = ext_b[0] + ext_b[1], trusted_cnt = trusted_b[0] + trusted_b[1], narrow_cnt = narrow_b[0] + narrow_b[1];
            auto btot = [&](int bk) {
                return trap_counts_b[bk][0] + trap_counts_b[bk][1] + trap_counts_b[bk][2] +
                       trap_counts_b[bk][3] + trap_counts_b[bk][4];
            };
            VerifyGpuAbortFree(ast, false);
            int kept = total - proven;
            bool fail_unbroken = (mut_total > 0 && unbroken > 0);
            bool fail_admitted = (admitted_by_assert > 0);
            bool fail_deliver = (cfg.verdict_mode == "full") &&
                                (cfg.unslop_proven > 0 || cfg.todo_dbg_count > 0);
            bool has_unresolved_cf = false;
            if (bce_sum && !bce_sum->checkfreefails.empty()) {
                for (auto &cf : bce_sum->checkfreefails) {
                    bool all_elided = !cf.nodes.empty();
                    for (auto nd : cf.nodes) {
                        bool elided = false;
                        if (auto ix = Is<Index>(nd)) elided = ix->nobc;
                        else if (auto se = Is<SliceExpr>(nd)) elided = se->nobc;
                        else if (auto ac = Is<AsCast>(nd)) elided = ac->nobc;
                        else if (auto cl = Is<Call>(nd)) elided = cl->nobc;
                        if (!elided) { all_elided = false; break; }
                    }
                    if (!all_elided) {
                        has_unresolved_cf = true;
                        vitems.push_back({ cf.line.fileidx, cf.line.line, cf.line.col,
                                           "goose/checkfree/bounds", "error", cf.msg });
                    }
                }
            }
            for (auto &ct : ast.comptime_tcb) comptime_tcb_fns.push_back(ct.call);
            auto norm_str_arr = [](vector<string> &v) {
                std::sort(v.begin(), v.end());
                v.erase(std::unique(v.begin(), v.end()), v.end());
            };
            norm_str_arr(assumed_extern_fns);
            norm_str_arr(trusted_fns);
            norm_str_arr(comptime_tcb_fns);
            norm_str_arr(partial_recursive_fns);
            // `53C-VERIF-P999-SOUNDS` (V2): Fail `--verdict=full` on unallowlisted `partial_recursive_fns`.
            bool fail_partial_rec = false;
            if (cfg.verdict_mode == "full" && !partial_recursive_fns.empty()) {
                for (auto &nm : partial_recursive_fns) {
                    const SFunction *unallowed_sf = nullptr;
                    bool any_matched = false;
                    for (auto sf : ast.functions) {
                        if (!sf || sf->qname != nm) continue;
                        any_matched = true;
                        if (!AllowsPartialRecursive(sf)) { unallowed_sf = sf; break; }
                    }
                    if (!any_matched || unallowed_sf != nullptr) {
                        fail_partial_rec = true;
                        int fi = unallowed_sf ? unallowed_sf->line.fileidx : 0;
                        int ln = unallowed_sf ? unallowed_sf->line.line : 1;
                        int col = unallowed_sf ? unallowed_sf->line.col : 1;
                        vitems.push_back({ fi, ln, col, "goose/contract/partial-recursive", "error",
                                           cat("recursive fn `", nm, "` proved only for partial correctness (add @z3::decreases(...) or @allow::partial_recursive)") });
                    }
                }
            }
            bool fail_lossy_f2i = (cfg.verdict_mode == "full") && (lossy_f2i_count > 0);
            bool pass = kept == 0 && vacuous == 0 && unknown == 0 && overbudget == 0 &&
                        lawfailed == 0 && ast.gpu_kernels_failed == 0 &&
                        checkfree_req_errors == 0 && decreases_failed == 0 && inconsistent_recursive == 0 &&
                        liskov_violations == 0 &&
                        !has_unresolved_cf && !has_unresolved_abortfree && !fail_partial_rec && !fail_lossy_f2i &&
                        folded_false_contracts == 0 && !fail_admitted && !fail_spec_lock && quake_flaky == 0 &&
                        !fail_deliver &&
                        (!cfg.mutate || (mut_survived == 0 && !fail_unbroken));
            int b_ie = bce_sum ? bce_sum->idxelided + idxproved : idxproved;
            int b_it = bce_sum ? bce_sum->idxtotal : idxtotal;
            int b_se = bce_sum ? bce_sum->slelided + sliceproved : sliceproved;
            int b_st = bce_sum ? bce_sum->sltotal : slicetotal;
            int b_bce_elided = bce_sum ? (bce_sum->idxelided + bce_sum->slelided + bce_sum->popelided + bce_sum->assertelided + bce_sum->nochkelided) : 0;
            const char *mode_s = cfg.verdict_mode.empty() ? "default" : cfg.verdict_mode.c_str();
            // Stage 48A: Build canonical `gfork.cert.v1` JSON for single-shot `goose build --verdict=full`
            // `.note.gfork.cert` / `.gfcert` embedding (64-zero `text_blake3` patched in-place post-link).
            if (cfg.cert_json_out && pass) {
                auto append_jarr = [](string &dst, const char *k, const vector<string> &v) {
                    Append(dst, ",\"", k, "\":[");
                    for (size_t idx = 0; idx < v.size(); idx++) {
                        if (idx) dst.push_back(',');
                        dst += JsonQ(v[idx]);
                    }
                    dst.push_back(']');
                };
                string cjson;
                const char *fpc_s = cfg.fp_contract.empty() ? "default" : cfg.fp_contract.c_str();
                Append(cjson, "{\"schema\":\"gfork.cert.v1\",\"verdict\":\"PASS\",\"mode\":\"", mode_s,
                       "\",\"text_blake3\":\"0000000000000000000000000000000000000000000000000000000000000000\"",
                       ",\"spec_lock_blake3\":\"", spec_lock_hex,
                       "\",\"hardened_spec_lock_blake3\":\"", hardened_spec_lock_hex,
                       "\",\"contracts_proved\":", proven, ",\"contracts_total\":", total,
                       ",\"laws_proved\":", lawproven, ",\"bce_elided\":", b_bce_elided,
                       ",\"surviving_traps\":", trap_total,
                       ",\"gpu_kernels_proved\":", ast.gpu_kernels_proved,
                       ",\"gpu_kernels_total\":", ast.gpu_kernels_total,
                       ",\"fp_contract\":\"", fpc_s, "\"");
                if (!cfg.hw_leaves_receipt_blake3.empty())
                    Append(cjson, ",\"hw_leaves_receipt_blake3\":\"", cfg.hw_leaves_receipt_blake3, "\"");
                append_jarr(cjson, "assumed_extern_fns", assumed_extern_fns);
                append_jarr(cjson, "trusted_fns", trusted_fns);
                append_jarr(cjson, "comptime_tcb_fns", comptime_tcb_fns);
                append_jarr(cjson, "partial_recursive_fns", partial_recursive_fns);
                cjson.push_back('}');
                *cfg.cert_json_out = std::move(cjson);
            }
            if (cfg.verdict_format == "json") {
                fprintf(cfg.msgs,
                        "{\"verdict\":\"%s\",\"mode\":\"%s\",\"schema\":\"gfork.verdict.v1\",\"spec_lock_blake3\":\"%s\",\"hardened_spec_lock_blake3\":\"%s\","
                        "\"contracts\":{\"proved\":%d,\"total\":%d,\"vacuous\":%d,\"kept\":%d,\"unknown\":%d,\"overbudget\":%d,\"folded_false\":%d},"
                        "\"laws\":{\"proved\":%d,\"total\":%d,\"failed\":%d},"
                        "\"gpu_kernels\":{\"proved\":%d,\"total\":%d,\"failed\":%d},"
                        "\"bounds\":{\"index_elided\":%d,\"index_total\":%d,\"pop_elided\":%d,\"pop_total\":%d,\"slice_elided\":%d,\"slice_total\":%d,\"assert_elided\":%d,\"bce_elided\":%d},"
                        "\"surviving_traps\":{\"total\":%d,\"bounds\":%d,\"div\":%d,\"overflow\":%d,\"assert\":%d,\"abort\":%d,\"sites\":[",
                        pass ? "PASS" : "FAIL", mode_s, spec_lock_hex.c_str(), hardened_spec_lock_hex.c_str(),
                        proven, total, vacuous, kept, unknown, overbudget, folded_false_contracts,
                        lawproven, lawtotal, lawfailed,
                        ast.gpu_kernels_proved, ast.gpu_kernels_total, ast.gpu_kernels_failed,
                        b_ie, b_it, popproved, poptotal, b_se, b_st, assertproved, b_bce_elided,
                        trap_total, trap_counts[0], trap_counts[1], trap_counts[2], trap_counts[3], trap_counts[4]);
                for (size_t ti = 0; ti < trap_sites.size(); ti++) {
                    auto &ts = trap_sites[ti];
                    fprintf(cfg.msgs, "%s{\"kind\":\"%s\",\"file\":%s,\"line\":%d,\"col\":%d}",
                            ti ? "," : "", ts.kind, JsonQ(ast.sources[ts.file].first).c_str(), max(1, ts.line), max(1, ts.col));
                }
                static const char *const kBNames[3] = { "program", "package", "stdlib" };
                fprintf(cfg.msgs,
                        "]},\"escapes\":{\"extern\":%d,\"trusted\":%d,\"narrowing\":%d},\"buckets\":{",
                        ext_cnt, trusted_cnt, narrow_cnt);
                for (int bk = 0; bk < 3; bk++) {
                    fprintf(cfg.msgs,
                            "%s\"%s\":{\"traps\":%d,\"bounds\":%d,\"div\":%d,\"overflow\":%d,\"assert\":%d,\"abort\":%d,\"extern\":%d,\"trusted\":%d,\"narrowing\":%d}",
                            bk ? "," : "", kBNames[bk], btot(bk),
                            trap_counts_b[bk][0], trap_counts_b[bk][1], trap_counts_b[bk][2],
                            trap_counts_b[bk][3], trap_counts_b[bk][4],
                            ext_b[bk], trusted_b[bk], narrow_b[bk]);
                }
                fprintf(cfg.msgs, "},\"shadow_tested\":[");
                for (size_t si = 0; si < shadow_fns.size(); si++) {
                    auto sf = shadow_fns[si];
                    auto file = sf->line.fileidx >= 0 && sf->line.fileidx < (int)ast.sources.size()
                                    ? ast.sources[sf->line.fileidx].first : "?";
                    fprintf(cfg.msgs, "%s{\"fn\":%s,\"ref\":%s,\"file\":%s,\"line\":%d}",
                            si ? "," : "", JsonQ(sf->qname).c_str(), JsonQ(sf->shadow_ref).c_str(),
                            JsonQ(file).c_str(), max(1, sf->line.line));
                }
                fprintf(cfg.msgs, "],");
                auto emit_str_arr = [&](const char *k, const vector<string> &v) {
                    fprintf(cfg.msgs, "\"%s\":[", k);
                    for (size_t idx = 0; idx < v.size(); idx++)
                        fprintf(cfg.msgs, "%s%s", idx ? "," : "", JsonQ(v[idx]).c_str());
                    fprintf(cfg.msgs, "],");
                };
                emit_str_arr("assumed_extern_fns", assumed_extern_fns);
                emit_str_arr("trusted_fns", trusted_fns);
                emit_str_arr("comptime_tcb_fns", comptime_tcb_fns);
                emit_str_arr("partial_recursive_fns", partial_recursive_fns);
                fprintf(cfg.msgs, "\"mutants\":{\"killed\":%d,\"total\":%d,\"survived\":%d,\"unbroken\":%d,\"clauses_tested\":%d,\"zero_site_fns\":%d},"
                        "\"liskov_violations\":%d,"
                        "\"extern_check_ensures\":%s,"
                        "\"spec_audit\":{\"folded_false\":%d,\"unbroken\":%d,\"unused_assumptions\":%d,\"admitted_by_assert\":%d,\"rlimit_headroom_warns\":%d,\"program_aborts\":%d,\"program_trusted\":%d,\"program_narrowing\":%d,\"unslop_proven\":%d,\"todo_dbg\":%d}",
                        mut_killed, mut_total, mut_survived, unbroken, (int)breaks.size(), mut_zero_site_fns,
                        liskov_violations,
                        ast.extern_check_ensures ? "true" : "false",
                        folded_false_contracts, unbroken, unused_assumptions_total, admitted_by_assert,
                        rlimit_headroom_warns, trap_counts_b[0][4], trusted_b[0], narrow_b[0],
                        cfg.unslop_proven, cfg.todo_dbg_count);
                fprintf(cfg.msgs, ",\"modifies\":{");
                {
                    bool first_m = true;
                    for (auto &[fn_nm, mods] : modifies_map) {
                        fprintf(cfg.msgs, "%s%s:[", first_m ? "" : ",", JsonQ(fn_nm).c_str());
                        first_m = false;
                        for (size_t mi = 0; mi < mods.size(); mi++)
                            fprintf(cfg.msgs, "%s%s", mi ? "," : "", JsonQ(mods[mi]).c_str());
                        fprintf(cfg.msgs, "]");
                    }
                }
                fprintf(cfg.msgs, "}");
                if (!cfg.audit_json.empty()) {
                    fprintf(cfg.msgs, ",\"audit\":%s", cfg.audit_json.c_str());
                }
                if (collect_claims) {
                    fprintf(cfg.msgs, ",\"claims\":{\"z3\":[");
                    for (size_t ci = 0; ci < z3_claims.size(); ci++) {
                        auto &zc = z3_claims[ci];
                        auto file = zc.file >= 0 && zc.file < (int)ast.sources.size() ? ast.sources[zc.file].first : "?";
                        fprintf(cfg.msgs, "%s{\"kind\":%s,\"file\":%s,\"line\":%d,\"pc_total\":%d,\"smt_hash\":\"%s\",\"core\":[",
                                ci ? "," : "", JsonQ(zc.kind).c_str(), JsonQ(file).c_str(),
                                max(1, zc.line), zc.pc_total, zc.smt_hash.c_str());
                        for (size_t j = 0; j < zc.core_ids.size(); j++)
                            fprintf(cfg.msgs, "%s%d", j ? "," : "", zc.core_ids[j]);
                        fprintf(cfg.msgs, "]}");
                    }
                    fprintf(cfg.msgs, "],\"bce\":[");
                    if (bce_sum) {
                        for (size_t bi = 0; bi < bce_sum->claims.size(); bi++) {
                            auto &bc = bce_sum->claims[bi];
                            auto file = bc.file >= 0 && bc.file < (int)ast.sources.size() ? ast.sources[bc.file].first : "?";
                            fprintf(cfg.msgs, "%s{\"kind\":%s,\"fn\":%s,\"file\":%s,\"line\":%d,\"col\":%d,\"subproofs\":[",
                                    bi ? "," : "", JsonQ(bc.kind).c_str(), JsonQ(bc.fn_name).c_str(),
                                    JsonQ(file).c_str(), max(1, bc.line), max(1, bc.col));
                            for (size_t si = 0; si < bc.subproofs.size(); si++) {
                                auto &sp = bc.subproofs[si];
                                fprintf(cfg.msgs, "%s{\"kind\":%s,\"src\":%d,\"dst\":%d,\"bound\":%lld,\"edges\":[",
                                        si ? "," : "", JsonQ(sp.kind).c_str(), sp.src, sp.dst, (long long)sp.bound);
                                for (size_t ei = 0; ei < sp.edges.size(); ei++) {
                                    auto &ed = sp.edges[ei];
                                    fprintf(cfg.msgs, "%s[%d,%d,%lld,%d]", ei ? "," : "", ed.from, ed.to, (long long)ed.w, (int)ed.prov);
                                }
                                fprintf(cfg.msgs, "]}");
                            }
                            fprintf(cfg.msgs, "]}");
                        }
                    }
                    fprintf(cfg.msgs, "]}");
                }
                fprintf(cfg.msgs, ",\"failures\":[");
                for (size_t fi_idx = 0; fi_idx < failures.size(); fi_idx++) {
                    auto &fd = failures[fi_idx];
                    auto file = fd.file >= 0 && fd.file < (int)ast.sources.size() ? ast.sources[fd.file].first : "?";
                    fprintf(cfg.msgs,
                            "%s{\"file\":%s,\"line\":%d,\"col\":%d,\"fn\":%s,\"kind\":%s,\"clause\":%s,"
                            "\"reason_code\":%s,\"callee_qname\":%s,\"repair_hint\":%s,\"bindings\":{",
                            fi_idx ? "," : "", JsonQ(file).c_str(), max(1, fd.line), max(1, fd.col),
                            JsonQ(fd.fn_qname).c_str(), JsonQ(fd.kind).c_str(), JsonQ(fd.clause).c_str(),
                            JsonQ(fd.reason_code).c_str(), JsonQ(fd.callee_qname).c_str(),
                            JsonQ(fd.repair_hint).c_str());
                    bool fb = true;
                    for (auto &[bk_n, bv_n] : fd.bindings) {
                        fprintf(cfg.msgs, "%s%s:%s", fb ? "" : ",", JsonQ(bk_n).c_str(), JsonQ(bv_n).c_str());
                        fb = false;
                    }
                    fprintf(cfg.msgs, "}}");
                }
                fprintf(cfg.msgs, "],\"items\":[");
                bool first = true;
                auto emit_json_item = [&](const string &rule, const string &lvl, int fi, int ln, int col, const string &msg) {
                    auto file = fi >= 0 && fi < (int)ast.sources.size() ? ast.sources[fi].first : "?";
                    fprintf(cfg.msgs, "%s{\"rule\":%s,\"level\":%s,\"file\":%s,\"line\":%d,\"col\":%d%s,\"message\":%s}",
                            first ? "" : ",", JsonQ(rule).c_str(), JsonQ(lvl).c_str(),
                            JsonQ(file).c_str(), max(1, ln), max(1, col),
                            (fi >= 0 && ast.runsites.count(fi) > 0) ? ",\"generated\":true" : "",
                            JsonQ(msg).c_str());
                    first = false;
                };
                for (auto &it : vitems) emit_json_item(it.rule_id, it.level, it.file, it.line, it.col, it.msg);
                for (auto &gi : ast.gpu_verdict_items) emit_json_item(gi.rule, gi.level, gi.file, gi.line, gi.col, gi.msg);
                for (auto &ei : cfg.extra_items) emit_json_item(ei.rule, ei.level, ei.file, ei.line, ei.col, ei.msg);
                for (auto &m : mutants)
                    if (!m.killed)
                        emit_json_item("goose/mutant/survived", "warning", m.file, m.line, 1, cat("mutant survived: ", m.what));
                if (mut_total > 0) {
                    for (auto &b : breaks)
                        if (b.second == 0)
                            emit_json_item("goose/mutant/unbroken", "warning", b.first.first, b.first.second, 1,
                                           "contract clause unbroken by all generated mutants (possible tautology)");
                }
                fprintf(cfg.msgs, "]}\n");
            } else if (cfg.verdict_format == "sarif") {
                fprintf(cfg.msgs,
                        "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\","
                        "\"runs\":[{\"tool\":{\"driver\":{\"name\":\"goose\",\"informationUri\":\"https://github.com/mvolkau-red/goose\","
                        "\"rules\":[{\"id\":\"goose/contract/proved\"},{\"id\":\"goose/contract/kept\"},{\"id\":\"goose/contract/vacuous\"},"
                        "{\"id\":\"goose/contract/unknown\"},{\"id\":\"goose/law/associative\"},{\"id\":\"goose/law/commutative\"},"
                        "{\"id\":\"goose/law/monoid-left-id\"},{\"id\":\"goose/law/monoid-right-id\"},{\"id\":\"goose/law/invalid\"},"
                        "{\"id\":\"goose/gpu/proved\"},{\"id\":\"goose/gpu/failed\"},{\"id\":\"goose/mutant/survived\"},{\"id\":\"goose/mutant/unbroken\"},{\"id\":\"goose/mutant/zero-sites\"},{\"id\":\"goose/dbc/liskov-violation\"},{\"id\":\"goose/contract/folded-false\"},{\"id\":\"goose/contract/admitted-by-assert\"},{\"id\":\"goose/contract/admitted-by-abort\"},{\"id\":\"goose/contract/inconsistent-recursive\"},{\"id\":\"goose/contract/partial-recursive\"},{\"id\":\"goose/float/lossy-f2i\"},{\"id\":\"goose/abortfree/trap\"},{\"id\":\"goose/spec-lock/mismatch\"},{\"id\":\"goose/z3/rlimit-headroom\"},{\"id\":\"goose/z3/quake-flaky\"},{\"id\":\"goose/z3/decreases\"},{\"id\":\"goose/z3/unused-assumption\"},{\"id\":\"goose/unslop/proven\"},{\"id\":\"goose/todo/reachable\"},{\"id\":\"goose/debug/reachable\"},"
                        "{\"id\":\"goose/trap/bounds\"},{\"id\":\"goose/trap/div\"},{\"id\":\"goose/trap/overflow\"},"
                        "{\"id\":\"goose/trap/assert\"},{\"id\":\"goose/trap/abort\"}]}},"
                        "\"properties\":{\"verdict\":\"%s\",\"hardenedSpecLockBlake3\":\"%s\",\"contractsProved\":%d,\"contractsTotal\":%d,\"overbudget\":%d,"
                        "\"lawsProved\":%d,\"lawsTotal\":%d,\"gpuKernelsProved\":%d,\"gpuKernelsTotal\":%d,"
                        "\"indexElided\":%d,\"indexTotal\":%d,"
                        "\"sliceElided\":%d,\"sliceTotal\":%d,\"survivingTrapsTotal\":%d,"
                        "\"survivingTrapsBounds\":%d,\"survivingTrapsDiv\":%d,\"survivingTrapsOverflow\":%d,"
                        "\"survivingTrapsAssert\":%d,\"survivingTrapsAbort\":%d,"
                        "\"stdlibTrapsTotal\":%d,\"packageTrapsTotal\":%d,\"programTrapsTotal\":%d,"
                        "\"shadowTestedCount\":%d,\"admittedByAssert\":%d,\"quakeFlaky\":%d,"
                        "\"externEscapes\":%d,\"trustedEscapes\":%d,\"narrowingEscapes\":%d},"
                        "\"results\":[",
                        pass ? "PASS" : "FAIL", hardened_spec_lock_hex.c_str(), proven, total, overbudget, lawproven, lawtotal,
                        ast.gpu_kernels_proved, ast.gpu_kernels_total,
                        b_ie, b_it, b_se, b_st, trap_total,
                        trap_counts[0], trap_counts[1], trap_counts[2], trap_counts[3], trap_counts[4],
                        btot(2), btot(1), btot(0), (int)shadow_fns.size(), admitted_by_assert, quake_flaky,
                        ext_cnt, trusted_cnt, narrow_cnt);
                bool first = true;
                auto emit_res = [&](const string &rule, const string &lvl, int fi, int ln, int col, const string &msg) {
                    auto file = fi >= 0 && fi < (int)ast.sources.size() ? ast.sources[fi].first : "?";
                    fprintf(cfg.msgs,
                            "%s{\"ruleId\":%s,\"level\":%s,\"message\":{\"text\":%s},"
                            "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":%s},"
                            "\"region\":{\"startLine\":%d,\"startColumn\":%d}}}]%s}",
                            first ? "" : ",", JsonQ(rule).c_str(), JsonQ(lvl).c_str(),
                            JsonQ(msg).c_str(), JsonQ(file).c_str(), max(1, ln), max(1, col),
                            (fi >= 0 && ast.runsites.count(fi) > 0) ? ",\"properties\":{\"generated\":true}" : "");
                    first = false;
                };
                for (auto &it : vitems) emit_res(it.rule_id, it.level, it.file, it.line, it.col, it.msg);
                for (auto &gi : ast.gpu_verdict_items) emit_res(gi.rule, gi.level, gi.file, gi.line, gi.col, gi.msg);
                for (auto &ei : cfg.extra_items) emit_res(ei.rule, ei.level, ei.file, ei.line, ei.col, ei.msg);
                for (auto &m : mutants)
                    if (!m.killed)
                        emit_res("goose/mutant/survived", "warning", m.file, m.line, 1, cat("mutant survived: ", m.what));
                if (mut_total > 0) {
                    for (auto &b : breaks)
                        if (b.second == 0)
                            emit_res("goose/mutant/unbroken", "warning", b.first.first, b.first.second, 1,
                                     "contract clause unbroken by all generated mutants (possible tautology)");
                }
                for (auto &ts : trap_sites)
                    emit_res(cat("goose/trap/", ts.kind), "note", ts.file, ts.line, ts.col,
                             cat("surviving runtime ", ts.kind, " trap"));
                fprintf(cfg.msgs, "]}]}\n");
            } else {
                fprintf(cfg.msgs, "verdict: %s (mode=%s, spec_lock=%s, hardened_spec_lock=%s)\n",
                        pass ? "PASS" : "FAIL", mode_s, spec_lock_hex.c_str(), hardened_spec_lock_hex.c_str());
                if (fail_spec_lock)
                    fprintf(cfg.msgs, "  spec-lock: MISMATCH (expected=%s, got=%s)\n",
                            cfg.spec_lock_expected.c_str(), hardened_spec_lock_hex.c_str());
                fprintf(cfg.msgs, "  contracts: %d/%d proved (%d vacuous, %d kept, %d unknown, %d folded_false%s)\n",
                        proven, total, vacuous, kept, unknown, folded_false_contracts,
                        admitted_by_assert > 0 ? cat(", ", admitted_by_assert, " admitted_by_assert").c_str() : "");
                fprintf(cfg.msgs, "  laws:      %d/%d proved (%d failed)\n", lawproven, lawtotal, lawfailed);
                if (ast.gpu_kernels_total > 0)
                    fprintf(cfg.msgs, "  gpu:       %d/%d kernels proved abortfree + race-free (%d failed)\n",
                            ast.gpu_kernels_proved, ast.gpu_kernels_total, ast.gpu_kernels_failed);
                if (bce_sum)
                    fprintf(cfg.msgs, "  bounds:    %d/%d index, %d/%d slice elided\n",
                            b_ie, b_it, b_se, b_st);
                fprintf(cfg.msgs, "  traps:     %d surviving (%d bounds, %d div, %d overflow, %d assert, %d abort) [program=%d, package=%d, stdlib=%d]\n",
                        trap_total, trap_counts[0], trap_counts[1], trap_counts[2], trap_counts[3], trap_counts[4],
                        btot(0), btot(1), btot(2));
                fprintf(cfg.msgs, "  escapes:   program(ext=%d,trusted=%d,as!=%d) package(ext=%d,trusted=%d,as!=%d) stdlib(ext=%d,trusted=%d,as!=%d)\n",
                        ext_b[0], trusted_b[0], narrow_b[0],
                        ext_b[1], trusted_b[1], narrow_b[1],
                        ext_b[2], trusted_b[2], narrow_b[2]);
                if (!shadow_fns.empty())
                    fprintf(cfg.msgs, "  shadow:    %d function(s) runtime shadow-tested (not Z3-proved)\n",
                            (int)shadow_fns.size());
                if (cfg.mutate)
                    fprintf(cfg.msgs, "  mutants:   %d/%d killed (%d survived, %d unbroken)\n",
                            mut_killed, mut_total, mut_survived, unbroken);
                if (cfg.unslop_proven > 0 || cfg.todo_dbg_count > 0) {
                    fprintf(cfg.msgs, "  deliver:   %d proven unslop finding(s), %d reachable todo/dbg call(s)\n",
                            cfg.unslop_proven, cfg.todo_dbg_count);
                    for (auto &ei : cfg.extra_items) {
                        auto fn = ei.file >= 0 && ei.file < (int)ast.sources.size() ? ast.sources[ei.file].first.c_str() : "?";
                        fprintf(cfg.msgs, "    [%s] %s:%d: %s\n", ei.rule.c_str(), fn, ei.line, ei.msg.c_str());
                    }
                }
                if (has_unresolved_cf || checkfree_req_errors > 0) {
                    fprintf(cfg.msgs, "  checkfree: FAILED (%d caller-requires error(s)%s)\n",
                            checkfree_req_errors, has_unresolved_cf ? ", unresolved bounds check(s)" : "");
                    for (auto &vi : vitems) {
                        if (vi.rule_id != "goose/checkfree/bounds") continue;
                        auto fn = vi.file >= 0 && vi.file < (int)ast.sources.size() ? ast.sources[vi.file].first.c_str() : "?";
                        fprintf(cfg.msgs, "    [%s] %s:%d: %s\n", vi.rule_id.c_str(), fn, vi.line, vi.msg.c_str());
                    }
                }
                if (fail_partial_rec || fail_lossy_f2i || has_unresolved_abortfree || liskov_violations > 0) {
                    if (liskov_violations > 0)
                        fprintf(cfg.msgs, "  liskov:    FAILED (%d behavioral subtyping violation(s))\n", liskov_violations);
                    for (auto &vi : vitems) {
                        if (vi.rule_id != "goose/contract/partial-recursive" &&
                            vi.rule_id != "goose/float/lossy-f2i" &&
                            vi.rule_id != "goose/abortfree/trap" &&
                            vi.rule_id != "goose/dbc/liskov-violation") continue;
                        auto fn = vi.file >= 0 && vi.file < (int)ast.sources.size() ? ast.sources[vi.file].first.c_str() : "?";
                        fprintf(cfg.msgs, "    [%s] %s:%d: %s\n", vi.rule_id.c_str(), fn, vi.line, vi.msg.c_str());
                    }
                }
            }
            if (!pass) return 1;
        }
        if (!cfg.verdict && cfg.check_refute_user) {
            // Catch statically-false contracts constant-folded by Optimizer to unconditional `B_ABORT(from_contract)`.
            set<pair<int, int>> fseen;
            function<void(Node *)> scan_ff = [&](Node *n) {
                if (!n) return;
                if (auto cl = Is<Call>(n); cl && cl->builtin == B_ABORT && cl->from_contract) {
                    int fi = cl->line.fileidx;
                    if ((fi == 0 || (fi >= 0 && fi < (int)ast.sources.size() && !ast.StdlibFile(fi))) &&
                        fseen.insert({ fi, cl->line.line }).second) {
                        string msg_s = (!cl->args.empty() && Is<StrLit>(cl->args[0]))
                                           ? string(Is<StrLit>(cl->args[0])->val) : string("contract failed");
                        ReportCheckRefuteError(cl->line, cat("statically-false contract: ", msg_s));
                    }
                }
                if (auto ie = Is<IfExpr>(n); ie && ie->contract) {
                    scan_ff(ie->cond);
                    scan_ff(ie->thenb);
                    return;
                }
                RunChildren(n, scan_ff);
            };
            for (auto sp : ast.fnspecs)
                if (sp && sp->live && sp->body) scan_ff(sp->body);
        }
        if (checkfree_req_errors > 0) return 1;
        if (check_refute_errors > 0) return 1;
        if (liskov_violations > 0) {
            fprintf(stderr, "dbc-liskov: %d behavioral subtyping violation(s) found\n", liskov_violations);
            return 1;
        }
        if (lawfailed > 0) return 1;
        if (quake_flaky > 0) {
            fprintf(stderr, "z3-quake: %d flaky proof(s) failed under --z3-quake=%u\n", quake_flaky, cfg.z3_quake);
            return 1;
        }
        if (cfg.test) {
            if (auto fails = VerifyAnnotations()) {
                fprintf(stderr, "contracts-test: %d annotation failure(s)\n", fails);
                return 1;
            }
            fprintf(cfg.msgs, "contracts-test: all annotations verified\n");
        }
        if (cfg.require_proved && (total > proven || admitted_by_assert > 0 || decreases_failed > 0 || inconsistent_recursive > 0 || liskov_violations > 0)) {
            if (total > proven)
                fprintf(stderr, "contracts=prove: %d of %d contract check(s) could not be proved statically\n",
                        total - proven, total);
            if (admitted_by_assert > 0)
                fprintf(stderr, "contracts=prove: %d contract check(s) relied on unproved assert/abort/exit\n",
                        admitted_by_assert);
            if (decreases_failed > 0)
                fprintf(stderr, "contracts=prove: %d @z3::decreases termination check(s) failed\n", decreases_failed);
            if (inconsistent_recursive > 0)
                fprintf(stderr, "contracts=prove: %d recursive fn(s) had unsatisfiable requires && ensures\n", inconsistent_recursive);
            return 1;
        }
        return 0;
    }
};

}  // namespace goose
#endif
