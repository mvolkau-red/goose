// Goose compiler (Gfork-only) — Isolated BCE Dual-Farkas Proof-Certificate Extractor &
// Wuffs-Lens `nochk = true` / Interval Extension (`CP-025` + `CP-027`).
// Included strictly by `src/tu_bce.cpp` after `bce.h`; obeys Principle #9 Merge Firewall.
// Zero overhead (`0 ns`) on proof extraction when `BCE::claims == nullptr`.
#pragma once

namespace goose {

// ---- `CP-027`: Wuffs-Lens `nochk = true` Closure + `T_BITOR` / Variable `T_SHL` Intervals ----

inline BCE::Term BCE::ExtOpTerm(Binary *b) {
    if (!b || mode == M_KILLS) return {};
    auto t = OpType(b);
    if (!t || t->kind != TY_INT || t->intstorage == IS_VARINT) return {};
    auto lt = TermOf(b->left), rt = TermOf(b->right);
    if (!lt.ok || !rt.ok) return {};
    auto li = BoundsOf(lt), ri = BoundsOf(rt);
    if (!li.ok || !ri.ok) return {};
    if (b->op == T_BITOR) {
        if (li.lo < 0 || ri.lo < 0 || li.hi >= CCAP || ri.hi >= CCAP) return {};
        uint64_t u = (uint64_t)li.hi | (uint64_t)ri.hi;
        uint64_t hi = 0;
        if (u > 0) {
            unsigned bits = 0;
            uint64_t tmp = u;
            while (tmp) { bits++; tmp >>= 1; }
            if (bits >= 60) return {};
            hi = (1ULL << bits) - 1ULL;
        }
        int64_t lo = std::max(li.lo, ri.lo);
        if ((int64_t)hi >= CCAP) return {};
        if (t->intstorage != IS_U64 && !FitsType(t, lo, (int64_t)hi)) return {};
        return IvalTerm(t, lo, (int64_t)hi);
    }
    if (b->op == T_SHL) {
        int bits = IntBits(t->intstorage);
        int max_k = std::min(59, bits - 1);
        if (ri.lo < 0 || ri.hi > max_k || li.lo < 0) return {};
        __int128 lo128 = (__int128)li.lo << (unsigned)ri.lo;
        __int128 hi128 = (__int128)li.hi << (unsigned)ri.hi;
        if (hi128 >= (__int128)CCAP) return {};
        int64_t lo = (int64_t)lo128, hi = (int64_t)hi128;
        if (t->intstorage != IS_U64 && !FitsType(t, lo, hi)) return {};
        return IvalTerm(t, lo, hi);
    }
    return {};
}

inline void BCE::JudgeNochkCast(AsCast *ac) {
    if (!ac || ac->unchecked || ac->nochk) return;
    auto ft = ac->child ? ac->child->exprtype : nullptr;
    auto tt = ac->totype;
    if (!ft || !tt || ft->kind != TY_INT || tt->kind != TY_INT) return;
    auto fs = ft->intstorage, ts = tt->intstorage;
    if (fs == IS_VARINT || ts == IS_VARINT || fs == ts) return;
    // Widening / same-type casts never trap; only check narrowing / sign-changing casts.
    auto [flo, fhi] = IntRange(fs);
    auto [tlo, thi] = IntRange(ts);
    if (fs != IS_U64 && ts != IS_U64 && flo >= tlo && fhi <= thi) return;
    auto ct = TermOf(ac->child);
    if (!ct.ok || !NoWrap(ct, fs)) return;
    bool lo_ok = (ts == IS_U64)
        ? (fs == IS_U64 || Query(Zero(), ct.b, ct.off))
        : ((fs != IS_U64 && flo >= tlo) || Query(Zero(), ct.b, SatSub(ct.off, tlo)));
    bool hi_ok = (ts == IS_U64)
        ? (fs == IS_U64 || Query(Zero(), ct.b, ct.off))   // any non-negative i64/signed <= i64.max < u64.max!
        : (fs == IS_U64
               ? Query(ct.b, Zero(), SatSub(thi, ct.off))
               : (fhi <= thi || Query(ct.b, Zero(), SatSub(thi, ct.off))));
    if (lo_ok && hi_ok) {
        vector<tuple<Base, Base, int64_t>> qs;
        if (claims) {
            if (ts == IS_U64) {
                if (fs != IS_U64) qs.push_back({ Zero(), ct.b, ct.off });
            } else {
                if (fs == IS_U64 || flo < tlo) qs.push_back({ Zero(), ct.b, SatSub(ct.off, tlo) });
                if (fs == IS_U64 || fhi > thi) qs.push_back({ ct.b, Zero(), SatSub(thi, ct.off) });
            }
            // `53B-SEC-SUPPLY-HARDEN` (EXP-G4): never emit 0-edge `{Zero,Zero,0}` claims.
            if (qs.empty()) return;
        }
        if (TakeOpt()) {
            ac->nochk = true;
            nochkelided++;
            if (claims) RecordClaim("nochk_cast", ac->line, qs);
        }
    }
}

inline void BCE::JudgeNochkBinary(Binary *b) {
    if (!b || b->nochk || effectfulterms.count(b)) return;
    auto t = OpType(b);
    if (!t || t->kind != TY_INT || t->intstorage == IS_VARINT) return;
    auto s = t->intstorage;
    bool is_u = IsUnsigned(s);
    if (b->op == T_DIV || b->op == T_MOD) {
        // Check concrete divisor `rhs >= 1` FIRST so `prov=9` (`DT_EXTERN_ENSURES`) edges are never
        // masked by an empty 0-edge `b->nonneg` shortcut!
        auto rt = TermOf(b->right);
        if (rt.ok && NoWrap(rt, s) && Query(Zero(), rt.b, SatSub(rt.off, 1))) {
            if (TakeOpt()) {
                b->nochk = true;
                nochkelided++;
                if (claims) RecordClaim("nochk_div", b->line, { { Zero(), rt.b, SatSub(rt.off, 1) } });
            }
            return;
        }
        if (!is_u && b->nonneg) {
            // `53B-SEC-SUPPLY-HARDEN`: require a concrete non-trivial proof edge when emitting claims.
            if (claims) {
                auto lt = TermOf(b->left);
                if (!lt.ok || lt.b.kind == BK_ZERO || !Query(Zero(), lt.b, lt.off)) return;
                if (TakeOpt()) {
                    b->nochk = true;
                    nochkelided++;
                    RecordClaim("nochk_div", b->line, { { Zero(), lt.b, lt.off } });
                }
                return;
            }
            if (TakeOpt()) {
                b->nochk = true;
                nochkelided++;
            }
        }
        return;
    }
    if (is_u) return; // Unsigned +/-/* wrap and never trap.
    if (b->op != T_PLUS && b->op != T_MINUS && b->op != T_MUL) return;
    auto lt = TermOf(b->left), rt = TermOf(b->right);
    if (!lt.ok || !rt.ok || !NoWrap(lt, s) || !NoWrap(rt, s)) return;
    auto [tlo, thi] = IntRange(s);
    if ((b->op == T_PLUS || b->op == T_MINUS) && rt.b.kind == BK_ZERO) {
        int64_t off = b->op == T_PLUS ? SatAdd(lt.off, rt.off) : SatSub(lt.off, rt.off);
        if (off != INF && SmallOff(off)) {
            Term res { true, lt.b, off };
            if (NoWrap(res, s)) {
                vector<tuple<Base, Base, int64_t>> qs;
                bool claim_ready = true;
                if (claims) {
                    int64_t hi_c = std::min(thi, CCAP - 1), lo_c = std::max(tlo, 1 - CCAP);
                    if (res.off > 0 && res.b.kind != BK_ZERO && Query(res.b, Zero(), SatSub(hi_c, res.off))) {
                        qs.push_back({ res.b, Zero(), SatSub(hi_c, res.off) });
                    } else if (res.off < 0 && res.b.kind != BK_ZERO && Query(Zero(), res.b, SatSub(res.off, lo_c))) {
                        qs.push_back({ Zero(), res.b, SatSub(res.off, lo_c) });
                    } else if (s == IS_I64 && res.b.kind != BK_ZERO && res.off != 0) {
                        // RoomBeside witness: find the concrete base `x` bounding `res.b`.
                        bool found = false;
                        for (auto &f : flow.facts) {
                            for (auto x : { f.l, f.r }) {
                                if ((x.kind != BK_VAR && x.kind != BK_LEN) || x == res.b) continue;
                                if (res.off > 0 && Query(res.b, x, -res.off)) {
                                    qs.push_back({ res.b, x, -res.off }); found = true; break;
                                }
                                if (res.off < 0 && Query(x, res.b, res.off)) {
                                    qs.push_back({ x, res.b, res.off }); found = true; break;
                                }
                            }
                            if (found) break;
                        }
                        if (!found) claim_ready = false;
                    } else {
                        claim_ready = false;
                    }
                }
                if (claim_ready && TakeOpt()) {
                    b->nochk = true;
                    nochkelided++;
                    if (claims) RecordClaim("nochk_arith", b->line, qs);
                    return;
                }
            }
        }
    }
    auto li = BoundsOf(lt), ri = BoundsOf(rt);
    if (!li.ok || !ri.ok) return;
    __int128 lo128 = 0, hi128 = 0;
    if (b->op == T_PLUS) {
        lo128 = (__int128)li.lo + (__int128)ri.lo;
        hi128 = (__int128)li.hi + (__int128)ri.hi;
    } else if (b->op == T_MINUS) {
        lo128 = (__int128)li.lo - (__int128)ri.hi;
        hi128 = (__int128)li.hi - (__int128)ri.lo;
    } else {
        __int128 p1 = (__int128)li.lo * (__int128)ri.lo;
        __int128 p2 = (__int128)li.lo * (__int128)ri.hi;
        __int128 p3 = (__int128)li.hi * (__int128)ri.lo;
        __int128 p4 = (__int128)li.hi * (__int128)ri.hi;
        lo128 = std::min(std::min(p1, p2), std::min(p3, p4));
        hi128 = std::max(std::max(p1, p2), std::max(p3, p4));
    }
    if (lo128 >= (__int128)tlo && hi128 <= (__int128)thi) {
        vector<tuple<Base, Base, int64_t>> qs;
        if (claims) {
            if (lt.b.kind != BK_ZERO) {
                qs.push_back({ Zero(), lt.b, SatSub(lt.off, li.lo) });
                qs.push_back({ lt.b, Zero(), SatSub(li.hi, lt.off) });
            }
            if (rt.b.kind != BK_ZERO) {
                qs.push_back({ Zero(), rt.b, SatSub(rt.off, ri.lo) });
                qs.push_back({ rt.b, Zero(), SatSub(ri.hi, rt.off) });
            }
            if (qs.empty()) return;
        }
        if (TakeOpt()) {
            b->nochk = true;
            nochkelided++;
            if (claims) RecordClaim("nochk_arith", b->line, qs);
        }
    }
}

// ---- `CP-025`: Provenance-Tagged Dual-Farkas Proof Extractor (O(path_len) via `proof_cache`) ----

inline BceSubProof ExtractBceSubProof(BCE &bce, BCE::Base l, BCE::Base r, int64_t bound) {
    BceSubProof sp;
    sp.bound = bound;
    if (l == r && 0 <= bound) {
        // `53B-SEC-SUPPLY-HARDEN` (EXP-G4): emit a concrete provenance-tagged identity edge for
        // genuine compile-time constant/reflexive bounds (`a / 2`, `arr[2]`, `xs[..]`) so
        // `verify_claims` can unconditionally reject 0-edge forged subproofs across ALL kinds!
        sp.kind = "shortest_path";
        sp.src = 0;
        sp.dst = 0;
        sp.edges.push_back({ 0, 0, 0, 1 });
        return sp;
    }

    // Fast path (`CP-025`): reuse `DistsFrom`'s already-computed `prev_edge[]` + provenance edges,
    // strictly guarded against stale flow/axiom snapshots.
    auto cache_fresh = [&]() -> bool {
        auto &pc = bce.proof_cache;
        if (!pc.valid || !(pc.src == l)) return false;
        if (pc.facts_snap.size() != bce.flow.facts.size() ||
            pc.ixpid_sz != bce.ixpid.size() || pc.tmplen_sz != bce.tmplen.size() ||
            pc.tmpival_sz != bce.tmpival.size() || pc.lelen_sz != bce.lelen.size())
            return false;
        for (size_t i = 0; i < pc.facts_snap.size(); i++) {
            auto &a = pc.facts_snap[i], &b = bce.flow.facts[i];
            if (!(a.l == b.l && a.r == b.r && a.c == b.c && a.prov == b.prov)) return false;
        }
        return true;
    };
    if (cache_fresh()) {
        auto &pc = bce.proof_cache;
        int src = -1, dst = -1;
        for (size_t i = 0; i < pc.nodes.size(); i++) {
            if (pc.nodes[i] == l) src = (int)i;
            if (pc.nodes[i] == r) dst = (int)i;
        }
        if (src >= 0 && dst >= 0) {
            const int V = (int)pc.nodes.size();
            sp.src = src;
            sp.dst = dst;
            auto try_extract_cycle = [&](int start_v) -> bool {
                int cur = start_v;
                for (int step = 0; step < V && cur >= 0 && pc.prev_edge[cur] >= 0; step++)
                    cur = pc.edges[pc.prev_edge[cur]].from;
                int anchor = cur;
                vector<BceWitnessEdge> rev_cyc;
                __int128 sum = 0;
                for (int step = 0; step <= V && cur >= 0 && pc.prev_edge[cur] >= 0; step++) {
                    auto &e = pc.edges[pc.prev_edge[cur]];
                    rev_cyc.push_back(e);
                    sum += (__int128)e.w;
                    cur = e.from;
                    if (cur == anchor) break;
                }
                if (!rev_cyc.empty() && cur == anchor && sum < 0) {
                    std::reverse(rev_cyc.begin(), rev_cyc.end());
                    sp.kind = "neg_cycle";
                    sp.edges = std::move(rev_cyc);
                    return true;
                }
                return false;
            };
            if (pc.cyc_v >= 0 && try_extract_cycle(pc.cyc_v)) return sp;
            if (pc.dist[dst] != BCE::INF && pc.dist[dst] <= bound) {
                vector<BceWitnessEdge> rev_path;
                vector<bool> seen(V, false);
                int cur = dst;
                bool ok_path = true;
                __int128 sum = 0;
                for (int step = 0; step <= V && cur != src; step++) {
                    if (cur < 0 || pc.prev_edge[cur] < 0) { ok_path = false; break; }
                    if (seen[cur]) {
                        if (try_extract_cycle(cur)) return sp;
                        ok_path = false;
                        break;
                    }
                    seen[cur] = true;
                    auto &e = pc.edges[pc.prev_edge[cur]];
                    rev_path.push_back(e);
                    sum += (__int128)e.w;
                    cur = e.from;
                }
                if (ok_path && cur == src && sum <= (__int128)bound) {
                    std::reverse(rev_path.begin(), rev_path.end());
                    sp.kind = "shortest_path";
                    sp.edges = std::move(rev_path);
                    return sp;
                }
            }
        }
    }

    small_vector<BCE::Base, 16> nodes = { BCE::Zero() };
    auto add = [&](const BCE::Base &b) {
        for (auto &x : nodes) if (x == b) return;
        nodes.push_back(b);
    };
    add(l);
    add(r);
    for (auto &f : bce.flow.facts) { add(f.l); add(f.r); }
    if (!bce.ixpid.empty()) {
        for (size_t i = 0; i < nodes.size(); i++) {
            auto [pid, slack] = bce.IndexBoundOf(nodes[i]);
            if (pid >= 0) add(bce.LenBase(pid));
        }
    }
    if (!bce.lelen.empty()) {
        for (size_t i = 0; i < nodes.size(); i++) {
            if (nodes[i].kind != BCE::BK_VAR) continue;
            auto v = bce.varof[nodes[i].id];
            auto it = bce.lelen.find(v);
            if (it != bce.lelen.end())
                for (auto [pid, c] : it->second)
                    if (bce.LeLenHolds(nodes[i], v, pid)) add(bce.LenBase(pid));
        }
    }
    auto idx = [&](const BCE::Base &b) -> int {
        for (size_t i = 0; i < nodes.size(); i++) if (nodes[i] == b) return (int)i;
        return -1;
    };

    vector<BceWitnessEdge> edges;
    edges.reserve(bce.flow.facts.size() + nodes.size() * 2 + 8);
    for (auto &f : bce.flow.facts) edges.push_back({ idx(f.l), idx(f.r), f.c, f.prov });
    for (size_t i = 0; i < nodes.size(); i++) {
        auto &b = nodes[i];
        if (b.kind == BCE::BK_LEN) {
            edges.push_back({ 0, (int)i, 0, 2 });
            auto cap = bce.places[b.id].cap;
            edges.push_back({ (int)i, 0, cap >= 0 && cap < BCE::LENMAX ? cap : BCE::LENMAX, 3 });
        } else if (b.kind == BCE::BK_TMP) {
            auto it = bce.tmpival.find(b.id);
            if (it != bce.tmpival.end()) {
                edges.push_back({ 0, (int)i, BCE::SatSub(0, it->second.first), 4 });
                edges.push_back({ (int)i, 0, it->second.second, 4 });
            }
        } else if (b.kind == BCE::BK_VAR) {
            auto v = bce.varof[b.id];
            auto t = v->type;
            if (t && t->kind == TY_INT && IntBits(t->intstorage) < 64) {
                auto [lo, hi] = IntRange(t->intstorage);
                edges.push_back({ 0, (int)i, -lo, 5 });
                edges.push_back({ (int)i, 0, hi, 5 });
            }
            if (bce.Ge0(v)) edges.push_back({ 0, (int)i, 0, 6 });
            if (IsIndexT(t) && !t->ix->opt) {
                edges.push_back({ 0, (int)i, 0, 7 });
                auto at = t->ix->arr ? t->ix->arr->type : nullptr;
                if (at && IsArrayKind(at, A_FIXED) && at->arr->size >= 0) {
                    auto upper = at->arr->size + (t->ix->upto ? 0 : -1);
                    if (upper >= 0) edges.push_back({ (int)i, 0, std::min(upper, BCE::LENMAX), 7 });
                }
            }
            auto it = bce.lelen.find(v);
            if (it != bce.lelen.end())
                for (auto [pid, c] : it->second) {
                    if (!bce.LeLenHolds(b, v, pid)) continue;
                    auto li = idx(bce.LenBase(pid));
                    if (li >= 0) edges.push_back({ (int)i, li, c, 8 });
                }
        }
    }
    if (!bce.ixpid.empty()) {
        for (size_t i = 0; i < nodes.size(); i++) {
            auto [pid, slack] = bce.IndexBoundOf(nodes[i]);
            if (pid < 0) continue;
            auto li = idx(bce.LenBase(pid));
            if (li >= 0) edges.push_back({ (int)i, li, slack, 7 });
        }
    }

    const int V = (int)nodes.size();
    const int src = idx(l);
    const int dst = idx(r);
    sp.src = src;
    sp.dst = dst;

    const __int128 INF128 = ((__int128)1) << 120;
    vector<__int128> dist(V, INF128);
    vector<int> prev_edge(V, -1);
    dist[src] = 0;

    for (int round = 0; round < V - 1; round++) {
        bool changed = false;
        for (int ei = 0; ei < (int)edges.size(); ei++) {
            auto &e = edges[ei];
            if (e.from < 0 || e.to < 0 || dist[e.from] == INF128) continue;
            __int128 nd = dist[e.from] + (__int128)e.w;
            if (nd < dist[e.to]) {
                dist[e.to] = nd;
                prev_edge[e.to] = ei;
                changed = true;
            }
        }
        if (!changed) break;
    }

    int cyc_v = -1;
    for (int ei = 0; ei < (int)edges.size(); ei++) {
        auto &e = edges[ei];
        if (e.from < 0 || e.to < 0 || dist[e.from] == INF128) continue;
        if (dist[e.from] + (__int128)e.w < dist[e.to]) {
            prev_edge[e.to] = ei;
            cyc_v = e.to;
            break;
        }
    }

    auto extract_cycle = [&](int start_v) {
        int cur = start_v;
        for (int step = 0; step < V && cur >= 0 && prev_edge[cur] >= 0; step++)
            cur = edges[prev_edge[cur]].from;
        int anchor = cur;
        vector<BceWitnessEdge> rev_cyc;
        for (int step = 0; step <= V && cur >= 0 && prev_edge[cur] >= 0; step++) {
            auto &e = edges[prev_edge[cur]];
            rev_cyc.push_back(e);
            cur = e.from;
            if (cur == anchor) break;
        }
        std::reverse(rev_cyc.begin(), rev_cyc.end());
        sp.kind = "neg_cycle";
        sp.edges = std::move(rev_cyc);
    };

    if (cyc_v >= 0) {
        extract_cycle(cyc_v);
        return sp;
    }

    if (dist[dst] != INF128 && dist[dst] <= (__int128)bound) {
        vector<BceWitnessEdge> rev_path;
        vector<bool> seen(V, false);
        int cur = dst;
        bool ok_path = true;
        for (int step = 0; step <= V && cur != src; step++) {
            if (cur < 0 || prev_edge[cur] < 0) { ok_path = false; break; }
            if (seen[cur]) { extract_cycle(cur); return sp; }
            seen[cur] = true;
            auto &e = edges[prev_edge[cur]];
            rev_path.push_back(e);
            cur = e.from;
        }
        if (ok_path && cur == src) {
            std::reverse(rev_path.begin(), rev_path.end());
            sp.kind = "shortest_path";
            sp.edges = std::move(rev_path);
            return sp;
        }
    }

    sp.kind = "infeasible";
    return sp;
}

inline bool CollectCondQueriesImpl(BCE &bce, Node *cond, bool neg,
                                   vector<tuple<BCE::Base, BCE::Base, int64_t>> &qs) {
    if (!cond) return false;
    if (auto bl = Is<BoolLit>(cond)) {
        if ((bl->val && !neg) || (!bl->val && neg)) {
            qs.push_back({ BCE::Zero(), BCE::Zero(), 0 });
            return true;
        }
        return false;
    }
    if (auto u = Is<Unary>(cond); u && u->op == T_NOT) {
        return CollectCondQueriesImpl(bce, u->child, !neg, qs);
    }
    if (auto b = Is<Binary>(cond)) {
        bool is_conj = (!neg && b->op == T_ANDAND) || (neg && b->op == T_OROR);
        bool is_disj = (!neg && b->op == T_OROR) || (neg && b->op == T_ANDAND);
        if (is_conj) {
            size_t mark = qs.size();
            if (CollectCondQueriesImpl(bce, b->left, neg, qs) &&
                CollectCondQueriesImpl(bce, b->right, neg, qs))
                return true;
            qs.resize(mark);
            return false;
        }
        if (is_disj) {
            auto try_branch = [&](Node *sub) -> bool {
                vector<tuple<BCE::Base, BCE::Base, int64_t>> tmp;
                if (!CollectCondQueriesImpl(bce, sub, neg, tmp)) return false;
                for (auto &[ql, qr, qb] : tmp)
                    if (!bce.Query(ql, qr, qb)) return false;
                qs.insert(qs.end(), tmp.begin(), tmp.end());
                return true;
            };
            if (try_branch(b->left)) return true;
            if (try_branch(b->right)) return true;
            return false;
        }
        auto lt = bce.TermOf(b->left), rt = bce.TermOf(b->right);
        if (!lt.ok || !rt.ok) return false;
        int64_t d_lr = BCE::SatSub(rt.off, lt.off);
        int64_t d_rl = BCE::SatSub(lt.off, rt.off);
        TType op = b->op;
        if (neg) {
            switch (op) {
                case T_LT:   op = T_GTEQ; break;
                case T_LTEQ: op = T_GT;   break;
                case T_GT:   op = T_LTEQ; break;
                case T_GTEQ: op = T_LT;   break;
                case T_EQ:   op = T_NEQ;  break;
                case T_NEQ:  op = T_EQ;   break;
                default: return false;
            }
        }
        switch (op) {
            case T_LT:   qs.push_back({ lt.b, rt.b, BCE::SatSub(d_lr, 1) }); return true;
            case T_LTEQ: qs.push_back({ lt.b, rt.b, d_lr }); return true;
            case T_GT:   qs.push_back({ rt.b, lt.b, BCE::SatSub(d_rl, 1) }); return true;
            case T_GTEQ: qs.push_back({ rt.b, lt.b, d_rl }); return true;
            case T_EQ:
                qs.push_back({ lt.b, rt.b, d_lr });
                qs.push_back({ rt.b, lt.b, d_rl });
                return true;
            case T_NEQ:
                if (bce.Query(lt.b, rt.b, BCE::SatSub(d_lr, 1))) {
                    qs.push_back({ lt.b, rt.b, BCE::SatSub(d_lr, 1) });
                    return true;
                }
                if (bce.Query(rt.b, lt.b, BCE::SatSub(d_rl, 1))) {
                    qs.push_back({ rt.b, lt.b, BCE::SatSub(d_rl, 1) });
                    return true;
                }
                return false;
            default: return false;
        }
    }
    return false;
}

inline bool CollectCondQueries(BCE &bce, Node *cond, vector<tuple<BCE::Base, BCE::Base, int64_t>> &qs) {
    return CollectCondQueriesImpl(bce, cond, false, qs);
}

inline void BCE::RecordClaim(const char *kind, Line l,
                             const vector<tuple<Base, Base, int64_t>> &qs, Node *cond) {
    if (!claims) return;
    BceClaim cl;
    cl.kind = kind;
    cl.fn_name = (judging && judging->sf) ? string(judging->sf->qname) : string("<global>");
    cl.file = l.fileidx;
    cl.line = l.line;
    cl.col = l.col;
    if (!qs.empty()) {
        for (auto &[ql, qr, qb] : qs)
            cl.subproofs.push_back(ExtractBceSubProof(*this, ql, qr, qb));
    } else if (cond) {
        vector<tuple<Base, Base, int64_t>> cqs;
        if (CollectCondQueries(*this, cond, cqs) && !cqs.empty()) {
            for (auto &[ql, qr, qb] : cqs)
                cl.subproofs.push_back(ExtractBceSubProof(*this, ql, qr, qb));
        } else {
            // Check for direct infeasibility (negative cycle in current path condition) before giving up!
            auto sp = ExtractBceSubProof(*this, Zero(), Zero(), -1);
            if (sp.kind == "neg_cycle") {
                cl.subproofs.push_back(std::move(sp));
            } else {
                // `CP-025`: never silently emit 0-edge `"cond_proved"` fallback!
                BceSubProof sp2;
                sp2.kind = "infeasible";
                cl.subproofs.push_back(std::move(sp2));
            }
        }
    }
    claims->push_back(std::move(cl));
    proof_cache.valid = false;
}

}  // namespace goose
