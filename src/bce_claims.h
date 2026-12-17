// Goose compiler (Gfork-only) — Isolated BCE Dual-Farkas Proof-Certificate Extractor.
// Included strictly by `src/tu_bce.cpp` after `bce.h`; obeys Merge Firewall (<=15 hook lines in `bce.h`).
// Zero overhead (`0 ns`) when `BCE::claims == nullptr`.
//
// For each bounds check elided via `Query(l, r, bound)`, replays Bellman-Ford with exact
// `__int128` weights + `prev_edge[]` + round-V cycle detection to emit a mathematically
// self-contained dual-Farkas witness:
//   - `"shortest_path"`: sequence of difference-constraint edges `src -> ... -> dst` whose
//     exact sum is `<= bound` (proving `l <= r + bound` directly by telescoping).
//   - `"neg_cycle"`: cycle `v0 -> v1 -> ... -> v0` reachable from `src` whose exact sum is
//     `< 0` (proving the branch's path constraints are infeasible / unreachable).
#pragma once

namespace goose {

inline BceSubProof ExtractBceSubProof(BCE &bce, BCE::Base l, BCE::Base r, int64_t bound) {
    BceSubProof sp;
    sp.bound = bound;
    if (l == r && 0 <= bound) {
        sp.kind = "shortest_path";
        sp.src = 0;
        sp.dst = 0;
        return sp;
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
    for (auto &f : bce.flow.facts) edges.push_back({ idx(f.l), idx(f.r), f.c });
    for (size_t i = 0; i < nodes.size(); i++) {
        auto &b = nodes[i];
        if (b.kind == BCE::BK_LEN) {
            edges.push_back({ 0, (int)i, 0 });
            auto cap = bce.places[b.id].cap;
            edges.push_back({ (int)i, 0, cap >= 0 && cap < BCE::LENMAX ? cap : BCE::LENMAX });
        } else if (b.kind == BCE::BK_TMP) {
            auto it = bce.tmpival.find(b.id);
            if (it != bce.tmpival.end()) {
                edges.push_back({ 0, (int)i, BCE::SatSub(0, it->second.first) });
                edges.push_back({ (int)i, 0, it->second.second });
            }
        } else if (b.kind == BCE::BK_VAR) {
            auto v = bce.varof[b.id];
            auto t = v->type;
            if (t && t->kind == TY_INT && IntBits(t->intstorage) < 64) {
                auto [lo, hi] = IntRange(t->intstorage);
                edges.push_back({ 0, (int)i, -lo });
                edges.push_back({ (int)i, 0, hi });
            }
            if (bce.Ge0(v)) edges.push_back({ 0, (int)i, 0 });
            if (IsIndexT(t)) {
                edges.push_back({ 0, (int)i, 0 });
                auto at = t->ix->arr ? t->ix->arr->type : nullptr;
                if (at && IsArrayKind(at, A_FIXED) && at->arr->size >= 0) {
                    auto upper = at->arr->size + (t->ix->upto ? 0 : -1);
                    if (upper >= 0) edges.push_back({ (int)i, 0, std::min(upper, BCE::LENMAX) });
                }
            }
            auto it = bce.lelen.find(v);
            if (it != bce.lelen.end())
                for (auto [pid, c] : it->second) {
                    if (!bce.LeLenHolds(b, v, pid)) continue;
                    auto li = idx(bce.LenBase(pid));
                    if (li >= 0) edges.push_back({ (int)i, li, c });
                }
        }
    }
    if (!bce.ixpid.empty()) {
        for (size_t i = 0; i < nodes.size(); i++) {
            auto [pid, slack] = bce.IndexBoundOf(nodes[i]);
            if (pid < 0) continue;
            auto li = idx(bce.LenBase(pid));
            if (li >= 0) edges.push_back({ (int)i, li, slack });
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

    // V - 1 exact Bellman-Ford rounds.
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

    // Round V: exact negative-cycle detection (infeasible/dead branch Farkas witness).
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

    // Reconstruct shortest path src -> ... -> dst (bounded by V steps; no hangs).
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

    // Fallback when `BCE::Dist` succeeded via an infeasible cycle or saturated path not yet flagged:
    sp.kind = "infeasible";
    return sp;
}

inline bool CollectCondQueries(BCE &bce, Node *cond, vector<tuple<BCE::Base, BCE::Base, int64_t>> &qs) {
    if (!cond) return false;
    if (auto u = Is<Unary>(cond); u && u->op == T_NOT) {
        if (auto b = Is<Binary>(u->child)) {
            auto lt = bce.TermOf(b->left), rt = bce.TermOf(b->right);
            if (!lt.ok || !rt.ok) return false;
            int64_t d_lr = BCE::SatSub(rt.off, lt.off);
            int64_t d_rl = BCE::SatSub(lt.off, rt.off);
            switch (b->op) {
                case T_LT:   qs.push_back({ rt.b, lt.b, d_rl }); return true;
                case T_LTEQ: qs.push_back({ rt.b, lt.b, BCE::SatSub(d_rl, 1) }); return true;
                case T_GT:   qs.push_back({ lt.b, rt.b, d_lr }); return true;
                case T_GTEQ: qs.push_back({ lt.b, rt.b, BCE::SatSub(d_lr, 1) }); return true;
                case T_NEQ:
                    qs.push_back({ lt.b, rt.b, d_lr });
                    qs.push_back({ rt.b, lt.b, d_rl });
                    return true;
                default: return false;
            }
        }
        return false;
    }
    if (auto b = Is<Binary>(cond)) {
        if (b->op == T_ANDAND) {
            bool l_ok = CollectCondQueries(bce, b->left, qs);
            bool r_ok = CollectCondQueries(bce, b->right, qs);
            return l_ok && r_ok;
        }
        auto lt = bce.TermOf(b->left), rt = bce.TermOf(b->right);
        if (!lt.ok || !rt.ok) return false;
        int64_t d_lr = BCE::SatSub(rt.off, lt.off);
        int64_t d_rl = BCE::SatSub(lt.off, rt.off);
        switch (b->op) {
            case T_LT:   qs.push_back({ lt.b, rt.b, BCE::SatSub(d_lr, 1) }); return true;
            case T_LTEQ: qs.push_back({ lt.b, rt.b, d_lr }); return true;
            case T_GT:   qs.push_back({ rt.b, lt.b, BCE::SatSub(d_rl, 1) }); return true;
            case T_GTEQ: qs.push_back({ rt.b, lt.b, d_rl }); return true;
            case T_EQ:
                qs.push_back({ lt.b, rt.b, d_lr });
                qs.push_back({ rt.b, lt.b, d_rl });
                return true;
            default: return false;
        }
    }
    return false;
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
        bool complete = CollectCondQueries(*this, cond, cqs);
        for (auto &[ql, qr, qb] : cqs)
            cl.subproofs.push_back(ExtractBceSubProof(*this, ql, qr, qb));
        if (!complete || cqs.empty()) {
            BceSubProof sp;
            sp.kind = "cond_proved";
            cl.subproofs.push_back(std::move(sp));
        }
    }
    claims->push_back(std::move(cl));
}

}  // namespace goose
