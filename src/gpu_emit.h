// Phase 28B & 28C: Proven `abortfree` GPU Kernel Verification + Direct PTX 6.0 (sm_61)
// & GLSL 450 (cute_spirv) Lowering + Z3-Verified `@monoid(id)` Workgroup Tree Reduction.
#pragma once

#include "shaderc.h"
#include "gpu_wgsl.h"
#include "gfx_blob.h"

namespace goose {

// CP-192b (E2): Shared SU/SL/SV uniformity + Fits32 metadata persisted into PtxEmitter/GlslEmitter.
struct GpuUniformInfo {
    set<VarDef *> div_vars;
    set<VarDef *> wg_div_vars;
    map<VarDef *, int64_t> tid_stride;
    map<VarDef *, int64_t> smem_ebytes;
    set<VarDef *> fits32_s; // i64 VarDefs proven in [INT32_MIN, INT32_MAX]
    set<VarDef *> fits32_u; // u64 VarDefs proven in [0, UINT32_MAX]
    set<VarDef *> fits30_s; // i64 VarDefs proven in [-(1<<29), (1<<29)] (safe for add/sub without i32 overflow)
    set<VarDef *> fits30_u; // u64 VarDefs proven in [0, (1<<30)]
};

// Verifies that every live `#gpu::kernel` is 100% `abortfree` (0 unproven bounds/slice
// checks after BCE + Z3, 0 reachable abort/assert, 0 unproven integer div/mod by 0)
// and that every `gpu_reduce_ptx` target has a Z3-proved `@monoid(id)` law.
// Populates `ast.gpu_kernels_{total,proved,failed}` & `ast.gpu_verdict_items` for `--verdict`.
inline void VerifyGpuAbortFree(Ast &ast, bool report_errors = true,
                               map<const FnSpec *, GpuUniformInfo> *uinfo_out = nullptr) {
    if (ast.gpu_verified && !uinfo_out) return;
    bool first_run = !ast.gpu_verified;
    ast.gpu_verified = true;
    if (first_run) {
        ast.gpu_kernels_total = 0;
        ast.gpu_kernels_proved = 0;
        ast.gpu_kernels_failed = 0;
        ast.gpu_verdict_items.clear();
    }

    auto report_fail = [&](Line at, const string &msg) {
        ast.gpu_verdict_items.push_back({ at.fileidx, at.line, at.col, "goose/gpu/failed", "error", msg });
        if (report_errors) {
            Diagnostic d;
            d.where = LocOf(at);
            d.message = msg;
            ast.Report(d);
        }
    };

    auto check_body_abortfree = [&](FnSpec *root_sp, const char *label) -> int {
        int errs = 0;
        // Track statically known non-zero immutable variables (from `if d != 0` / `if d > 0`).
        set<VarDef *> nonzero_vars;
        set<VarDef *> pos_vars;
        set<FnSpec *> visited_helpers;
        auto strip_widen_int_cast = [](Node *n) -> Node * {
            while (auto ca = Is<AsCast>(n)) {
                auto ct = ca->totype ? ca->totype : ca->exprtype;
                auto ft = ca->child ? ca->child->exprtype : nullptr;
                if (auto cid = Is<Ident>(ca->child); cid && cid->vdef && cid->vdef->type) ft = cid->vdef->type;
                if (!ct || !ft || ct->kind != TY_INT || ft->kind != TY_INT) break;
                bool same_sign = IsUnsigned(ct->intstorage) == IsUnsigned(ft->intstorage);
                bool ok_widen = (same_sign && IntBits(ct->intstorage) >= IntBits(ft->intstorage)) ||
                                (IsUnsigned(ft->intstorage) && !IsUnsigned(ct->intstorage) &&
                                 IntBits(ct->intstorage) > IntBits(ft->intstorage));
                if (!ok_widen) break;
                n = ca->child;
            }
            return n;
        };
        auto check_div_rhs = [&](Node *rhs, TypeExpr *ty, Line at) {
            auto r = strip_widen_int_cast(rhs);
            auto il = Is<IntLit>(r);
            auto id = Is<Ident>(r);
            bool is_u = ty && ty->kind == TY_INT && IsUnsigned(ty->intstorage);
            bool safe = is_u
                ? ((il && il->val != 0) || (id && id->vdef && nonzero_vars.count(id->vdef) > 0))
                : ((il && il->val != 0 && il->val != -1) || (id && id->vdef && pos_vars.count(id->vdef) > 0));
            if (!safe) {
                errs++;
                report_fail(at, cat(label, " `", root_sp->sf->qname,
                                    is_u ? "` is not abortfree: unsigned division/modulo divisor not proven non-zero"
                                         : "` is not abortfree: signed division/modulo divisor not proven non-zero and != -1"));
            }
        };
        // CP-034: Post-optimization thread-divergence taint & static 32-bank SMEM stride check.
        map<VarDef *, int64_t> tid_stride;     // VarDef -> linear coefficient of tid_x/gid_x/warp_lane (0 if unknown/uniform)
        map<VarDef *, int64_t> smem_ebytes;    // SharedTile VarDef -> element size in bytes
        set<VarDef *> div_vars;                // variables tainted by per-thread identity or divergent control flow
        auto is_gpu_call_name = [](const Call *c, const char *leaf) {
            return c && c->spec && c->spec->sf && c->spec->sf->ns == "gpu" && c->spec->sf->name == leaf;
        };
        auto is_div_root_call = [&](const Call *c) {
            return is_gpu_call_name(c, "tid_x") || is_gpu_call_name(c, "tid_y") ||
                   is_gpu_call_name(c, "gid_x") || is_gpu_call_name(c, "gid_y") ||
                   is_gpu_call_name(c, "warp_lane") ||
                   is_gpu_call_name(c, "warp_shfl_xor") || is_gpu_call_name(c, "warp_alloc_u32") ||
                   (c && c->spec && Ast::IsGpuAtomic(c->spec->sf));
        };
        auto checked_add64 = [](int64_t a, int64_t b, bool &ok) -> int64_t {
            if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) { ok = false; return 0; }
            return a + b;
        };
        auto checked_mul64 = [](int64_t a, int64_t b, bool &ok) -> int64_t {
            if (a == 0 || b == 0) return 0;
            if (a == INT64_MIN || b == INT64_MIN) { ok = false; return 0; }
            uint64_t ua = (uint64_t)(a < 0 ? -a : a);
            uint64_t ub = (uint64_t)(b < 0 ? -b : b);
            if (ua > (uint64_t)INT64_MAX / ub) { ok = false; return 0; }
            int64_t p = (int64_t)(ua * ub);
            return ((a < 0) != (b < 0)) ? -p : p;
        };
        function<int64_t(Node *)> linear_tid_stride = [&](Node *e) -> int64_t {
            if (!e) return 0;
            if (auto ca = Is<AsCast>(e)) return linear_tid_stride(ca->child);
            if (auto id = Is<Ident>(e); id && id->vdef) {
                auto it = tid_stride.find(id->vdef);
                return it == tid_stride.end() ? 0 : it->second;
            }
            if (auto cl = Is<Call>(e)) {
                if (is_gpu_call_name(cl, "tid_x") || is_gpu_call_name(cl, "gid_x") || is_gpu_call_name(cl, "warp_lane"))
                    return 1;
                return 0;
            }
            if (auto b = Is<Binary>(e)) {
                bool ok = true;
                if (b->op == T_PLUS) {
                    int64_t r = checked_add64(linear_tid_stride(b->left), linear_tid_stride(b->right), ok);
                    return ok ? r : 0;
                }
                if (b->op == T_MINUS) {
                    int64_t rs = linear_tid_stride(b->right);
                    if (rs == INT64_MIN) return 0;
                    int64_t r = checked_add64(linear_tid_stride(b->left), -rs, ok);
                    return ok ? r : 0;
                }
                if (b->op == T_MUL) {
                    int64_t ls = linear_tid_stride(b->left), rs = linear_tid_stride(b->right);
                    if (ls != 0) {
                        if (auto il = Is<IntLit>(strip_widen_int_cast(b->right)); il && !il->uns) {
                            int64_t r = checked_mul64(ls, il->val, ok);
                            return ok ? r : 0;
                        }
                    }
                    if (rs != 0) {
                        if (auto il = Is<IntLit>(strip_widen_int_cast(b->left)); il && !il->uns) {
                            int64_t r = checked_mul64(rs, il->val, ok);
                            return ok ? r : 0;
                        }
                    }
                }
                if (b->op == T_SHL) {
                    int64_t ls = linear_tid_stride(b->left);
                    if (ls != 0) {
                        if (auto il = Is<IntLit>(strip_widen_int_cast(b->right)); il && !il->uns && il->val >= 0 && il->val < 30) {
                            int64_t r = checked_mul64(ls, (int64_t)1 << il->val, ok);
                            return ok ? r : 0;
                        }
                    }
                }
            }
            return 0;
        };
        set<VarDef *> wg_div_vars;
        function<bool(Node *)> is_div_expr = [&](Node *e) -> bool {
            if (!e) return false;
            if (auto id = Is<Ident>(e)) return id->vdef && div_vars.count(id->vdef) > 0;
            if (auto d = Is<Dot>(e); d && d->name == "len") {
                if (auto aid = Is<Ident>(d->obj); aid && aid->vdef && aid->vdef->isparam && !aid->vdef->isvar &&
                    aid->vdef->type && aid->vdef->type->kind == TY_SLICE)
                    return false;
            }
            if (auto cl = Is<Call>(e)) {
                if (cl->builtin == B_LEN && cl->args.size() == 1) {
                    if (auto aid = Is<Ident>(cl->args[0]); aid && aid->vdef && aid->vdef->isparam && !aid->vdef->isvar &&
                        aid->vdef->type && aid->vdef->type->kind == TY_SLICE)
                        return false;
                }
                if (is_gpu_call_name(cl, "warp_ballot") || is_gpu_call_name(cl, "warp_all") ||
                    is_gpu_call_name(cl, "warp_any"))
                    return false;
                if (is_div_root_call(cl)) return true;
                for (auto a : cl->args) if (is_div_expr(a)) return true;
                return false;
            }
            bool d = false;
            RunChildren(e, [&](Node *ch) { if (!d && is_div_expr(ch)) d = true; });
            return d;
        };
        function<bool(Node *)> is_wg_div_expr = [&](Node *e) -> bool {
            if (!e) return false;
            if (auto id = Is<Ident>(e)) return id->vdef && (div_vars.count(id->vdef) > 0 || wg_div_vars.count(id->vdef) > 0);
            if (auto d = Is<Dot>(e); d && d->name == "len") {
                if (auto aid = Is<Ident>(d->obj); aid && aid->vdef && aid->vdef->isparam && !aid->vdef->isvar &&
                    aid->vdef->type && aid->vdef->type->kind == TY_SLICE)
                    return false;
            }
            if (auto cl = Is<Call>(e)) {
                if (cl->builtin == B_LEN && cl->args.size() == 1) {
                    if (auto aid = Is<Ident>(cl->args[0]); aid && aid->vdef && aid->vdef->isparam && !aid->vdef->isvar &&
                        aid->vdef->type && aid->vdef->type->kind == TY_SLICE)
                        return false;
                }
                if (is_gpu_call_name(cl, "warp_ballot") || is_gpu_call_name(cl, "warp_all") ||
                    is_gpu_call_name(cl, "warp_any") || is_gpu_call_name(cl, "warp_shfl_xor") ||
                    is_gpu_call_name(cl, "warp_alloc_u32") || is_div_root_call(cl))
                    return true;
                for (auto a : cl->args) if (is_wg_div_expr(a)) return true;
                return false;
            }
            bool d = false;
            RunChildren(e, [&](Node *ch) { if (!d && is_wg_div_expr(ch)) d = true; });
            return d;
        };
        auto root_vdef = [](Node *lv) -> VarDef * {
            while (lv) {
                if (auto id = Is<Ident>(lv)) return id->vdef;
                if (auto d = Is<Dot>(lv)) { lv = d->obj; continue; }
                if (auto ix = Is<Index>(lv)) { lv = ix->obj; continue; }
                break;
            }
            return nullptr;
        };
        // Collect SharedTile element sizes & propagate linear tid_x stride + explicit/implicit thread & workgroup divergence taint to fixpoint.
        int pre_div_depth = 0;
        int pre_wg_depth = 0;
        bool taint_changed = true;
        function<void(Node *)> pre_scan = [&](Node *n) {
            if (!n) return;
            if (auto vd = Is<VarDecl>(n)) {
                for (size_t i = 0; i < vd->defs.size(); i++) {
                    auto def = vd->defs[i];
                    TypeExpr *elem = nullptr;
                    int64_t cnt = 0;
                    if (Ast::IsSharedTileType(def->type, &elem, &cnt) && elem) {
                        int64_t eb = (elem->kind == TY_FLT && elem->fltstorage == FS_F64) ? 8 :
                                     (elem->kind == TY_INT && IntBits(elem->intstorage) == 64) ? 8 :
                                     (elem->kind == TY_INT && IntBits(elem->intstorage) == 16) ? 2 :
                                     (elem->kind == TY_INT && IntBits(elem->intstorage) == 8) ? 1 :
                                     (elem->kind == TY_BOOL) ? 1 : 4;
                        smem_ebytes[def] = eb;
                    }
                    Node *init = i < vd->inits.size() ? vd->inits[i] : nullptr;
                    if (init) {
                        if (!def->isvar && pre_div_depth == 0) {
                            int64_t st = linear_tid_stride(init);
                            if (st != 0) tid_stride[def] = st;
                        }
                        if (pre_div_depth > 0 || is_div_expr(init)) {
                            if (div_vars.insert(def).second) taint_changed = true;
                        }
                        if (pre_wg_depth > 0 || is_wg_div_expr(init)) {
                            if (wg_div_vars.insert(def).second) taint_changed = true;
                        }
                    } else {
                        if (pre_div_depth > 0 && div_vars.insert(def).second) taint_changed = true;
                        if (pre_wg_depth > 0 && wg_div_vars.insert(def).second) taint_changed = true;
                    }
                }
            } else if (auto a = Is<Assign>(n)) {
                if (auto v = root_vdef(a->lval)) {
                    tid_stride.erase(v);
                    if (pre_div_depth > 0 || is_div_expr(a->rhs)) {
                        if (div_vars.insert(v).second) taint_changed = true;
                    }
                    if (pre_wg_depth > 0 || is_wg_div_expr(a->rhs)) {
                        if (wg_div_vars.insert(v).second) taint_changed = true;
                    }
                }
            } else if (auto inc = Is<IncDec>(n)) {
                if (auto v = root_vdef(inc->lval)) {
                    tid_stride.erase(v);
                    if (pre_div_depth > 0 && div_vars.insert(v).second) taint_changed = true;
                    if (pre_wg_depth > 0 && wg_div_vars.insert(v).second) taint_changed = true;
                }
            } else if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) { pre_scan(ie->lowered); return; }
                pre_scan(ie->cond);
                bool d = is_div_expr(ie->cond);
                bool w = !d && is_wg_div_expr(ie->cond);
                if (d) pre_div_depth++;
                if (w) pre_wg_depth++;
                pre_scan(ie->thenb);
                if (ie->elseb) pre_scan(ie->elseb);
                if (w) pre_wg_depth--;
                if (d) pre_div_depth--;
                return;
            } else if (auto wl = Is<While>(n)) {
                pre_scan(wl->cond);
                bool d = is_div_expr(wl->cond);
                bool w = !d && is_wg_div_expr(wl->cond);
                if (d) pre_div_depth++;
                if (w) pre_wg_depth++;
                pre_scan(wl->body);
                if (w) pre_wg_depth--;
                if (d) pre_div_depth--;
                return;
            } else if (auto fl = Is<ForLoop>(n)) {
                if (fl->iter) pre_scan(fl->iter);
                bool d = fl->iter && is_div_expr(fl->iter);
                bool w = !d && fl->iter && is_wg_div_expr(fl->iter);
                if (d) pre_div_depth++;
                if (w) pre_wg_depth++;
                pre_scan(fl->body);
                if (w) pre_wg_depth--;
                if (d) pre_div_depth--;
                return;
            } else if (auto me = Is<MatchExpr>(n); me && !me->lowered) {
                pre_scan(me->scrutinee);
                bool d = is_div_expr(me->scrutinee);
                bool w = !d && is_wg_div_expr(me->scrutinee);
                if (d) pre_div_depth++;
                if (w) pre_wg_depth++;
                for (auto &arm : me->arms) {
                    bool dg = arm.guard && is_div_expr(arm.guard);
                    bool wg = !dg && arm.guard && is_wg_div_expr(arm.guard);
                    if (arm.guard) pre_scan(arm.guard);
                    if (dg) pre_div_depth++;
                    if (wg) pre_wg_depth++;
                    pre_scan(arm.body);
                    if (wg) pre_wg_depth--;
                    if (dg) pre_div_depth--;
                }
                if (w) pre_wg_depth--;
                if (d) pre_div_depth--;
                return;
            }
            RunChildren(n, pre_scan);
        };
        for (int pass = 0; pass < 16 && taint_changed; pass++) {
            taint_changed = false;
            pre_div_depth = 0;
            pre_wg_depth = 0;
            pre_scan(root_sp->body);
        }
        if (uinfo_out) {
            auto &ui = (*uinfo_out)[root_sp];
            ui.div_vars = div_vars;
            ui.wg_div_vars = wg_div_vars;
            ui.tid_stride = tid_stride;
            ui.smem_ebytes = smem_ebytes;
            // Collect Fits32/Fits30 64-bit vars from range ForLoops, immutable narrowed casts, & upstream ast.lanefacts.
            auto expr_in_range = [&](Node *e, int64_t &lo, int64_t &hi) -> bool {
                if (!e) return false;
                if (auto il = Is<IntLit>(e)) {
                    if (!il->uns) { lo = il->val; hi = il->val; return true; }
                    if ((uint64_t)il->val <= (uint64_t)INT64_MAX) { lo = il->val; hi = il->val; return true; }
                    return false;
                }
                if (auto ca = Is<AsCast>(e); ca && ca->exprtype && ca->exprtype->kind == TY_INT &&
                    ca->child && ca->child->exprtype && ca->child->exprtype->kind == TY_INT) {
                    int b = IntBits(ca->child->exprtype->intstorage);
                    bool u = IsUnsigned(ca->child->exprtype->intstorage);
                    int db = IntBits(ca->exprtype->intstorage);
                    bool du = IsUnsigned(ca->exprtype->intstorage);
                    bool preserves = (db > b && (du == u || (!du && u))) || (db == b && du == u);
                    if (preserves) {
                        if (b == 8) { lo = u ? 0 : -128; hi = u ? 255 : 127; return true; }
                        if (b == 16) { lo = u ? 0 : -32768; hi = u ? 65535 : 32767; return true; }
                        if (b == 32) { lo = u ? 0 : INT32_MIN; hi = u ? (int64_t)UINT32_MAX : INT32_MAX; return true; }
                    }
                }
                if (auto b = Is<Binary>(e); b && b->op == T_BITAND) {
                    if (auto il = Is<IntLit>(b->right); il && il->val >= 0 && il->val <= (int64_t)UINT32_MAX) {
                        lo = 0; hi = il->val; return true;
                    }
                    if (auto il = Is<IntLit>(b->left); il && il->val >= 0 && il->val <= (int64_t)UINT32_MAX) {
                        lo = 0; hi = il->val; return true;
                    }
                }
                return false;
            };
            function<void(Node *)> collect_f32 = [&](Node *n) {
                if (!n) return;
                if (auto fl = Is<ForLoop>(n)) {
                    if (fl->vdef) {
                        if (auto lf = ast.lanefacts.find(fl); lf != ast.lanefacts.end()) {
                            if (auto it = lf->second.held.find(fl->vdef); it != lf->second.held.end()) {
                                const auto &r = it->second;
                                if (r.lo >= INT32_MIN && r.hi <= INT32_MAX) ui.fits32_s.insert(fl->vdef);
                                if (r.lo >= 0 && r.hi <= (int64_t)UINT32_MAX) ui.fits32_u.insert(fl->vdef);
                                if (r.lo >= -(1LL << 29) && r.hi <= (1LL << 29)) ui.fits30_s.insert(fl->vdef);
                                if (r.lo >= 0 && r.hi <= (1LL << 30)) ui.fits30_u.insert(fl->vdef);
                            }
                        }
                    }
                    if (fl->vdef && fl->vdef->type && fl->vdef->type->kind == TY_INT && IntBits(fl->vdef->type->intstorage) == 64) {
                        if (auto rng = Is<RangeExpr>(fl->iter)) {
                            int64_t lo1 = 0, hi1 = 0, lo2 = 0, hi2 = 0;
                            if (expr_in_range(rng->lo, lo1, hi1) && expr_in_range(rng->hi, lo2, hi2)) {
                                if (lo1 >= INT32_MIN && hi2 <= INT32_MAX) ui.fits32_s.insert(fl->vdef);
                                if (lo1 >= 0 && hi2 <= (int64_t)UINT32_MAX) ui.fits32_u.insert(fl->vdef);
                                if (lo1 >= -(1LL << 29) && hi2 <= (1LL << 29)) ui.fits30_s.insert(fl->vdef);
                                if (lo1 >= 0 && hi2 <= (1LL << 30)) ui.fits30_u.insert(fl->vdef);
                            }
                        }
                    }
                } else if (auto vd = Is<VarDecl>(n)) {
                    for (size_t i = 0; i < vd->defs.size() && i < vd->inits.size(); i++) {
                        auto d = vd->defs[i];
                        if (!d || d->isvar || !d->type || d->type->kind != TY_INT || IntBits(d->type->intstorage) != 64) continue;
                        int64_t lo = 0, hi = 0;
                        if (expr_in_range(vd->inits[i], lo, hi)) {
                            if (lo >= INT32_MIN && hi <= INT32_MAX) ui.fits32_s.insert(d);
                            if (lo >= 0 && hi <= (int64_t)UINT32_MAX) ui.fits32_u.insert(d);
                            if (lo >= -(1LL << 29) && hi <= (1LL << 29)) ui.fits30_s.insert(d);
                            if (lo >= 0 && hi <= (1LL << 30)) ui.fits30_u.insert(d);
                        }
                    }
                }
                RunChildren(n, collect_f32);
            };
            collect_f32(root_sp->body);
            if (!first_run) return 0;
        }
        int div_depth = 0;
        int wg_div_depth = 0;
        int inline_depth = 0;
        bool div_returned = false;
        bool wg_div_returned = false;
        vector<bool> loop_div_exit;
        vector<bool> loop_wg_exit;
        set<pair<FnSpec *, int>> visited_helpers_div;
        set<pair<int, int>> warned_smem_sites;
        set<pair<int, int>> reported_div_sites;
        auto in_divergent_cf = [&]() {
            return div_depth > 0 || div_returned || (!loop_div_exit.empty() && loop_div_exit.back());
        };
        auto in_wg_divergent_cf = [&]() {
            return in_divergent_cf() || wg_div_depth > 0 || wg_div_returned || (!loop_wg_exit.empty() && loop_wg_exit.back());
        };
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto ix = Is<Index>(n)) {
                if (!ix->nobc) {
                    errs++;
                    report_fail(ix->line, cat(label, " `", root_sp->sf->qname,
                                              "` is not abortfree: unproven bounds check on index access"));
                }
                // Static 32-bank SMEM stride check on SharedTile accesses (`(stride * elem_bytes) % 128 == 0`).
                Node *obj = ix->obj;
                if (auto d = Is<Dot>(obj)) obj = d->obj;
                if (auto id = Is<Ident>(obj); id && id->vdef && smem_ebytes.count(id->vdef)) {
                    int64_t st = linear_tid_stride(ix->idx);
                    int64_t eb = smem_ebytes[id->vdef];
                    bool mul_ok = (st != INT64_MIN);
                    int64_t abs_st = mul_ok ? (st < 0 ? -st : st) : 0;
                    int64_t bst = mul_ok ? checked_mul64(abs_st, eb, mul_ok) : 0;
                    if (mul_ok && bst > 0 && (bst % 128) == 0 &&
                        warned_smem_sites.insert({ ix->line.fileidx, ix->line.line }).second) {
                        string wmsg = cat(label, " `", root_sp->sf->qname,
                                          "`: SharedTile `", id->vdef->name,
                                          "` indexed with ", bst, "-byte thread stride (32-way SMEM bank conflict; pad stride by +1 element)");
                        ast.gpu_verdict_items.push_back({ ix->line.fileidx, ix->line.line, ix->line.col,
                                                          "goose/gpu/smem_bank_conflict", "warning", wmsg });
                        if (report_errors) ast.Warn(LocOf(ix->line), wmsg);
                    }
                }
            } else if (auto sl = Is<SliceExpr>(n)) {
                if (!sl->nobc) {
                    errs++;
                    report_fail(sl->line, cat(label, " `", root_sp->sf->qname,
                                              "` is not abortfree: unproven slice bounds check"));
                }
            } else if (auto cl = Is<Call>(n)) {
                bool is_wg_sync = is_gpu_call_name(cl, "workgroup_barrier") || is_gpu_call_name(cl, "warp_alloc_u32");
                if (is_wg_sync ||
                    is_gpu_call_name(cl, "warp_shfl_xor") ||
                    is_gpu_call_name(cl, "warp_ballot") ||
                    is_gpu_call_name(cl, "warp_all") ||
                    is_gpu_call_name(cl, "warp_any")) {
                    bool div_hit = is_wg_sync ? in_wg_divergent_cf() : in_divergent_cf();
                    if (div_hit &&
                        reported_div_sites.insert({ cl->line.fileidx, cl->line.line }).second) {
                        errs++;
                        report_fail(cl->line, cat(label, " `", root_sp->sf->qname,
                                                  "`: divergent ", cl->spec->sf->name,
                                                  "() inside or after divergent control flow"));
                    }
                }
                if (cl->builtin == B_ABORT || (cl->builtin == B_ASSERT && !cl->nobc)) {
                    errs++;
                    report_fail(cl->line, cat(label, " `", root_sp->sf->qname,
                                              "` is not abortfree: reachable runtime ",
                                              cl->builtin == B_ABORT ? "abort()" : "assert()"));
                } else if (cl->builtin < 0 && cl->spec && Ast::IsGpuAtomic(cl->spec->sf)) {
                    if (!cl->nobc) {
                        errs++;
                        report_fail(cl->line, cat(label, " `", root_sp->sf->qname,
                                                  "` is not abortfree: unproven bounds check on GPU atomic access"));
                    }
                } else if (cl->builtin < 0 && cl->spec && cl->spec->body && !cl->spec->sf->isextern &&
                           cl->spec->sf->ns != "gpu" && cl->spec->sf->ns != "math") {
                    int hmode = (in_divergent_cf() ? 1 : 0) | (in_wg_divergent_cf() ? 2 : 0);
                    if (visited_helpers_div.insert({ cl->spec, hmode }).second) {
                        auto saved_nz = std::move(nonzero_vars);
                        auto saved_pos = std::move(pos_vars);
                        nonzero_vars.clear();
                        pos_vars.clear();
                        inline_depth++;
                        walk(cl->spec->body);
                        inline_depth--;
                        nonzero_vars = std::move(saved_nz);
                        pos_vars = std::move(saved_pos);
                    }
                }
            } else if (auto bin = Is<Binary>(n); bin && (bin->op == T_DIV || bin->op == T_MOD)) {
                if (bin->exprtype && bin->exprtype->kind == TY_INT && !bin->nonneg && !bin->nochk)
                    check_div_rhs(bin->right, bin->exprtype, bin->line);
            } else if (auto asg = Is<Assign>(n); asg && (asg->op == T_DIVEQ || asg->op == T_MODEQ)) {
                auto lt = asg->lval ? asg->lval->exprtype : nullptr;
                if (lt && lt->kind == TY_REF && lt->ref) lt = lt->ref->sub;
                if (lt && lt->kind == TY_INT && !asg->nochk)
                    check_div_rhs(asg->rhs, lt, asg->line);
            } else if (auto ib = Is<InlineBlock>(n)) {
                inline_depth++;
                walk(ib->body);
                inline_depth--;
                return;
            } else if (auto r = Is<Return>(n)) {
                bool targets_root = (r->target == root_sp->sf) || (!r->target && inline_depth == 0);
                if (div_depth > 0 && targets_root) div_returned = true;
                if (wg_div_depth > 0 && targets_root) wg_div_returned = true;
            } else if (Is<Break>(n) || Is<Continue>(n)) {
                if (div_depth > 0 && !loop_div_exit.empty()) loop_div_exit.back() = true;
                if (wg_div_depth > 0 && !loop_wg_exit.empty()) loop_wg_exit.back() = true;
            } else if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) { walk(ie->lowered); return; }
                walk(ie->cond);
                bool dcond = is_div_expr(ie->cond);
                bool wcond = !dcond && is_wg_div_expr(ie->cond);
                VarDef *guarded = nullptr;
                bool is_gt = false;
                if (auto b = Is<Binary>(ie->cond); b && (b->op == T_NEQ || b->op == T_GT)) {
                    auto l = strip_widen_int_cast(b->left), r = strip_widen_int_cast(b->right);
                    if (auto id = Is<Ident>(l); id && id->vdef && !id->vdef->isvar)
                        if (auto il = Is<IntLit>(r); il && il->val == 0) {
                            guarded = id->vdef;
                            is_gt = (b->op == T_GT);
                        }
                }
                if (dcond) div_depth++;
                if (wcond) wg_div_depth++;
                bool ins_nz = guarded && nonzero_vars.insert(guarded).second;
                bool ins_pos = guarded && is_gt && pos_vars.insert(guarded).second;
                walk(ie->thenb);
                if (ins_nz) nonzero_vars.erase(guarded);
                if (ins_pos) pos_vars.erase(guarded);
                if (ie->elseb) walk(ie->elseb);
                if (wcond) wg_div_depth--;
                if (dcond) div_depth--;
                return;
            } else if (auto wl = Is<While>(n)) {
                walk(wl->cond);
                bool dcond = is_div_expr(wl->cond);
                bool wcond = !dcond && is_wg_div_expr(wl->cond);
                if (dcond) div_depth++;
                if (wcond) wg_div_depth++;
                bool inh = !loop_div_exit.empty() && loop_div_exit.back();
                bool winh = !loop_wg_exit.empty() && loop_wg_exit.back();
                loop_div_exit.push_back(inh);
                loop_wg_exit.push_back(winh);
                walk(wl->body);
                if ((!inh && loop_div_exit.back()) || (!winh && loop_wg_exit.back())) walk(wl->body);
                loop_div_exit.pop_back();
                loop_wg_exit.pop_back();
                if (wcond) wg_div_depth--;
                if (dcond) div_depth--;
                return;
            } else if (auto fl = Is<ForLoop>(n)) {
                if (fl->iter) walk(fl->iter);
                bool dcond = fl->iter && is_div_expr(fl->iter);
                bool wcond = !dcond && fl->iter && is_wg_div_expr(fl->iter);
                if (dcond) div_depth++;
                if (wcond) wg_div_depth++;
                bool inh = !loop_div_exit.empty() && loop_div_exit.back();
                bool winh = !loop_wg_exit.empty() && loop_wg_exit.back();
                loop_div_exit.push_back(inh);
                loop_wg_exit.push_back(winh);
                walk(fl->body);
                if ((!inh && loop_div_exit.back()) || (!winh && loop_wg_exit.back())) walk(fl->body);
                loop_div_exit.pop_back();
                loop_wg_exit.pop_back();
                if (wcond) wg_div_depth--;
                if (dcond) div_depth--;
                return;
            } else if (auto lp = Is<LoopExpr>(n)) {
                bool inh = !loop_div_exit.empty() && loop_div_exit.back();
                bool winh = !loop_wg_exit.empty() && loop_wg_exit.back();
                loop_div_exit.push_back(inh);
                loop_wg_exit.push_back(winh);
                walk(lp->body);
                if ((!inh && loop_div_exit.back()) || (!winh && loop_wg_exit.back())) walk(lp->body);
                loop_div_exit.pop_back();
                loop_wg_exit.pop_back();
                return;
            } else if (auto me = Is<MatchExpr>(n); me && !me->lowered) {
                walk(me->scrutinee);
                bool dcond = is_div_expr(me->scrutinee);
                bool wcond = !dcond && is_wg_div_expr(me->scrutinee);
                if (dcond) div_depth++;
                if (wcond) wg_div_depth++;
                for (auto &arm : me->arms) {
                    bool dg = arm.guard && is_div_expr(arm.guard);
                    bool wg = !dg && arm.guard && is_wg_div_expr(arm.guard);
                    if (arm.guard) walk(arm.guard);
                    if (dg) div_depth++;
                    if (wg) wg_div_depth++;
                    walk(arm.body);
                    if (wg) wg_div_depth--;
                    if (dg) div_depth--;
                }
                if (wcond) wg_div_depth--;
                if (dcond) div_depth--;
                return;
            }
            RunChildren(n, walk);
        };
        walk(root_sp->body);
        return errs;
    };

    // Collect every live @gpu::kernel spec (both directly called and via gpu_ptx/gpu_glsl/gpu_spirv).
    set<FnSpec *> seen;
    for (auto sp : ast.fnspecs) {
        if (!sp->body || !Ast::IsGpuKernel(sp->sf)) continue;
        if (!sp->live) {
            bool requested = false;
            for (auto &rq : ast.gpu_reqs) if (rq.spec == sp) { requested = true; break; }
            if (!requested) continue;
        }
        if (!seen.insert(sp).second) continue;
        if (!first_run) {
            (void)check_body_abortfree(sp, "#gpu::kernel");
            continue;
        }
        ast.gpu_kernels_total++;
        int errs = check_body_abortfree(sp, "#gpu::kernel");
        if (errs == 0) {
            ast.gpu_kernels_proved++;
            ast.gpu_verdict_items.push_back({ sp->sf->line.fileidx, sp->sf->line.line, sp->sf->line.col,
                                              "goose/gpu/proved", "note",
                                              cat("#gpu::kernel `", sp->sf->qname, "` proved abortfree + race-free") });
        } else {
            ast.gpu_kernels_failed++;
        }
    }

    // Verify every `gpu_reduce_ptx` / `gpu_bundle(monoid)` request has a Z3-verified `@monoid(id)` combiner + abortfree body.
    for (auto &rq : ast.gpu_reqs) {
        if (rq.kind != Ast::GpuEmitReq::REDUCE_PTX && !rq.is_reduce) continue;
        const char *bname = rq.kind == Ast::GpuEmitReq::BUNDLE ? "gpu_bundle" : "gpu_reduce_ptx";
        ast.gpu_kernels_total++;
        if (!ast.proved_monoids.count(rq.spec)) {
            ast.gpu_kernels_failed++;
            report_fail(rq.call_line, cat(bname, "(`", rq.spec->sf->qname,
                                          "`): combiner `@monoid` law was not proved by Z3 (run without --no-z3 and ensure associativity + identity hold)"));
        } else if (check_body_abortfree(rq.spec, bname) > 0) {
            ast.gpu_kernels_failed++;
        } else {
            ast.gpu_kernels_proved++;
            ast.gpu_verdict_items.push_back({ rq.call_line.fileidx, rq.call_line.line, rq.call_line.col,
                                              "goose/gpu/proved", "note",
                                              cat(bname, " `", rq.spec->sf->qname, "` proved @monoid associative + identity") });
        }
    }
}

namespace gpu_detail {

inline bool IsGpuCall(const Call *c, const char *leaf) {
    return c && c->spec && c->spec->sf && c->spec->sf->ns == "gpu" && c->spec->sf->name == leaf;
}

inline bool IsMathCall(const Call *c, const char *leaf) {
    return c && c->spec && c->spec->sf &&
           (c->spec->sf->ns == "math" || c->spec->sf->ns == "std" || c->spec->sf->ns.empty()) &&
           c->spec->sf->name == leaf;
}

inline bool IsGpuMathBuiltin(const Call *c) {
    if (!c || !c->spec || !c->spec->sf) return false;
    const auto &ns = c->spec->sf->ns;
    if (ns != "math" && ns != "std" && !ns.empty()) return false;
    const auto &nm = c->spec->sf->name;
    size_t na = c->args.size();
    if (na == 1) return nm == "sqrt" || nm == "rsqrt" || nm == "sin" || nm == "cos" ||
                        nm == "exp" || nm == "exp2" || nm == "log2" ||
                        nm == "floor" || nm == "ceil" || nm == "fract" || nm == "abs";
    if (na == 2) return nm == "min" || nm == "max";
    if (na == 3) return nm == "clamp" || nm == "mul_add";
    return false;
}

// Stage 36C: Post-Opt dead-column pruning — collect referenced column indices per SoA slice param.
// If a whole-row `p[i]` reference appears (col == -1), marks all columns live.
inline map<VarDef *, set<int>> CollectGpuUsedCols(FnSpec *fn) {
    map<VarDef *, set<int>> used;
    if (!fn || !fn->body) return used;
    set<VarDef *> soa_params;
    for (auto p : fn->params) {
        if (p && p->type && p->type->kind == TY_SLICE && p->type->sub &&
            p->type->sub->kind == TY_STRUCT && p->type->sub->struc &&
            p->type->sub->struc->st && p->type->sub->struc->st->issoa && p->type->sub->struc->inst)
            soa_params.insert(p);
    }
    if (soa_params.empty()) return used;
    map<VarDef *, VarDef *> alias;
    auto resolve = [&](VarDef *v) -> VarDef * {
        int hops = 0;
        while (v && hops++ < 32) {
            auto it = alias.find(v);
            if (it == alias.end()) break;
            v = it->second;
        }
        return v;
    };
    auto col_idx = [&](VarDef *base, Dot *d) -> int {
        auto si = base->type->sub->struc->inst;
        if (d->colidx >= 0 && d->colidx < (int)si->st->fields.size()) return d->colidx;
        if (d->fieldidx >= 0 && d->fieldidx < (int)si->st->fields.size()) return d->fieldidx;
        for (size_t fi = 0; fi < si->st->fields.size(); fi++)
            if (si->st->fields[fi].name == d->name) return (int)fi;
        return -1;
    };
    auto mark_all = [&](VarDef *base) {
        auto si = base->type->sub->struc->inst;
        for (size_t fi = 0; fi < si->st->fields.size(); fi++) used[base].insert((int)fi);
    };
    function<void(Node *)> walk = [&](Node *n) {
        if (!n) return;
        if (auto vd = Is<VarDecl>(n)) {
            for (size_t i = 0; i < vd->defs.size(); i++) {
                if (i < vd->inits.size() && vd->inits[i]) {
                    if (auto id = Is<Ident>(vd->inits[i]); id && id->vdef &&
                        vd->defs[i]->type && vd->defs[i]->type->kind == TY_SLICE) {
                        alias[vd->defs[i]] = resolve(id->vdef);
                        continue;
                    }
                    walk(vd->inits[i]);
                }
            }
            return;
        }
        if (auto d = Is<Dot>(n); d && d->name != "len") {
            if (auto ix = Is<Index>(d->obj)) {
                if (auto id = Is<Ident>(ix->obj); id && id->vdef) {
                    auto b = resolve(id->vdef);
                    if (soa_params.count(b)) {
                        int c = col_idx(b, d);
                        if (c >= 0) used[b].insert(c);
                        else mark_all(b);
                        walk(ix->idx);
                        return;
                    }
                }
            }
            if (auto id = Is<Ident>(d->obj); id && id->vdef) {
                auto b = resolve(id->vdef);
                if (soa_params.count(b)) {
                    int c = col_idx(b, d);
                    if (c >= 0) used[b].insert(c);
                    else mark_all(b);
                    return;
                }
            }
        }
        if (auto ix = Is<Index>(n)) {
            if (auto id = Is<Ident>(ix->obj); id && id->vdef) {
                auto b = resolve(id->vdef);
                if (soa_params.count(b)) mark_all(b);
            }
        }
        RunChildren(n, walk);
    };
    walk(fn->body);
    return used;
}

inline bool IsFloat32(const TypeExpr *t) { return t && t->kind == TY_FLT; }
inline bool IsF64(const TypeExpr *t) { return t && t->kind == TY_FLT && t->fltstorage == FS_F64; }
inline bool IsWide64(const TypeExpr *t) {
    if (!t) return false;
    if (t->kind == TY_FLT) return t->fltstorage == FS_F64;
    if (t->kind == TY_INT) return t->intstorage == IS_I64 || t->intstorage == IS_U64;
    return false;
}
inline int ElemBytes(const TypeExpr *t) {
    if (!t) return 4;
    if (t->kind == TY_BOOL) return 1;
    if (Ast::IsGpuUnitEnum(t)) return Ast::GpuUnitEnumBytes(t);
    if (t->kind == TY_INT && (t->intstorage == IS_U8 || t->intstorage == IS_I8)) return 1;
    if (t->kind == TY_INT && (t->intstorage == IS_U16 || t->intstorage == IS_I16)) return 2;
    if (t->kind == TY_INT && (t->intstorage == IS_U64 || t->intstorage == IS_I64)) return 8;
    return 4;
}
inline string HexF32(double v) {
    float f = (float)v;
    uint32_t bits = 0;
    memcpy(&bits, &f, 4);
    char buf[16];
    snprintf(buf, sizeof(buf), "0f%08X", bits);
    return buf;
}

// ------------------------------------------------------------------
// Direct PTX 6.0 (sm_61) Kernel Emitter
// ------------------------------------------------------------------
struct PtxEmitter {
    Ast &ast;
    FnSpec *sp = nullptr;
    bool fast_math = false;
    int cur_bx = 1, cur_by = 1, cur_bz = 1;

    int nr = 1, nf = 1, nrd = 1, np = 1, nlbl = 1, nsmem = 0;
    string smem_decls;
    string body;

    enum RegKind { RK_U32, RK_S32, RK_U64, RK_S64, RK_F32, RK_PRED };
    struct ValReg { string reg; RegKind kind = RK_U32; };
    static bool Is64(RegKind k) { return k == RK_U64 || k == RK_S64; }
    static bool IsSigned(RegKind k) { return k == RK_S32 || k == RK_S64; }
    static const char *IntTy(RegKind k) {
        return Is64(k) ? (k == RK_S64 ? "s64" : "u64") : (k == RK_S32 ? "s32" : "u32");
    }

    struct SliceParam {
        string ptr_reg;     // %rd holding device base pointer (non-SoA)
        string len_reg;     // %r holding element count
        TypeExpr *elem = nullptr;
        bool is_soa = false;
        bool is_const = false;
        vector<pair<string, string>> col_ptrs; // field_name -> %rd
        vector<TypeExpr *> col_types;
    };
    struct SmemTile {
        string sym;
        TypeExpr *elem = nullptr;
        int64_t count = 0;
    };

    map<VarDef *, ValReg> vregs;
    map<VarDef *, SliceParam> slices;
    map<VarDef *, SmemTile> smem;
    struct BreakScope {
        bool is_loop = false;
        bool pm_block = false;
        string cont_lbl;
        string brk_lbl;
        ValReg res;
        bool has_val = false;
    };
    struct RetTarget {
        SFunction *sf = nullptr;
        string lbl;
        string reg;
        RegKind kind = RK_U32;
        bool has_val = false;
    };
    vector<BreakScope> scopes;
    vector<RetTarget> ret_stack;
    bool bad = false;
    const GpuUniformInfo *uinfo = nullptr;
    int uni_bra_emitted = 0;
    int selp_if_emitted = 0;
    int fits32_narrowed = 0;

    explicit PtxEmitter(Ast &_ast, const GpuUniformInfo *_ui = nullptr) : ast(_ast), uinfo(_ui) {}

    bool IsUniformExpr(Node *e) const {
        if (!e || !uinfo || ret_stack.size() > 1) return false;
        if (auto id = Is<Ident>(e)) return !id->vdef || !uinfo->div_vars.count(id->vdef);
        if (auto d = Is<Dot>(e); d && d->name == "len") {
            if (auto aid = Is<Ident>(d->obj); aid && aid->vdef && aid->vdef->isparam && !aid->vdef->isvar &&
                aid->vdef->type && aid->vdef->type->kind == TY_SLICE)
                return true;
        }
        if (auto cl = Is<Call>(e)) {
            if (cl->spec && cl->spec->sf && cl->spec->sf->ns == "gpu") {
                const auto &nm = cl->spec->sf->name;
                if (nm == "warp_ballot" || nm == "warp_all" || nm == "warp_any" ||
                    nm == "bid_x" || nm == "bid_y" || nm == "bdim_x" || nm == "bdim_y")
                    return true;
                if (nm == "popcount_u32" || nm == "dp4a_s32") {
                    for (auto a : cl->args) if (!IsUniformExpr(a)) return false;
                    return true;
                }
                return false;
            }
            if (cl->builtin == B_LEN && cl->args.size() == 1) {
                if (auto aid = Is<Ident>(cl->args[0]); aid && aid->vdef && aid->vdef->isparam && !aid->vdef->isvar &&
                    aid->vdef->type && aid->vdef->type->kind == TY_SLICE)
                    return true;
            }
            if (IsGpuMathBuiltin(cl) || cl->builtin == B_LEN) {
                for (auto a : cl->args) if (!IsUniformExpr(a)) return false;
                return true;
            }
            return false;
        }
        if (auto ix = Is<Index>(e)) {
            if (!IsUniformExpr(ix->idx)) return false;
            Node *obj = ix->obj;
            if (auto d = Is<Dot>(obj)) obj = d->obj;
            auto id = Is<Ident>(obj);
            if (!id || !id->vdef) return false;
            auto it = slices.find(id->vdef);
            return it != slices.end() && it->second.is_const;
        }
        bool ok = true;
        RunChildren(e, [&](Node *ch) { if (ok && !IsUniformExpr(ch)) ok = false; });
        return ok;
    }

    const char *BraOp(Node *cond) {
        if (IsUniformExpr(cond)) { uni_bra_emitted++; return "bra.uni "; }
        return "bra ";
    }

    bool IsPureLightExpr(Node *n, int &cost) const {
        if (!n || cost > 24) return false;
        if (Is<IntLit>(n) || Is<FltLit>(n) || Is<BoolLit>(n) || Is<Ident>(n)) { cost += 1; return cost <= 24; }
        if (auto u = Is<Unary>(n)) { cost += 1; return IsPureLightExpr(u->child, cost); }
        if (auto ca = Is<AsCast>(n)) { cost += 1; return IsPureLightExpr(ca->child, cost); }
        if (auto b = Is<Binary>(n)) {
            if (b->op == T_DIV || b->op == T_MOD || b->op == T_ANDAND || b->op == T_OROR) return false;
            cost += 1;
            return IsPureLightExpr(b->left, cost) && IsPureLightExpr(b->right, cost);
        }
        if (auto ie = Is<IfExpr>(n)) {
            if (ie->lowered) return IsPureLightExpr(ie->lowered, cost);
            if (!ie->elseb) return false;
            cost += 2;
            return IsPureLightExpr(ie->cond, cost) && IsPureLightExpr(ie->thenb, cost) && IsPureLightExpr(ie->elseb, cost);
        }
        if (auto bl = Is<Block>(n)) {
            if (!bl->stmts.empty() || !bl->tail) return false;
            return IsPureLightExpr(bl->tail, cost);
        }
        return false;
    }

    bool ExprFits32(Node *e, bool want_unsigned, bool need_30 = false) const {
        if (!e) return false;
        if (auto il = Is<IntLit>(e)) {
            if (want_unsigned) {
                if (il->uns) return (uint64_t)il->val <= (need_30 ? (1ULL << 30) : (uint64_t)UINT32_MAX);
                return il->val >= 0 && il->val <= (need_30 ? (1LL << 30) : (int64_t)UINT32_MAX);
            }
            if (il->uns) return (uint64_t)il->val <= (need_30 ? (1ULL << 29) : (uint64_t)INT32_MAX);
            return il->val >= (need_30 ? -(1LL << 29) : INT32_MIN) && il->val <= (need_30 ? (1LL << 29) : INT32_MAX);
        }
        if (auto ca = Is<AsCast>(e); ca && ca->exprtype && ca->exprtype->kind == TY_INT &&
            ca->child && ca->child->exprtype && ca->child->exprtype->kind == TY_INT) {
            int b = IntBits(ca->child->exprtype->intstorage);
            bool su = IsUnsigned(ca->child->exprtype->intstorage);
            int db = IntBits(ca->exprtype->intstorage);
            bool du = IsUnsigned(ca->exprtype->intstorage);
            bool preserves = (db > b && (du == su || (!du && su))) || (db == b && du == su);
            if (preserves) {
                if (b <= 16) return !want_unsigned || su;
                if (b == 32 && !need_30) return su == want_unsigned;
            }
        }
        if (auto id = Is<Ident>(e); id && id->vdef) {
            auto t = id->vdef->type;
            if (t && t->kind == TY_INT) {
                int b = IntBits(t->intstorage);
                bool su = IsUnsigned(t->intstorage);
                if (b <= 16) return !want_unsigned || su;
                if (b == 32 && !need_30) return su == want_unsigned;
            }
            if (uinfo) {
                if (need_30) return want_unsigned ? uinfo->fits30_u.count(id->vdef) > 0 : uinfo->fits30_s.count(id->vdef) > 0;
                return want_unsigned ? uinfo->fits32_u.count(id->vdef) > 0 : uinfo->fits32_s.count(id->vdef) > 0;
            }
        }
        if (auto b = Is<Binary>(e); b && b->op == T_BITAND) {
            int64_t lim = need_30 ? (want_unsigned ? (1LL << 30) : (1LL << 29)) : (want_unsigned ? (int64_t)UINT32_MAX : (int64_t)INT32_MAX);
            if (auto il = Is<IntLit>(b->right); il && il->val >= 0 && il->val <= lim) return true;
            if (auto il = Is<IntLit>(b->left); il && il->val >= 0 && il->val <= lim) return true;
        }
        if (auto b = Is<Binary>(e); b && b->op == T_SHR && want_unsigned && !need_30) {
            if (auto il = Is<IntLit>(b->right); il && il->val >= 32 && il->val < 64 &&
                b->left && b->left->exprtype && b->left->exprtype->kind == TY_INT && IsUnsigned(b->left->exprtype->intstorage))
                return true;
        }
        return false;
    }

    void Fail(Line at, const string &msg) {
        if (bad) return;
        bad = true;
        Diagnostic d;
        d.where = LocOf(at);
        d.message = msg;
        ast.Report(d);
    }

    string AllocR() { return cat("%r", nr++); }
    string AllocF() { return cat("%f", nf++); }
    string AllocRD() { return cat("%rd", nrd++); }
    string AllocP() { return cat("%p", np++); }
    string NewLbl(const char *pfx = "L") { return cat(pfx, "_", nlbl++); }
    void Emit(const string &s) { Append(body, "    ", s, "\n"); }
    static const char *MovTy(RegKind k) {
        if (k == RK_F32) return "f32";
        if (k == RK_PRED) return "pred";
        if (Is64(k)) return "b64";
        return "b32";
    }

    static RegKind KindOf(const TypeExpr *t) {
        if (!t) return RK_U32;
        if (t->kind == TY_FLT) return RK_F32;
        if (t->kind == TY_BOOL) return RK_PRED;
        if (t->kind == TY_INT) {
            if (t->intstorage == IS_U64) return RK_U64;
            if (t->intstorage == IS_I64) return RK_S64;
            if (t->intstorage == IS_I32 || t->intstorage == IS_I8 || t->intstorage == IS_I16) return RK_S32;
        }
        if (Ast::IsGpuUnitEnum(t)) return RK_U32;
        return RK_U32;
    }

    string AllocFor(RegKind k) {
        if (k == RK_F32) return AllocF();
        if (k == RK_PRED) return AllocP();
        if (Is64(k)) return AllocRD();
        return AllocR();
    }

    const char *PtxElemTy(const TypeExpr *t) {
        if (!t) return "u32";
        if (t->kind == TY_FLT) return "f32";
        if (t->kind == TY_BOOL) return "u8";
        if (Ast::IsGpuUnitEnum(t)) return Ast::GpuUnitEnumBytes(t) == 2 ? "u16" : "u8";
        if (t->kind == TY_INT) {
            if (t->intstorage == IS_U8) return "u8";
            if (t->intstorage == IS_I8) return "s8";
            if (t->intstorage == IS_U16) return "u16";
            if (t->intstorage == IS_I16) return "s16";
            if (t->intstorage == IS_I32) return "s32";
            if (t->intstorage == IS_U64) return "u64";
            if (t->intstorage == IS_I64) return "s64";
        }
        return "u32";
    }

    ValReg ToReg(ValReg v, RegKind want) {
        if (v.kind == want) return v;
        if ((v.kind == RK_U32 && want == RK_S32) || (v.kind == RK_S32 && want == RK_U32))
            return { v.reg, want };
        if ((v.kind == RK_U64 && want == RK_S64) || (v.kind == RK_S64 && want == RK_U64))
            return { v.reg, want };
        if (v.kind == RK_U32 && Is64(want)) {
            auto rd = AllocRD();
            Emit(cat("cvt.u64.u32 ", rd, ", ", v.reg, ";"));
            return { rd, want };
        }
        if (v.kind == RK_S32 && Is64(want)) {
            auto rd = AllocRD();
            Emit(cat("cvt.s64.s32 ", rd, ", ", v.reg, ";"));
            return { rd, want };
        }
        if (Is64(v.kind) && (want == RK_U32 || want == RK_S32)) {
            auto r = AllocR();
            Emit(cat("cvt.u32.u64 ", r, ", ", v.reg, ";"));
            return { r, want };
        }
        if (v.kind == RK_PRED && (want == RK_U32 || want == RK_S32)) {
            auto r = AllocR();
            Emit(cat("selp.u32 ", r, ", 1, 0, ", v.reg, ";"));
            return { r, want };
        }
        if (v.kind == RK_PRED && Is64(want)) {
            auto rd = AllocRD();
            Emit(cat("selp.u64 ", rd, ", 1, 0, ", v.reg, ";"));
            return { rd, want };
        }
        if ((v.kind == RK_U32 || v.kind == RK_S32) && want == RK_PRED) {
            auto p = AllocP();
            Emit(cat("setp.ne.u32 ", p, ", ", v.reg, ", 0;"));
            return { p, RK_PRED };
        }
        if (Is64(v.kind) && want == RK_PRED) {
            auto p = AllocP();
            Emit(cat("setp.ne.u64 ", p, ", ", v.reg, ", 0;"));
            return { p, RK_PRED };
        }
        if (v.kind == RK_U32 && want == RK_F32) {
            auto f = AllocF();
            Emit(cat("cvt.rn.f32.u32 ", f, ", ", v.reg, ";"));
            return { f, RK_F32 };
        }
        if (v.kind == RK_S32 && want == RK_F32) {
            auto f = AllocF();
            Emit(cat("cvt.rn.f32.s32 ", f, ", ", v.reg, ";"));
            return { f, RK_F32 };
        }
        if (v.kind == RK_U64 && want == RK_F32) {
            auto f = AllocF();
            Emit(cat("cvt.rn.f32.u64 ", f, ", ", v.reg, ";"));
            return { f, RK_F32 };
        }
        if (v.kind == RK_S64 && want == RK_F32) {
            auto f = AllocF();
            Emit(cat("cvt.rn.f32.s64 ", f, ", ", v.reg, ";"));
            return { f, RK_F32 };
        }
        if (v.kind == RK_F32 && want == RK_U32) {
            auto r = AllocR();
            Emit(cat("cvt.rzi.u32.f32 ", r, ", ", v.reg, ";"));
            return { r, RK_U32 };
        }
        if (v.kind == RK_F32 && want == RK_S32) {
            auto r = AllocR();
            Emit(cat("cvt.rzi.s32.f32 ", r, ", ", v.reg, ";"));
            return { r, RK_S32 };
        }
        if (v.kind == RK_F32 && want == RK_U64) {
            auto rd = AllocRD();
            Emit(cat("cvt.rzi.u64.f32 ", rd, ", ", v.reg, ";"));
            return { rd, RK_U64 };
        }
        if (v.kind == RK_F32 && want == RK_S64) {
            auto rd = AllocRD();
            Emit(cat("cvt.rzi.s64.f32 ", rd, ", ", v.reg, ";"));
            return { rd, RK_S64 };
        }
        if (v.kind == RK_PRED && want == RK_F32) return ToReg(ToReg(v, RK_U32), RK_F32);
        if (v.kind == RK_F32 && want == RK_PRED) {
            auto p = AllocP();
            Emit(cat("setp.ne.f32 ", p, ", ", v.reg, ", 0f00000000;"));
            return { p, RK_PRED };
        }
        return v;
    }

    string AddrOf(const string &base_rd, ValReg idx, int elem_bytes) {
        auto ir = ToReg(idx, RK_U32).reg;
        auto off = AllocRD();
        auto addr = AllocRD();
        if (elem_bytes == 1) Emit(cat("cvt.u64.u32 ", off, ", ", ir, ";"));
        else Emit(cat("mul.wide.u32 ", off, ", ", ir, ", ", elem_bytes, ";"));
        Emit(cat("add.u64 ", addr, ", ", base_rd, ", ", off, ";"));
        return addr;
    }

    bool ResolveMemAccess(Node *n, bool &is_shared, string &base_rd, TypeExpr *&elem_ty, Node *&idx_node, bool *is_const_out = nullptr) {
        is_shared = false; base_rd.clear(); elem_ty = nullptr; idx_node = nullptr;
        if (is_const_out) *is_const_out = false;
        // Case A: p[i].field (SoA element dot)
        string soa_col;
        if (auto d = Is<Dot>(n); d && d->IsField()) {
            if (auto ix = Is<Index>(d->obj)) {
                soa_col = string(d->name);
                n = ix;
            }
        }
        auto ix = Is<Index>(n);
        if (!ix) return false;
        idx_node = ix->idx;
        auto obj = ix->obj;
        // Case B: tile.data[i] or p.field[i] (SoA column dot has colidx >= 0)
        if (auto d = Is<Dot>(obj); d && (d->IsField() || d->colidx >= 0)) {
            auto id = Is<Ident>(d->obj);
            if (!id || !id->vdef) return false;
            if (auto sit = smem.find(id->vdef); sit != smem.end()) {
                is_shared = true;
                base_rd = AllocRD();
                Emit(cat("mov.u64 ", base_rd, ", ", sit->second.sym, ";"));
                elem_ty = sit->second.elem;
                return true;
            }
            if (auto pit = slices.find(id->vdef); pit != slices.end() && pit->second.is_soa) {
                for (size_t k = 0; k < pit->second.col_ptrs.size(); k++) {
                    if (pit->second.col_ptrs[k].first == d->name) {
                        base_rd = pit->second.col_ptrs[k].second;
                        elem_ty = pit->second.col_types[k];
                        if (is_const_out) *is_const_out = pit->second.is_const;
                        return true;
                    }
                }
            }
            return false;
        }
        auto id = Is<Ident>(obj);
        if (!id || !id->vdef) return false;
        auto pit = slices.find(id->vdef);
        if (pit == slices.end()) return false;
        if (pit->second.is_soa) {
            for (size_t k = 0; k < pit->second.col_ptrs.size(); k++) {
                if (pit->second.col_ptrs[k].first == soa_col) {
                    base_rd = pit->second.col_ptrs[k].second;
                    elem_ty = pit->second.col_types[k];
                    if (is_const_out) *is_const_out = pit->second.is_const;
                    return true;
                }
            }
            return false;
        }
        base_rd = pit->second.ptr_reg;
        elem_ty = pit->second.elem;
        if (is_const_out) *is_const_out = pit->second.is_const;
        return true;
    }

    bool TryEmitLenOf(Node *obj, ValReg &out_reg) {
        if (auto od = Is<Dot>(obj)) obj = od->obj;
        auto id = Is<Ident>(obj);
        if (!id || !id->vdef) return false;
        if (auto pit = slices.find(id->vdef); pit != slices.end()) {
            out_reg = { pit->second.len_reg, RK_U32 };
            return true;
        }
        if (auto sit = smem.find(id->vdef); sit != smem.end()) {
            auto r = AllocR();
            Emit(cat("mov.u32 ", r, ", ", (uint32_t)sit->second.count, ";"));
            out_reg = { r, RK_U32 };
            return true;
        }
        return false;
    }

    bool TryEmitMemLoad(Node *n, ValReg &out_reg) {
        bool sh = false, ro = false; string base; TypeExpr *ety = nullptr; Node *idxn = nullptr;
        if (!ResolveMemAccess(n, sh, base, ety, idxn, &ro)) return false;
        auto idx = EmitExpr(idxn);
        auto addr = AddrOf(base, idx, ElemBytes(ety));
        auto k = KindOf(ety);
        auto dst = AllocFor(k == RK_PRED ? RK_U32 : k);
        const char *sp_mod = sh ? "shared." : (ro ? "global.nc." : "global.");
        Emit(cat("ld.", sp_mod, PtxElemTy(ety), " ", dst, ", [", addr, "];"));
        out_reg = k == RK_PRED ? ToReg({ dst, RK_U32 }, RK_PRED) : ValReg { dst, k };
        return true;
    }

    // Emit masked shift count (`rhs & 31` or `rhs & 63`) matching Goose spec §3 and Z3 model.
    string MaskShift(const string &r, int mask = 31) {
        auto m = AllocR();
        Emit(cat("and.b32 ", m, ", ", r, ", ", mask, ";"));
        return m;
    }

    // Emit Euclidean signed modulo (`[0, |r|)`) matching Goose spec & Z3 `bvsmod`.
    string EmitEuclidMod(const string &lv, const string &rv, bool w64) {
        auto rem = w64 ? AllocRD() : AllocR();
        auto absr = w64 ? AllocRD() : AllocR();
        auto dst = w64 ? AllocRD() : AllocR();
        auto pneg = AllocP();
        const char *sty = w64 ? "s64" : "s32";
        const char *bty = w64 ? "b64" : "b32";
        Emit(cat("rem.", sty, " ", rem, ", ", lv, ", ", rv, ";"));
        Emit(cat("abs.", sty, " ", absr, ", ", rv, ";"));
        Emit(cat("setp.lt.", sty, " ", pneg, ", ", rem, ", 0;"));
        Emit(cat("mov.", bty, " ", dst, ", ", rem, ";"));
        Emit(cat("@", pneg, " add.", sty, " ", dst, ", ", rem, ", ", absr, ";"));
        return dst;
    }

    bool EmitCompoundAlu(TType op, RegKind k, const string &dst, const string &a, const string &b, Line ln) {
        if (k == RK_F32) {
            const char *ins = op == T_PLUSEQ ? "add.rn.f32" : op == T_MINUSEQ ? "sub.rn.f32" :
                              op == T_MULEQ ? "mul.rn.f32" :
                              op == T_DIVEQ ? (fast_math ? "div.approx.f32" : "div.rn.f32") : nullptr;
            if (!ins) { Fail(ln, "gpu_ptx: unsupported f32 compound assignment"); return false; }
            Emit(cat(ins, " ", dst, ", ", a, ", ", b, ";"));
            return true;
        }
        bool w64 = Is64(k);
        bool u = (k == RK_U32 || k == RK_U64);
        const char *ity = IntTy(k);
        const char *bty = w64 ? "b64" : "b32";
        switch (op) {
            case T_PLUSEQ: Emit(cat("add.", ity, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_MINUSEQ: Emit(cat("sub.", ity, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_MULEQ: Emit(cat("mul.lo.", ity, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_DIVEQ: Emit(cat("div.", ity, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_MODEQ:
                if (u) Emit(cat("rem.", ity, " ", dst, ", ", a, ", ", b, ";"));
                else {
                    auto em = EmitEuclidMod(a, b, w64);
                    Emit(cat("mov.", bty, " ", dst, ", ", em, ";"));
                }
                return true;
            case T_ANDEQ: Emit(cat("and.", bty, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_OREQ: Emit(cat("or.", bty, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_XOREQ: Emit(cat("xor.", bty, " ", dst, ", ", a, ", ", b, ";")); return true;
            case T_SHLEQ: {
                auto b32 = w64 ? ToReg({ b, k }, RK_U32).reg : b;
                auto s = MaskShift(b32, w64 ? 63 : 31);
                Emit(cat("shl.", bty, " ", dst, ", ", a, ", ", s, ";"));
                return true;
            }
            case T_SHREQ: {
                auto b32 = w64 ? ToReg({ b, k }, RK_U32).reg : b;
                auto s = MaskShift(b32, w64 ? 63 : 31);
                Emit(cat("shr.", ity, " ", dst, ", ", a, ", ", s, ";"));
                return true;
            }
            default: Fail(ln, "gpu_ptx: unsupported compound assignment"); return false;
        }
    }

    void EmitRetScope(SFunction *sf, Block *b, bool has_val, RegKind rk, const string &dst_reg, const char *pfx) {
        auto end_lbl = NewLbl(pfx);
        ret_stack.push_back({ sf, end_lbl, has_val ? dst_reg : string(), rk, has_val });
        auto tv = EmitBlock(b, has_val);
        if (has_val && b && b->tail && b->tail->exprtype && b->tail->exprtype->kind != TY_VOID &&
            !Is<Return>(b->tail) && !Is<Break>(b->tail) && !Is<Continue>(b->tail)) {
            auto ctv = ToReg(tv, rk);
            Emit(cat("mov.", MovTy(rk), " ", dst_reg, ", ", ctv.reg, ";"));
        }
        ret_stack.pop_back();
        Emit(cat(end_lbl, ":"));
    }

    string EmitSelp(const string &pred, const string &tv, const string &fv, RegKind rk) {
        auto dst = AllocFor(rk);
        if (rk == RK_PRED) {
            auto np = AllocP(), t1 = AllocP(), t2 = AllocP();
            Emit(cat("not.pred ", np, ", ", pred, ";"));
            Emit(cat("and.pred ", t1, ", ", pred, ", ", tv, ";"));
            Emit(cat("and.pred ", t2, ", ", np, ", ", fv, ";"));
            Emit(cat("or.pred ", dst, ", ", t1, ", ", t2, ";"));
        } else {
            const char *sty = rk == RK_F32 ? "f32" : Is64(rk) ? "b64" : "b32";
            Emit(cat("selp.", sty, " ", dst, ", ", tv, ", ", fv, ", ", pred, ";"));
        }
        return dst;
    }

    // Volta+ (sm_70+ ITS) compliant active-lane membermask & shuffle clamp for warp ops.
    // Multiples of 32 emit zero extra instructions (`0xffffffff`, `31`).
    void EmitWarpMaskClamp(string &mask_op, string &clamp_op) {
        int64_t bt = (int64_t)cur_bx * cur_by * cur_bz;
        int64_t rem = bt % 32;
        if (rem == 0) {
            mask_op = "0xffffffff";
            clamp_op = "31";
            return;
        }
        uint32_t tmask = (1u << (unsigned)rem) - 1u;
        uint32_t tclamp = (uint32_t)(rem - 1);
        if (bt < 32) {
            mask_op = cat(tmask);
            clamp_op = cat(tclamp);
            return;
        }
        auto ltid = AllocR();
        if (cur_by == 1 && cur_bz == 1) {
            Emit(cat("mov.u32 ", ltid, ", %tid.x;"));
        } else {
            auto tx = AllocR(), ty = AllocR(), tz = AllocR(), tmp = AllocR();
            Emit(cat("mov.u32 ", tx, ", %tid.x;"));
            Emit(cat("mov.u32 ", ty, ", %tid.y;"));
            if (cur_bz == 1) {
                Emit(cat("mad.lo.u32 ", ltid, ", ", ty, ", ", cur_bx, ", ", tx, ";"));
            } else {
                Emit(cat("mov.u32 ", tz, ", %tid.z;"));
                Emit(cat("mad.lo.u32 ", tmp, ", ", tz, ", ", cur_by, ", ", ty, ";"));
                Emit(cat("mad.lo.u32 ", ltid, ", ", tmp, ", ", cur_bx, ", ", tx, ";"));
            }
        }
        auto pt = AllocP();
        auto rm = AllocR(), rc = AllocR();
        Emit(cat("setp.ge.u32 ", pt, ", ", ltid, ", ", bt - rem, ";"));
        Emit(cat("selp.b32 ", rm, ", ", tmask, ", 0xffffffff, ", pt, ";"));
        Emit(cat("selp.u32 ", rc, ", ", tclamp, ", 31, ", pt, ";"));
        mask_op = rm;
        clamp_op = rc;
    }

    ValReg EmitExpr(Node *n) {
        if (!n || bad) return { "%r0", RK_U32 };
        if (auto il = Is<IntLit>(n)) {
            auto k = KindOf(il->exprtype);
            if (Is64(k)) {
                auto rd = AllocRD();
                if (k == RK_S64 && !il->uns) Emit(cat("mov.s64 ", rd, ", ", (int64_t)il->val, ";"));
                else Emit(cat("mov.u64 ", rd, ", ", (uint64_t)il->val, ";"));
                return { rd, k };
            }
            bool bad_rng = il->uns || (k == RK_S32 ? (il->val < INT32_MIN || il->val > INT32_MAX)
                                                   : (il->val < 0 || il->val > (int64_t)UINT32_MAX));
            if (bad_rng) {
                Fail(il->line, "gpu_ptx: integer literal exceeds 32-bit GPU scalar range");
                return { "%r0", RK_U32 };
            }
            auto r = AllocR();
            if (k == RK_S32) Emit(cat("mov.s32 ", r, ", ", (int32_t)il->val, ";"));
            else Emit(cat("mov.u32 ", r, ", ", (uint32_t)il->val, ";"));
            return { r, k };
        }
        if (auto fl = Is<FltLit>(n)) {
            auto f = AllocF();
            Emit(cat("mov.f32 ", f, ", ", HexF32(fl->val), ";"));
            return { f, RK_F32 };
        }
        if (auto bl = Is<BoolLit>(n)) {
            auto p = AllocP();
            Emit(cat("setp.ne.u32 ", p, ", ", bl->val ? 1 : 0, ", 0;"));
            return { p, RK_PRED };
        }
        if (auto id = Is<Ident>(n)) {
            if (id->vdef) {
                if (auto it = vregs.find(id->vdef); it != vregs.end()) return it->second;
                if (id->vdef->isglobal && id->vdef->constknown) {
                    if (IsF64(id->vdef->type)) {
                        Fail(n->line, cat("gpu_ptx: f64 constant global `", id->name, "` is not supported in GPU kernels"));
                        return { "%r0", RK_U32 };
                    }
                    auto k = KindOf(id->vdef->type);
                    if (k == RK_F32) {
                        auto f = AllocF();
                        Emit(cat("mov.f32 ", f, ", ", HexF32(id->vdef->constfval), ";"));
                        return { f, RK_F32 };
                    }
                    if (Is64(k)) {
                        auto rd = AllocRD();
                        if (k == RK_S64 && !id->vdef->constuns) Emit(cat("mov.s64 ", rd, ", ", (int64_t)id->vdef->constval, ";"));
                        else Emit(cat("mov.u64 ", rd, ", ", (uint64_t)id->vdef->constval, ";"));
                        return { rd, k };
                    }
                    bool bad_g = id->vdef->constuns ||
                                 (k == RK_S32 ? (id->vdef->constval < INT32_MIN || id->vdef->constval > INT32_MAX)
                                              : (id->vdef->constval < 0 || id->vdef->constval > (int64_t)UINT32_MAX));
                    if (bad_g) {
                        Fail(n->line, cat("gpu_ptx: constant global `", id->name, "` exceeds 32-bit range"));
                        return { "%r0", RK_U32 };
                    }
                    auto r = AllocR();
                    if (k == RK_S32) Emit(cat("mov.s32 ", r, ", ", (int32_t)id->vdef->constval, ";"));
                    else Emit(cat("mov.u32 ", r, ", ", (uint32_t)id->vdef->constval, ";"));
                    return { r, k };
                }
            }
            Fail(n->line, cat("gpu_ptx: unsupported identifier `", id->name, "`"));
            return { "%r0", RK_U32 };
        }
        if (auto ca = Is<AsCast>(n)) {
            auto ct = ca->totype ? ca->totype : ca->exprtype;
            if (!ca->implicit && IsF64(ct)) {
                Fail(ca->line, "gpu_ptx: explicit f64 casts are not supported in GPU kernels");
                return { "%r0", RK_U32 };
            }
            auto v = ToReg(EmitExpr(ca->child), KindOf(ct));
            if (ct && ct->kind == TY_INT) {
                auto is = ct->intstorage;
                if (is == IS_U8 || is == IS_U16) {
                    auto dst = AllocR();
                    Emit(cat("and.b32 ", dst, ", ", v.reg, ", ", is == IS_U8 ? 0xFF : 0xFFFF, ";"));
                    return { dst, RK_U32 };
                }
                if (is == IS_I8 || is == IS_I16) {
                    auto dst = AllocR();
                    Emit(cat("cvt.s32.", is == IS_I8 ? "s8 " : "s16 ", dst, ", ", v.reg, ";"));
                    return { dst, RK_S32 };
                }
            }
            return v;
        }
        if (auto ib = Is<InlineBlock>(n)) {
            bool has_val = ib->exprtype && ib->exprtype->kind != TY_VOID;
            auto rk = has_val ? KindOf(ib->exprtype) : RK_U32;
            auto rreg = has_val ? AllocFor(rk) : string("%r0");
            EmitRetScope(ib->sf, ib->body, has_val, rk, rreg, "IB_END");
            return { rreg, rk };
        }
        if (auto b = Is<Block>(n)) {
            return EmitBlock(b, b->exprtype && b->exprtype->kind != TY_VOID);
        }
        if (auto d = Is<Dot>(n)) {
            if (d->variantconst && d->einst) {
                auto vi = d->einst->en->VariantIndex(d->variantconst);
                auto r = AllocR();
                Emit(cat("mov.u32 ", r, ", ", vi, ";"));
                return { r, RK_U32 };
            }
            ValReg res;
            if (d->name == "len" && TryEmitLenOf(d->obj, res)) return res;
            if (TryEmitMemLoad(n, res)) return res;
            Fail(n->line, cat("gpu_ptx: unsupported field access `.", d->name, "`"));
            return { "%r0", RK_U32 };
        }
        if (auto ix = Is<Index>(n)) {
            ValReg res;
            if (TryEmitMemLoad(ix, res)) return res;
            Fail(n->line, "gpu_ptx: unsupported index target");
            return { "%r0", RK_U32 };
        }
        if (auto u = Is<Unary>(n)) {
            auto v = EmitExpr(u->child);
            if (u->op == T_MINUS) {
                auto dst = AllocFor(v.kind);
                const char *nt = v.kind == RK_F32 ? "f32 " : Is64(v.kind) ? "s64 " : "s32 ";
                Emit(cat("neg.", nt, dst, ", ", v.reg, ";"));
                return { dst, v.kind };
            }
            if (u->op == T_NOT) {
                auto p = ToReg(v, RK_PRED);
                auto dst = AllocP();
                Emit(cat("not.pred ", dst, ", ", p.reg, ";"));
                return { dst, RK_PRED };
            }
            if (u->op == T_BITNOT) {
                auto dst = AllocFor(v.kind);
                Emit(cat("not.", Is64(v.kind) ? "b64 " : "b32 ", dst, ", ", v.reg, ";"));
                return { dst, v.kind };
            }
            Fail(n->line, "gpu_ptx: unsupported unary operator");
            return { "%r0", RK_U32 };
        }
        if (auto b = Is<Binary>(n)) {
            if (b->op == T_ANDAND || b->op == T_OROR) {
                auto p1 = ToReg(EmitExpr(b->left), RK_PRED);
                auto dst = AllocP();
                auto l_end = NewLbl("SC_END");
                Emit(cat("mov.pred ", dst, ", ", p1.reg, ";"));
                Emit(cat(b->op == T_ANDAND ? "@!" : "@", p1.reg, " ", BraOp(b->left), l_end, ";"));
                auto p2 = ToReg(EmitExpr(b->right), RK_PRED);
                Emit(cat("mov.pred ", dst, ", ", p2.reg, ";"));
                Emit(cat(l_end, ":"));
                return { dst, RK_PRED };
            }
            auto lv = EmitExpr(b->left);
            auto rv = EmitExpr(b->right);
            if (b->op == T_SHL || b->op == T_SHR) {
                bool w64 = Is64(lv.kind);
                auto cnt = MaskShift(ToReg(rv, RK_U32).reg, w64 ? 63 : 31);
                auto dst = AllocFor(lv.kind);
                if (b->op == T_SHL) Emit(cat("shl.", w64 ? "b64 " : "b32 ", dst, ", ", lv.reg, ", ", cnt, ";"));
                else Emit(cat("shr.", IntTy(lv.kind), " ", dst, ", ", lv.reg, ", ", cnt, ";"));
                return { dst, lv.kind };
            }
            bool is_f = lv.kind == RK_F32 || rv.kind == RK_F32 || IsFloat32(b->exprtype);
            bool is_cmp = (b->op == T_EQ || b->op == T_NEQ || b->op == T_LT || b->op == T_LTEQ || b->op == T_GT || b->op == T_GTEQ);
            bool is_w64 = !is_f && (Is64(lv.kind) || Is64(rv.kind) ||
                                    (!is_cmp && b->exprtype && b->exprtype->kind == TY_INT && Is64(KindOf(b->exprtype))));
            bool is_u = false;
            if (!is_f) {
                bool lu = (lv.kind == RK_U32 || lv.kind == RK_U64);
                bool ru = (rv.kind == RK_U32 || rv.kind == RK_U64);
                if (is_cmp) is_u = (lu && ru);
                else if (b->exprtype && b->exprtype->kind == TY_INT) is_u = !IsSigned(KindOf(b->exprtype));
                else is_u = (lu && ru);
            }
            RegKind opk = is_f ? RK_F32 : (is_w64 ? (is_u ? RK_U64 : RK_S64) : (is_u ? RK_U32 : RK_S32));
            if (is_w64 && !is_f) {
                bool can_narrow = false;
                if (is_cmp || b->op == T_BITAND || b->op == T_BITOR || b->op == T_XOR) {
                    can_narrow = ExprFits32(b->left, is_u, false) && ExprFits32(b->right, is_u, false);
                } else if (b->op == T_PLUS || (!is_u && b->op == T_MINUS)) {
                    can_narrow = ExprFits32(b->left, is_u, true) && ExprFits32(b->right, is_u, true);
                }
                if (can_narrow) {
                    opk = is_u ? RK_U32 : RK_S32;
                    is_w64 = false;
                    fits32_narrowed++;
                }
            }
            if (is_cmp) {
                if (lv.kind == RK_PRED && rv.kind == RK_PRED && (b->op == T_EQ || b->op == T_NEQ)) {
                    auto dst = AllocP();
                    Emit(cat("xor.pred ", dst, ", ", lv.reg, ", ", rv.reg, ";"));
                    if (b->op == T_EQ) {
                        auto d2 = AllocP();
                        Emit(cat("not.pred ", d2, ", ", dst, ";"));
                        return { d2, RK_PRED };
                    }
                    return { dst, RK_PRED };
                }
                lv = ToReg(lv, opk);
                rv = ToReg(rv, opk);
                const char *cmp = b->op == T_EQ ? "eq" : b->op == T_NEQ ? "ne" :
                                  b->op == T_LT ? "lt" : b->op == T_LTEQ ? "le" :
                                  b->op == T_GT ? "gt" : "ge";
                const char *ty = is_f ? "f32" : IntTy(opk);
                auto dst = AllocP();
                Emit(cat("setp.", cmp, ".", ty, " ", dst, ", ", lv.reg, ", ", rv.reg, ";"));
                return { dst, RK_PRED };
            }
            lv = ToReg(lv, opk);
            rv = ToReg(rv, opk);
            auto dst = AllocFor(opk);
            if (is_f) {
                const char *op = b->op == T_PLUS ? "add.rn.f32" : b->op == T_MINUS ? "sub.rn.f32" :
                                 b->op == T_MUL ? "mul.rn.f32" :
                                 b->op == T_DIV ? (fast_math ? "div.approx.f32" : "div.rn.f32") : nullptr;
                if (!op) { Fail(n->line, "gpu_ptx: unsupported f32 binary op"); return { dst, RK_F32 }; }
                Emit(cat(op, " ", dst, ", ", lv.reg, ", ", rv.reg, ";"));
                return { dst, RK_F32 };
            }
            const char *ity = IntTy(opk);
            const char *bty = is_w64 ? "b64" : "b32";
            switch (b->op) {
                case T_PLUS: Emit(cat("add.", ity, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                case T_MINUS: Emit(cat("sub.", ity, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                case T_MUL: Emit(cat("mul.lo.", ity, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                case T_DIV: Emit(cat("div.", ity, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                case T_MOD:
                    if (is_u) Emit(cat("rem.", ity, " ", dst, ", ", lv.reg, ", ", rv.reg, ";"));
                    else return { EmitEuclidMod(lv.reg, rv.reg, is_w64), is_w64 ? RK_S64 : RK_S32 };
                    break;
                case T_BITAND: Emit(cat("and.", bty, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                case T_BITOR: Emit(cat("or.", bty, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                case T_XOR: Emit(cat("xor.", bty, " ", dst, ", ", lv.reg, ", ", rv.reg, ";")); break;
                default: Fail(n->line, "gpu_ptx: unsupported integer binary op"); break;
            }
            return { dst, opk };
        }
        if (auto eb = Is<EarlyBlock>(n)) {
            bool has_val = eb->exprtype && eb->exprtype->kind != TY_VOID;
            ValReg res { "%r0", RK_U32 };
            if (has_val) {
                res.kind = KindOf(eb->exprtype);
                res.reg = AllocFor(res.kind);
            }
            auto l_end = NewLbl("EB_END");
            scopes.push_back({ false, eb->pm_block, "", l_end, res, has_val });
            auto tv = EmitBlock(eb->body, has_val);
            if (has_val && eb->body && eb->body->tail && eb->body->tail->exprtype &&
                eb->body->tail->exprtype->kind != TY_VOID && !Is<Break>(eb->body->tail) &&
                !Is<Return>(eb->body->tail) && !Is<Continue>(eb->body->tail)) {
                auto ctv = ToReg(tv, res.kind);
                Emit(cat("mov.", MovTy(res.kind), " ", res.reg, ", ", ctv.reg, ";"));
            }
            Emit(cat(l_end, ":"));
            scopes.pop_back();
            return res;
        }
        if (auto me = Is<MatchExpr>(n)) {
            if (me->lowered) return EmitExpr(me->lowered);
            bool has_val = me->exprtype && me->exprtype->kind != TY_VOID;
            ValReg sv = EmitExpr(me->scrutinee);
            auto st = me->scrutinee->exprtype;
            SEnum *sen = (st && st->kind == TY_ENUM && st->enu) ? st->enu->en : nullptr;

            // Strict trap-free scalar check for zero-divergence speculative `setp`/`selp` lowering.
            function<bool(Node *)> is_pure_scalar = [&](Node *x) -> bool {
                if (!x) return true;
                if (Is<Assign>(x) || Is<IncDec>(x) || Is<While>(x) || Is<LoopExpr>(x) || Is<ForLoop>(x) ||
                    Is<Break>(x) || Is<Continue>(x) || Is<Return>(x) || Is<EarlyBlock>(x) ||
                    Is<VarDecl>(x) || Is<Index>(x) || Is<IfExpr>(x) || Is<InlineBlock>(x))
                    return false;
                if (auto bin = Is<Binary>(x); bin && (bin->op == T_DIV || bin->op == T_MOD)) {
                    if (bin->exprtype && bin->exprtype->kind == TY_INT) {
                        auto il = Is<IntLit>(bin->right);
                        if (!il || il->val == 0) return false;
                    }
                }
                if (auto sub_m = Is<MatchExpr>(x); sub_m && sub_m->lowered) return false;
                if (auto c = Is<Call>(x)) {
                    if (IsGpuCall(c, "workgroup_barrier") || IsGpuCall(c, "warp_ballot") ||
                        IsGpuCall(c, "warp_all") || IsGpuCall(c, "warp_any") ||
                        IsGpuCall(c, "warp_shfl_xor") || IsGpuCall(c, "warp_alloc_u32") ||
                        (c->spec && Ast::IsGpuAtomic(c->spec->sf)))
                        return false;
                    if (c->spec && c->spec->body) return false;
                }
                if (auto b = Is<Block>(x)) {
                    if (!b->stmts.empty()) return false;
                    return is_pure_scalar(b->tail);
                }
                bool ok = true;
                RunChildren(x, [&](Node *ch) { if (ok && !is_pure_scalar(ch)) ok = false; });
                return ok;
            };

            auto emit_const_of = [&](int64_t val, RegKind k) -> string {
                auto r = AllocFor(k);
                if (Is64(k)) {
                    if (k == RK_S64) Emit(cat("mov.s64 ", r, ", ", val, ";"));
                    else Emit(cat("mov.u64 ", r, ", ", (uint64_t)val, ";"));
                } else {
                    if (k == RK_S32) Emit(cat("mov.s32 ", r, ", ", (int32_t)val, ";"));
                    else Emit(cat("mov.u32 ", r, ", ", (uint32_t)val, ";"));
                }
                return r;
            };

            auto emit_pat_pred = [&](const MatchArm &arm) -> string {
                string p;
                auto or_pred = [&](const string &q) {
                    if (p.empty()) { p = q; return; }
                    auto comb = AllocP();
                    Emit(cat("or.pred ", comb, ", ", p, ", ", q, ";"));
                    p = comb;
                };
                if (arm.pat.kind == P_WILDCARD) {
                    auto t = AllocP();
                    Emit(cat("setp.ne.u32 ", t, ", 1, 0;"));
                    return t;
                }
                if (!arm.variants.empty() && sen) {
                    auto sv32 = ToReg(sv, RK_U32);
                    for (auto v : arm.variants) {
                        auto vi = sen->VariantIndex(v);
                        auto q = AllocP();
                        Emit(cat("setp.eq.u32 ", q, ", ", sv32.reg, ", ", vi, ";"));
                        or_pred(q);
                    }
                    return p;
                }
                if (!arm.ranges.empty()) {
                    RegKind cmpk = sv.kind == RK_PRED ? RK_U32 : sv.kind;
                    auto svc = ToReg(sv, cmpk);
                    const char *ity = IntTy(cmpk);
                    for (auto &rng : arm.ranges) {
                        if (rng.lo == rng.hi) {
                            auto c = emit_const_of(rng.lo, cmpk);
                            auto q = AllocP();
                            Emit(cat("setp.eq.", ity, " ", q, ", ", svc.reg, ", ", c, ";"));
                            or_pred(q);
                        } else {
                            auto clo = emit_const_of(rng.lo, cmpk);
                            auto chi = emit_const_of(rng.hi, cmpk);
                            auto q1 = AllocP(), q2 = AllocP(), q = AllocP();
                            Emit(cat("setp.ge.", ity, " ", q1, ", ", svc.reg, ", ", clo, ";"));
                            Emit(cat("setp.le.", ity, " ", q2, ", ", svc.reg, ", ", chi, ";"));
                            Emit(cat("and.pred ", q, ", ", q1, ", ", q2, ";"));
                            or_pred(q);
                        }
                    }
                    return p;
                }
                Fail(me->line, "gpu_ptx: unsupported match pattern");
                auto f = AllocP();
                Emit(cat("setp.ne.u32 ", f, ", 0, 0;"));
                return f;
            };

            bool can_branchless = has_val && !me->arms.empty();
            if (can_branchless) {
                for (auto &arm : me->arms) {
                    if (!is_pure_scalar(arm.guard) || !is_pure_scalar(arm.body)) {
                        can_branchless = false;
                        break;
                    }
                }
            }

            if (can_branchless) {
                RegKind rk = KindOf(me->exprtype);
                ValReg acc { AllocFor(rk), rk };
                size_t start_rev = me->arms.size();
                if (me->arms.back().pat.kind == P_WILDCARD && !me->arms.back().guard) {
                    auto dv = ToReg(EmitExpr(me->arms.back().body), rk);
                    Emit(cat("mov.", MovTy(rk), " ", acc.reg, ", ", dv.reg, ";"));
                    start_rev = me->arms.size() - 1;
                } else {
                    if (rk == RK_F32) Emit(cat("mov.f32 ", acc.reg, ", 0f00000000;"));
                    else if (rk == RK_PRED) Emit(cat("setp.ne.u32 ", acc.reg, ", 0, 0;"));
                    else if (Is64(rk)) Emit(cat("mov.u64 ", acc.reg, ", 0;"));
                    else Emit(cat("mov.u32 ", acc.reg, ", 0;"));
                }
                for (size_t ri = start_rev; ri > 0; ri--) {
                    auto &arm = me->arms[ri - 1];
                    auto pm = emit_pat_pred(arm);
                    if (arm.guard) {
                        auto gp = ToReg(EmitExpr(arm.guard), RK_PRED);
                        auto comb = AllocP();
                        Emit(cat("and.pred ", comb, ", ", pm, ", ", gp.reg, ";"));
                        pm = comb;
                    }
                    auto av = ToReg(EmitExpr(arm.body), rk);
                    acc.reg = EmitSelp(pm, av.reg, acc.reg, rk);
                }
                return acc;
            }

            // Structured branch fallback: short-circuit pattern check BEFORE evaluating `arm.guard`.
            ValReg res { "%r0", RK_U32 };
            if (has_val) {
                res.kind = KindOf(me->exprtype);
                res.reg = AllocFor(res.kind);
            }
            auto l_end = NewLbl("M_END");
            for (size_t i = 0; i < me->arms.size(); i++) {
                auto &arm = me->arms[i];
                auto l_next = NewLbl("M_ARM");
                if (arm.pat.kind != P_WILDCARD) {
                    auto pm = emit_pat_pred(arm);
                    Emit(cat("@!", pm, " bra ", l_next, ";"));
                }
                if (arm.guard) {
                    auto gp = ToReg(EmitExpr(arm.guard), RK_PRED);
                    Emit(cat("@!", gp.reg, " bra ", l_next, ";"));
                }
                Node *tail_node = arm.body;
                if (auto ab = Is<Block>(arm.body)) tail_node = ab->tail;
                bool diverges = Is<Return>(tail_node) || Is<Break>(tail_node) || Is<Continue>(tail_node);
                ValReg av;
                if (auto ab = Is<Block>(arm.body)) av = EmitBlock(ab, has_val && !diverges);
                else if (has_val && !diverges) av = EmitExpr(arm.body);
                else EmitStmt(arm.body);
                if (has_val && !diverges) {
                    av = ToReg(av, res.kind);
                    Emit(cat("mov.", MovTy(res.kind), " ", res.reg, ", ", av.reg, ";"));
                }
                Emit(cat("bra ", l_end, ";"));
                Emit(cat(l_next, ":"));
            }
            Emit(cat(l_end, ":"));
            return res;
        }
        if (auto ie = Is<IfExpr>(n)) {
            if (ie->lowered) return EmitExpr(ie->lowered);
            auto cond = ToReg(EmitExpr(ie->cond), RK_PRED);
            bool has_val = ie->exprtype && ie->exprtype->kind != TY_VOID;
            // CP-192b (E2): PureArms speculative if-conversion (LIGHTCOST = 24) -> branchless `selp`.
            if (has_val && ie->elseb && !IsUniformExpr(ie->cond)) {
                int cost = 0;
                if (IsPureLightExpr(ie->thenb, cost) && IsPureLightExpr(ie->elseb, cost) && cost <= 24) {
                    RegKind rk = KindOf(ie->exprtype);
                    auto tv = ToReg(EmitExpr(ie->thenb), rk);
                    auto ev = ToReg(EmitExpr(ie->elseb), rk);
                    selp_if_emitted++;
                    return { EmitSelp(cond.reg, tv.reg, ev.reg, rk), rk };
                }
            }
            // Also if-convert single local-reg pure-light assignment: `if cond { x = a; } [else { x = b; }]`.
            if (!has_val && !IsUniformExpr(ie->cond)) {
                auto single_reg_assign = [&](Node *arm, VarDef *&vout, Node *&rhs_out) -> bool {
                    Node *s = arm;
                    if (auto bl = Is<Block>(arm)) {
                        if (bl->stmts.size() == 1 && !bl->tail) s = bl->stmts[0];
                        else if (bl->stmts.empty() && bl->tail) s = bl->tail;
                        else return false;
                    }
                    auto a = Is<Assign>(s);
                    if (!a || a->op != T_ASSIGN) return false;
                    auto id = Is<Ident>(a->lval);
                    if (!id || !id->vdef || !vregs.count(id->vdef)) return false;
                    vout = id->vdef;
                    rhs_out = a->rhs;
                    return true;
                };
                VarDef *tvd = nullptr, *evd = nullptr;
                Node *trhs = nullptr, *erhs = nullptr;
                if (single_reg_assign(ie->thenb, tvd, trhs)) {
                    int cost = 0;
                    if (!ie->elseb && IsPureLightExpr(trhs, cost) && cost <= 24) {
                        auto dst = vregs[tvd];
                        auto tv = ToReg(EmitExpr(trhs), dst.kind);
                        auto sel = EmitSelp(cond.reg, tv.reg, dst.reg, dst.kind);
                        Emit(cat("mov.", MovTy(dst.kind), " ", dst.reg, ", ", sel, ";"));
                        selp_if_emitted++;
                        return { "%r0", RK_U32 };
                    }
                    if (ie->elseb && single_reg_assign(ie->elseb, evd, erhs) && tvd == evd &&
                        IsPureLightExpr(trhs, cost) && IsPureLightExpr(erhs, cost) && cost <= 24) {
                        auto dst = vregs[tvd];
                        auto tv = ToReg(EmitExpr(trhs), dst.kind);
                        auto ev = ToReg(EmitExpr(erhs), dst.kind);
                        auto sel = EmitSelp(cond.reg, tv.reg, ev.reg, dst.kind);
                        Emit(cat("mov.", MovTy(dst.kind), " ", dst.reg, ", ", sel, ";"));
                        selp_if_emitted++;
                        return { "%r0", RK_U32 };
                    }
                }
            }
            ValReg res { "%r0", RK_U32 };
            if (has_val) {
                res.kind = KindOf(ie->exprtype);
                res.reg = AllocFor(res.kind);
            }
            auto l_else = NewLbl("ELSE");
            auto l_end = NewLbl("ENDIF");
            const char *bop = BraOp(ie->cond);
            Emit(cat("@!", cond.reg, " ", bop, ie->elseb ? l_else : l_end, ";"));
            auto tv = EmitBlock(ie->thenb, has_val);
            if (has_val) {
                tv = ToReg(tv, res.kind);
                Emit(cat("mov.", MovTy(res.kind), " ", res.reg, ", ", tv.reg, ";"));
            }
            if (ie->elseb) {
                Emit(cat(bop, l_end, ";"));
                Emit(cat(l_else, ":"));
                ValReg ev;
                if (auto eb = Is<Block>(ie->elseb)) ev = EmitBlock(eb, has_val);
                else if (has_val) ev = EmitExpr(ie->elseb);
                else EmitStmt(ie->elseb);
                if (has_val) {
                    ev = ToReg(ev, res.kind);
                    Emit(cat("mov.", MovTy(res.kind), " ", res.reg, ", ", ev.reg, ";"));
                }
            }
            Emit(cat(l_end, ":"));
            return res;
        }
        if (auto c = Is<Call>(n)) {
            if (IsGpuCall(c, "gid_x")) {
                auto a = AllocR(), b = AllocR(), t = AllocR(), r = AllocR();
                Emit(cat("mov.u32 ", a, ", %ctaid.x;"));
                Emit(cat("mov.u32 ", b, ", %ntid.x;"));
                Emit(cat("mov.u32 ", t, ", %tid.x;"));
                Emit(cat("mad.lo.u32 ", r, ", ", a, ", ", b, ", ", t, ";"));
                return { r, RK_U32 };
            }
            if (IsGpuCall(c, "gid_y")) {
                auto a = AllocR(), b = AllocR(), t = AllocR(), r = AllocR();
                Emit(cat("mov.u32 ", a, ", %ctaid.y;"));
                Emit(cat("mov.u32 ", b, ", %ntid.y;"));
                Emit(cat("mov.u32 ", t, ", %tid.y;"));
                Emit(cat("mad.lo.u32 ", r, ", ", a, ", ", b, ", ", t, ";"));
                return { r, RK_U32 };
            }
            if (IsGpuCall(c, "tid_x")) { auto r = AllocR(); Emit(cat("mov.u32 ", r, ", %tid.x;")); return { r, RK_U32 }; }
            if (IsGpuCall(c, "tid_y")) { auto r = AllocR(); Emit(cat("mov.u32 ", r, ", %tid.y;")); return { r, RK_U32 }; }
            if (IsGpuCall(c, "bid_x")) { auto r = AllocR(); Emit(cat("mov.u32 ", r, ", %ctaid.x;")); return { r, RK_U32 }; }
            if (IsGpuCall(c, "bid_y")) { auto r = AllocR(); Emit(cat("mov.u32 ", r, ", %ctaid.y;")); return { r, RK_U32 }; }
            if (IsGpuCall(c, "bdim_x")) { auto r = AllocR(); Emit(cat("mov.u32 ", r, ", %ntid.x;")); return { r, RK_U32 }; }
            if (IsGpuCall(c, "bdim_y")) { auto r = AllocR(); Emit(cat("mov.u32 ", r, ", %ntid.y;")); return { r, RK_U32 }; }
            if (IsGpuCall(c, "workgroup_barrier")) { Emit("bar.sync 0;"); return { "%r0", RK_U32 }; }
            if (IsGpuCall(c, "warp_lane")) {
                auto r = AllocR();
                Emit(cat("mov.u32 ", r, ", %laneid;"));
                return { r, RK_U32 };
            }
            if (IsGpuCall(c, "warp_ballot") && c->args.size() == 1) {
                auto pv = ToReg(EmitExpr(c->args[0]), RK_PRED);
                string wmask, wclamp;
                EmitWarpMaskClamp(wmask, wclamp);
                auto dst = AllocR();
                Emit(cat("vote.sync.ballot.b32 ", dst, ", ", pv.reg, ", ", wmask, ";"));
                return { dst, RK_U32 };
            }
            if (IsGpuCall(c, "warp_all") && c->args.size() == 1) {
                auto pv = ToReg(EmitExpr(c->args[0]), RK_PRED);
                string wmask, wclamp;
                EmitWarpMaskClamp(wmask, wclamp);
                auto dst = AllocP();
                Emit(cat("vote.sync.all.pred ", dst, ", ", pv.reg, ", ", wmask, ";"));
                return { dst, RK_PRED };
            }
            if (IsGpuCall(c, "warp_any") && c->args.size() == 1) {
                auto pv = ToReg(EmitExpr(c->args[0]), RK_PRED);
                string wmask, wclamp;
                EmitWarpMaskClamp(wmask, wclamp);
                auto dst = AllocP();
                Emit(cat("vote.sync.any.pred ", dst, ", ", pv.reg, ", ", wmask, ";"));
                return { dst, RK_PRED };
            }
            if (IsGpuCall(c, "warp_shfl_xor") && c->args.size() == 2) {
                auto vv = ToReg(EmitExpr(c->args[0]), RK_U32);
                auto mv = ToReg(EmitExpr(c->args[1]), RK_U32);
                string wmask, wclamp;
                EmitWarpMaskClamp(wmask, wclamp);
                auto dst = AllocR();
                Emit(cat("shfl.sync.bfly.b32 ", dst, ", ", vv.reg, ", ", mv.reg, ", ", wclamp, ", ", wmask, ";"));
                return { dst, RK_U32 };
            }
            if (IsGpuCall(c, "popcount_u32") && c->args.size() == 1) {
                auto vv = ToReg(EmitExpr(c->args[0]), RK_U32);
                auto dst = AllocR();
                Emit(cat("popc.b32 ", dst, ", ", vv.reg, ";"));
                return { dst, RK_U32 };
            }
            auto resolve_atomic_addr = [&](int eb) -> string {
                auto bid = Is<Ident>(c->args[0]);
                if (!bid || !bid->vdef || !slices.count(bid->vdef) || slices[bid->vdef].is_soa) {
                    Fail(c->line, "gpu_ptx: atomic target must be a flat slice parameter");
                    return "%rd0";
                }
                return AddrOf(slices[bid->vdef].ptr_reg, EmitExpr(c->args[1]), eb);
            };
            if (IsGpuCall(c, "warp_alloc_u32") && c->args.size() == 3) {
                auto addr = resolve_atomic_addr(4);
                auto pa = ToReg(EmitExpr(c->args[2]), RK_PRED);
                string wmask, wclamp;
                EmitWarpMaskClamp(wmask, wclamp);
                auto mask = AllocR(), cnt = AllocR(), lt = AllocR(), lo = AllocR(), rank = AllocR();
                auto base = AllocR(), rev = AllocR(), ldr = AllocR(), bcast = AllocR(), slot = AllocR(), out = AllocR();
                auto pr0 = AllocP(), pldr = AllocP();
                auto l_join = NewLbl("WARP_ALLOC");
                Emit(cat("vote.sync.ballot.b32 ", mask, ", ", pa.reg, ", ", wmask, ";"));
                Emit(cat("popc.b32 ", cnt, ", ", mask, ";"));
                Emit(cat("mov.u32 ", lt, ", %lanemask_lt;"));
                Emit(cat("and.b32 ", lo, ", ", mask, ", ", lt, ";"));
                Emit(cat("popc.b32 ", rank, ", ", lo, ";"));
                Emit(cat("setp.eq.u32 ", pr0, ", ", rank, ", 0;"));
                Emit(cat("and.pred ", pldr, ", ", pa.reg, ", ", pr0, ";"));
                Emit(cat("mov.u32 ", base, ", 0;"));
                Emit(cat("@!", pldr, " bra ", l_join, ";"));
                Emit(cat("atom.global.add.u32 ", base, ", [", addr, "], ", cnt, ";"));
                Emit(cat(l_join, ":"));
                Emit(cat("brev.b32 ", rev, ", ", mask, ";"));
                Emit(cat("clz.b32 ", ldr, ", ", rev, ";"));
                Emit(cat("min.u32 ", ldr, ", ", ldr, ", ", wclamp, ";"));
                Emit(cat("shfl.sync.idx.b32 ", bcast, ", ", base, ", ", ldr, ", ", wclamp, ", ", wmask, ";"));
                Emit(cat("add.u32 ", slot, ", ", bcast, ", ", rank, ";"));
                Emit(cat("selp.u32 ", out, ", ", slot, ", 4294967295, ", pa.reg, ";"));
                return { out, RK_U32 };
            }
            if (IsGpuCall(c, "atomic_cas_u64") && c->args.size() == 4) {
                auto addr = resolve_atomic_addr(8);
                auto ev = ToReg(EmitExpr(c->args[2]), RK_U64);
                auto dv = ToReg(EmitExpr(c->args[3]), RK_U64);
                auto dst = AllocRD();
                Emit(cat("atom.global.cas.b64 ", dst, ", [", addr, "], ", ev.reg, ", ", dv.reg, ";"));
                return { dst, RK_U64 };
            }
            if (IsGpuCall(c, "atomic_cas_u32") && c->args.size() == 4) {
                auto addr = resolve_atomic_addr(4);
                auto ev = ToReg(EmitExpr(c->args[2]), RK_U32);
                auto dv = ToReg(EmitExpr(c->args[3]), RK_U32);
                auto dst = AllocR();
                Emit(cat("atom.global.cas.b32 ", dst, ", [", addr, "], ", ev.reg, ", ", dv.reg, ";"));
                return { dst, RK_U32 };
            }
            if (IsGpuCall(c, "atomic_add_u32") && c->args.size() == 3) {
                auto addr = resolve_atomic_addr(4);
                auto vv = ToReg(EmitExpr(c->args[2]), RK_U32);
                auto dst = AllocR();
                Emit(cat("atom.global.add.u32 ", dst, ", [", addr, "], ", vv.reg, ";"));
                return { dst, RK_U32 };
            }
            if (IsGpuCall(c, "atomic_or_u32") && c->args.size() == 3) {
                auto addr = resolve_atomic_addr(4);
                auto vv = ToReg(EmitExpr(c->args[2]), RK_U32);
                auto dst = AllocR();
                Emit(cat("atom.global.or.b32 ", dst, ", [", addr, "], ", vv.reg, ";"));
                return { dst, RK_U32 };
            }
            if (IsGpuCall(c, "atomic_load_u64") && c->args.size() == 2) {
                auto addr = resolve_atomic_addr(8);
                auto dst = AllocRD();
                Emit(cat("ld.global.cg.u64 ", dst, ", [", addr, "];"));
                return { dst, RK_U64 };
            }
            if (IsGpuCall(c, "atomic_load_u32") && c->args.size() == 2) {
                auto addr = resolve_atomic_addr(4);
                auto dst = AllocR();
                Emit(cat("ld.global.cg.u32 ", dst, ", [", addr, "];"));
                return { dst, RK_U32 };
            }
            if (IsGpuCall(c, "dp4a_s32") && c->args.size() == 3) {
                auto av = ToReg(EmitExpr(c->args[0]), RK_U32);
                auto bv = ToReg(EmitExpr(c->args[1]), RK_U32);
                auto cv = ToReg(EmitExpr(c->args[2]), RK_S32);
                auto dst = AllocR();
                Emit(cat("dp4a.s32.s32 ", dst, ", ", av.reg, ", ", bv.reg, ", ", cv.reg, ";"));
                return { dst, RK_S32 };
            }
            if (IsMathCall(c, "sqrt") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat(fast_math ? "sqrt.approx.f32 " : "sqrt.rn.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "rsqrt") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("rsqrt.approx.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "sin") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("sin.approx.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "cos") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("cos.approx.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "exp2") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("ex2.approx.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "log2") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("lg2.approx.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "exp") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto t = AllocF();
                auto d = AllocF();
                Emit(cat("mul.f32 ", t, ", ", v.reg, ", 0f3FB8AA3B;")); // x * log2(e)
                Emit(cat("ex2.approx.f32 ", d, ", ", t, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "floor") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("cvt.rmi.f32.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "ceil") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat("cvt.rpi.f32.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "fract") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto fl = AllocF(), d = AllocF();
                Emit(cat("cvt.rmi.f32.f32 ", fl, ", ", v.reg, ";"));
                Emit(cat("sub.f32 ", d, ", ", v.reg, ", ", fl, ";"));
                return { d, RK_F32 };
            }
            if (IsMathCall(c, "abs") && c->args.size() == 1) {
                RegKind rk = KindOf(c->exprtype);
                auto v = ToReg(EmitExpr(c->args[0]), rk);
                if (rk == RK_F32 || rk == RK_S32 || rk == RK_S64) {
                    auto d = AllocFor(rk);
                    Emit(cat("abs.", rk == RK_F32 ? "f32" : IntTy(rk), " ", d, ", ", v.reg, ";"));
                    return { d, rk };
                }
                return v;
            }
            if ((IsMathCall(c, "min") || IsMathCall(c, "max")) && c->args.size() == 2) {
                RegKind rk = KindOf(c->exprtype);
                auto a = ToReg(EmitExpr(c->args[0]), rk);
                auto b = ToReg(EmitExpr(c->args[1]), rk);
                auto d = AllocFor(rk);
                const char *ty = rk == RK_F32 ? "f32" : IntTy(rk);
                Emit(cat(IsMathCall(c, "min") ? "min." : "max.", ty, " ", d, ", ", a.reg, ", ", b.reg, ";"));
                return { d, rk };
            }
            if (IsMathCall(c, "clamp") && c->args.size() == 3) {
                RegKind rk = KindOf(c->exprtype);
                auto x = ToReg(EmitExpr(c->args[0]), rk);
                auto lo = ToReg(EmitExpr(c->args[1]), rk);
                auto hi = ToReg(EmitExpr(c->args[2]), rk);
                auto t = AllocFor(rk), d = AllocFor(rk);
                const char *ty = rk == RK_F32 ? "f32" : IntTy(rk);
                Emit(cat("max.", ty, " ", t, ", ", x.reg, ", ", lo.reg, ";"));
                Emit(cat("min.", ty, " ", d, ", ", t, ", ", hi.reg, ";"));
                return { d, rk };
            }
            if (IsMathCall(c, "mul_add") && c->args.size() == 3) {
                auto a = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto b = ToReg(EmitExpr(c->args[1]), RK_F32);
                auto z = ToReg(EmitExpr(c->args[2]), RK_F32);
                auto d = AllocF();
                Emit(cat("fma.rn.f32 ", d, ", ", a.reg, ", ", b.reg, ", ", z.reg, ";"));
                return { d, RK_F32 };
            }
            if (c->builtin == B_LEN && c->args.size() == 1) {
                ValReg res;
                if (TryEmitLenOf(c->args[0], res)) return res;
            }
            if (c->builtin == B_SELECT && c->args.size() == 3) {
                auto cond = ToReg(EmitExpr(c->args[0]), RK_PRED);
                RegKind rk = KindOf(c->exprtype);
                auto tv = ToReg(EmitExpr(c->args[1]), rk);
                auto fv = ToReg(EmitExpr(c->args[2]), rk);
                return { EmitSelp(cond.reg, tv.reg, fv.reg, rk), rk };
            }
            // Inline pure single-return Goose helper function (copies params into fresh registers).
            if (c->spec && c->spec->body && c->spec->rets.size() == 1) {
                vector<ValReg> avals;
                for (auto a : c->args) avals.push_back(EmitExpr(a));
                auto saved_vregs = vregs;
                vregs.clear();
                for (size_t i = 0; i < c->spec->params.size() && i < avals.size(); i++) {
                    auto pk = KindOf(c->spec->params[i]->type);
                    auto av = ToReg(avals[i], pk);
                    auto fresh = AllocFor(pk);
                    Emit(cat("mov.", MovTy(pk), " ", fresh, ", ", av.reg, ";"));
                    vregs[c->spec->params[i]] = { fresh, pk };
                }
                auto rk = KindOf(c->spec->rets[0]);
                auto rreg = AllocFor(rk);
                EmitRetScope(c->spec->sf, c->spec->body, true, rk, rreg, "INL_END");
                vregs = std::move(saved_vregs);
                return { rreg, rk };
            }
            Fail(n->line, cat("gpu_ptx: unsupported call `", c->spec ? string(c->spec->sf->qname) : string("builtin"), "`"));
            return { "%r0", RK_U32 };
        }
        Fail(n->line, "gpu_ptx: unsupported expression node");
        return { "%r0", RK_U32 };
    }

    void EmitStmt(Node *st) {
        if (!st || bad) return;
        if (auto vd = Is<VarDecl>(st)) {
            for (size_t i = 0; i < vd->defs.size(); i++) {
                auto def = vd->defs[i];
                TypeExpr *elem = nullptr;
                int64_t cnt = 0;
                if (Ast::IsSharedTileType(def->type, &elem, &cnt)) {
                    auto sym = cat("smem_", nsmem++);
                    int64_t nbytes = cnt * ElemBytes(elem);
                    Append(smem_decls, "    .shared .align 16 .b8 ", sym, "[", nbytes, "];\n");
                    smem[def] = { sym, elem, cnt };
                    continue;
                }
                if (!def->isvar && def->type && def->type->kind == TY_SLICE &&
                    i < vd->inits.size() && Is<Ident>(vd->inits[i]) &&
                    slices.count(Is<Ident>(vd->inits[i])->vdef)) {
                    slices[def] = slices[Is<Ident>(vd->inits[i])->vdef];
                    continue;
                }
                if (IsF64(def->type)) {
                    Fail(vd->line, cat("gpu_ptx: f64 local `", def->name, "` is not supported in GPU kernels"));
                    return;
                }
                auto k = KindOf(def->type);
                auto dst = AllocFor(k);
                if (i < vd->inits.size() && vd->inits[i]) {
                    auto v = ToReg(EmitExpr(vd->inits[i]), k);
                    Emit(cat("mov.", MovTy(k), " ", dst, ", ", v.reg, ";"));
                } else {
                    if (k == RK_F32) Emit(cat("mov.f32 ", dst, ", 0f00000000;"));
                    else if (k == RK_PRED) Emit(cat("setp.ne.u32 ", dst, ", 0, 0;"));
                    else if (Is64(k)) Emit(cat("mov.u64 ", dst, ", 0;"));
                    else Emit(cat("mov.u32 ", dst, ", 0;"));
                }
                vregs[def] = { dst, k };
            }
            return;
        }
        if (auto a = Is<Assign>(st)) {
            if (auto id = Is<Ident>(a->lval); id && id->vdef && vregs.count(id->vdef)) {
                auto dst = vregs[id->vdef];
                auto rhs = ToReg(EmitExpr(a->rhs), dst.kind);
                if (a->op == T_ASSIGN) Emit(cat("mov.", MovTy(dst.kind), " ", dst.reg, ", ", rhs.reg, ";"));
                else EmitCompoundAlu(a->op, dst.kind, dst.reg, dst.reg, rhs.reg, a->line);
                return;
            }
            bool sh = false; string base; TypeExpr *ety = nullptr; Node *idxn = nullptr;
            if (ResolveMemAccess(a->lval, sh, base, ety, idxn)) {
                auto idx = EmitExpr(idxn);
                auto addr = AddrOf(base, idx, ElemBytes(ety));
                auto ek = KindOf(ety);
                auto mk = (ek == RK_PRED ? RK_U32 : ek);
                auto rhs = ToReg(EmitExpr(a->rhs), mk);
                if (a->op != T_ASSIGN) {
                    auto cur = AllocFor(mk);
                    Emit(cat("ld.", sh ? "shared." : "global.", PtxElemTy(ety), " ", cur, ", [", addr, "];"));
                    auto nxt = AllocFor(mk);
                    if (!EmitCompoundAlu(a->op, mk, nxt, cur, rhs.reg, a->line)) return;
                    rhs = { nxt, mk };
                }
                Emit(cat("st.", sh ? "shared." : "global.", PtxElemTy(ety), " [", addr, "], ", rhs.reg, ";"));
                return;
            }
            Fail(a->line, "gpu_ptx: unsupported assignment target");
            return;
        }
        if (auto inc = Is<IncDec>(st)) {
            if (auto id = Is<Ident>(inc->lval); id && id->vdef && vregs.count(id->vdef)) {
                auto dst = vregs[id->vdef];
                Emit(cat(inc->op == T_INC ? "add." : "sub.", IntTy(dst.kind), " ", dst.reg, ", ", dst.reg, ", 1;"));
                return;
            }
            bool sh = false; string base; TypeExpr *ety = nullptr; Node *idxn = nullptr;
            if (ResolveMemAccess(inc->lval, sh, base, ety, idxn)) {
                auto idx = EmitExpr(idxn);
                auto addr = AddrOf(base, idx, ElemBytes(ety));
                auto ek = KindOf(ety);
                auto cur = AllocFor(ek);
                Emit(cat("ld.", sh ? "shared." : "global.", PtxElemTy(ety), " ", cur, ", [", addr, "];"));
                Emit(cat(inc->op == T_INC ? "add." : "sub.", IntTy(ek), " ", cur, ", ", cur, ", 1;"));
                Emit(cat("st.", sh ? "shared." : "global.", PtxElemTy(ety), " [", addr, "], ", cur, ";"));
                return;
            }
            Fail(inc->line, "gpu_ptx: unsupported inc/dec target");
            return;
        }
        if (auto w = Is<While>(st)) {
            auto l_top = NewLbl("W_TOP");
            auto l_end = NewLbl("W_END");
            Emit(cat(l_top, ":"));
            auto c = ToReg(EmitExpr(w->cond), RK_PRED);
            const char *bop = BraOp(w->cond);
            Emit(cat("@!", c.reg, " ", bop, l_end, ";"));
            scopes.push_back({ true, false, l_top, l_end, { "%r0", RK_U32 }, false });
            EmitBlock(w->body);
            scopes.pop_back();
            Emit(cat(bop, l_top, ";"));
            Emit(cat(l_end, ":"));
            return;
        }
        if (auto lp = Is<LoopExpr>(st)) {
            if (lp->exprtype && lp->exprtype->kind != TY_VOID) {
                Fail(lp->line, "gpu_ptx: value-returning `loop` expression is not supported in GPU kernels");
                return;
            }
            auto l_top = NewLbl("LP_TOP");
            auto l_end = NewLbl("LP_END");
            Emit(cat(l_top, ":"));
            scopes.push_back({ true, false, l_top, l_end, { "%r0", RK_U32 }, false });
            EmitBlock(lp->body);
            scopes.pop_back();
            Emit(cat("bra ", l_top, ";"));
            Emit(cat(l_end, ":"));
            return;
        }
        if (auto fl = Is<ForLoop>(st)) {
            auto rng = Is<RangeExpr>(fl->iter);
            if (!rng || !fl->vdef) {
                Fail(fl->line, "gpu_ptx: only range `for i in start..end` loops are supported in GPU kernels");
                return;
            }
            auto k = KindOf(fl->vdef->type);
            auto iv = AllocFor(k);
            auto sv = ToReg(EmitExpr(rng->lo), k);
            auto ev = ToReg(EmitExpr(rng->hi), k);
            const char *ity = IntTy(k);
            Emit(cat("mov.", MovTy(k), " ", iv, ", ", sv.reg, ";"));
            vregs[fl->vdef] = { iv, k };
            auto l_top = NewLbl("F_TOP");
            auto l_step = NewLbl("F_STEP");
            auto l_end = NewLbl("F_END");
            bool uni_loop = uinfo && !uinfo->div_vars.count(fl->vdef) && IsUniformExpr(rng->lo) && IsUniformExpr(rng->hi);
            const char *bop = uni_loop ? (uni_bra_emitted++, "bra.uni ") : "bra ";
            Emit(cat(l_top, ":"));
            auto p = AllocP();
            Emit(cat("setp.ge.", ity, " ", p, ", ", iv, ", ", ev.reg, ";"));
            Emit(cat("@", p, " ", bop, l_end, ";"));
            scopes.push_back({ true, false, l_step, l_end, { "%r0", RK_U32 }, false });
            EmitBlock(fl->body);
            scopes.pop_back();
            Emit(cat(l_step, ":"));
            Emit(cat("add.", ity, " ", iv, ", ", iv, ", 1;"));
            Emit(cat(bop, l_top, ";"));
            Emit(cat(l_end, ":"));
            return;
        }
        if (auto br = Is<Break>(st)) {
            for (int si = (int)scopes.size() - 1; si >= 0; si--) {
                if (br->pm_exit ? !scopes[si].pm_block : scopes[si].pm_block) continue;
                if (scopes[si].has_val && br->val) {
                    auto v = ToReg(EmitExpr(br->val), scopes[si].res.kind);
                    Emit(cat("mov.", MovTy(scopes[si].res.kind), " ", scopes[si].res.reg, ", ", v.reg, ";"));
                }
                Emit(cat("bra ", scopes[si].brk_lbl, ";"));
                return;
            }
            Fail(br->line, "gpu_ptx: break outside loop or block");
            return;
        }
        if (Is<Continue>(st)) {
            for (int si = (int)scopes.size() - 1; si >= 0; si--) {
                if (!scopes[si].is_loop) continue;
                Emit(cat("bra ", scopes[si].cont_lbl, ";"));
                return;
            }
            Fail(st->line, "gpu_ptx: continue outside loop");
            return;
        }
        if (auto r = Is<Return>(st)) {
            int rti = -1;
            for (int ri = (int)ret_stack.size() - 1; ri >= 0; ri--) {
                if (!r->target || ret_stack[ri].sf == r->target) { rti = ri; break; }
            }
            if (rti < 0 && !ret_stack.empty()) rti = (int)ret_stack.size() - 1;
            if (rti >= 0) {
                RetTarget rt = ret_stack[rti]; // copy by value: EmitExpr may push/reallocate ret_stack
                if (rt.has_val && !r->vals.empty()) {
                    auto v = ToReg(EmitExpr(r->vals[0]), rt.kind);
                    Emit(cat("mov.", MovTy(rt.kind), " ", rt.reg, ", ", v.reg, ";"));
                }
                Emit(cat("bra ", rt.lbl, ";"));
            } else {
                Emit("bra L_EXIT;");
            }
            return;
        }
        if (auto b = Is<Block>(st)) { EmitBlock(b); return; }
        (void)EmitExpr(st);
    }

    ValReg EmitBlock(Block *b, bool want_val = false) {
        if (!b) return { "%r0", RK_U32 };
        for (auto st : b->stmts) EmitStmt(st);
        if (b->tail) {
            if (!want_val || Is<Break>(b->tail) || Is<Continue>(b->tail) || Is<Return>(b->tail) ||
                Is<Assign>(b->tail) || Is<IncDec>(b->tail) || Is<VarDecl>(b->tail) ||
                Is<While>(b->tail) || Is<LoopExpr>(b->tail) || Is<ForLoop>(b->tail)) {
                EmitStmt(b->tail);
                return { "%r0", RK_U32 };
            }
            return EmitExpr(b->tail);
        }
        return { "%r0", RK_U32 };
    }

    string FinishPtx(const string &entry_name, const string &params_src, int bx, int by, int bz) {
        string out = ".version 6.0\n.target sm_61\n.address_size 64\n\n";
        Append(out, ".visible .entry ", entry_name, "(\n", params_src, "\n)\n");
        Append(out, ".reqntid ", bx, ", ", by, ", ", bz, "\n{\n");
        Append(out, "    .reg .pred %p<", np + 1, ">;\n");
        Append(out, "    .reg .b32 %r<", nr + 1, ">;\n");
        Append(out, "    .reg .f32 %f<", nf + 1, ">;\n");
        Append(out, "    .reg .b64 %rd<", nrd + 1, ">;\n");
        out += smem_decls;
        out += "\n";
        out += body;
        out += "}\n";
        return out;
    }

    string EmitKernel(FnSpec *fn, int bx, int by, int bz, bool fm) {
        sp = fn;
        fast_math = fm;
        cur_bx = bx; cur_by = by; cur_bz = bz;
        string params_src;
        auto add_param = [&](const string &decl) {
            if (!params_src.empty()) params_src += ",\n";
            Append(params_src, "    ", decl);
        };
        auto used_cols = CollectGpuUsedCols(fn);
        for (size_t i = 0; i < fn->params.size(); i++) {
            auto p = fn->params[i];
            auto t = p->type;
            if (t->kind == TY_SLICE && t->sub) {
                SliceParam sparam;
                sparam.is_const = t->cq || t->sub->cq;
                sparam.len_reg = AllocR();
                if (t->sub->kind == TY_STRUCT && t->sub->struc->st->issoa && t->sub->struc->inst) {
                    sparam.is_soa = true;
                    auto si = t->sub->struc->inst;
                    auto ucit = used_cols.find(p);
                    for (size_t fi = 0; fi < si->st->fields.size(); fi++) {
                        if (ucit == used_cols.end() || !ucit->second.count((int)fi)) continue;
                        auto fnm = string(si->st->fields[fi].name);
                        auto pn = cat("p_", p->name, "__col_", fnm);
                        add_param(cat(".param .u64 ", pn));
                        auto rd = AllocRD();
                        Emit(cat("ld.param.u64 ", rd, ", [", pn, "];"));
                        sparam.col_ptrs.push_back({ fnm, rd });
                        sparam.col_types.push_back(si->ftypes[fi]);
                    }
                } else {
                    sparam.elem = t->sub;
                    auto pn = cat("p_", p->name, "__ptr");
                    add_param(cat(".param .u64 ", pn));
                    sparam.ptr_reg = AllocRD();
                    Emit(cat("ld.param.u64 ", sparam.ptr_reg, ", [", pn, "];"));
                }
                auto ln = cat("p_", p->name, "__len");
                add_param(cat(".param .u32 ", ln));
                Emit(cat("ld.param.u32 ", sparam.len_reg, ", [", ln, "];"));
                slices[p] = std::move(sparam);
            } else {
                auto k = KindOf(t);
                auto pn = cat("p_", p->name);
                add_param(cat(".param .", PtxElemTy(t), " ", pn));
                auto r = AllocFor(k == RK_PRED ? RK_U32 : k);
                Emit(cat("ld.param.", PtxElemTy(t), " ", r, ", [", pn, "];"));
                vregs[p] = k == RK_PRED ? ToReg({ r, RK_U32 }, RK_PRED) : ValReg { r, k };
            }
        }
        ret_stack.push_back({ fn->sf, "L_EXIT", "", RK_U32, false });
        EmitBlock(fn->body);
        ret_stack.pop_back();
        Append(body, "L_EXIT:\n    ret;\n");
        return FinishPtx(string(fn->sf->name), params_src, bx, by, bz);
    }

    // Stage 28C: Emit deterministic two-level shared-memory tree reduction PTX 6.0
    // for a Z3-verified `@monoid(id)` pure binary combiner `fn combine(a: T, b: T) -> T`.
    // When Z3 also proves commutativity, uses coalesced grid-stride accumulation (saturates GDDR5);
    // otherwise uses contiguous per-thread chunks + adjacent-pair SMEM tree to preserve exact order.
    string EmitMonoidReduce(FnSpec *fn, int64_t id_val, int block_x, bool is_comm) {
        sp = fn;
        auto pt = fn->params[0]->type;
        auto pk = KindOf(pt);
        const char *pty = PtxElemTy(pt);
        int eb = ElemBytes(pt);
        Append(smem_decls, "    .shared .align 16 .b8 smem_red[", block_x * eb, "];\n");

        auto r_n = AllocR();
        auto rd_in = AllocRD(), rd_out = AllocRD(), rd_smem = AllocRD();
        Emit(cat("ld.param.u32 ", r_n, ", [p_n];"));
        Emit(cat("ld.param.u64 ", rd_in, ", [p_in];"));
        Emit(cat("ld.param.u64 ", rd_out, ", [p_out];"));
        Emit(cat("mov.u64 ", rd_smem, ", smem_red;"));

        auto r_bid = AllocR(), r_bdim = AllocR(), r_tid = AllocR(), r_gid = AllocR();
        auto r_gdim = AllocR(), r_tot = AllocR();
        Emit(cat("mov.u32 ", r_bid, ", %ctaid.x;"));
        Emit(cat("mov.u32 ", r_bdim, ", %ntid.x;"));
        Emit(cat("mov.u32 ", r_tid, ", %tid.x;"));
        Emit(cat("mov.u32 ", r_gdim, ", %nctaid.x;"));
        Emit(cat("mad.lo.u32 ", r_gid, ", ", r_bid, ", ", r_bdim, ", ", r_tid, ";"));
        Emit(cat("mul.lo.u32 ", r_tot, ", ", r_gdim, ", ", r_bdim, ";"));

        // Initialize per-thread accumulator to Z3-verified identity `id_val`.
        auto val = AllocFor(pk);
        if (pk == RK_S32) Emit(cat("mov.s32 ", val, ", ", (int32_t)id_val, ";"));
        else Emit(cat("mov.u32 ", val, ", ", (uint32_t)id_val, ";"));

        auto emit_combine_into = [&](const string &a_reg, const string &b_reg, const string &dst_reg) {
            vregs.clear();
            auto pa = AllocFor(pk), pb = AllocFor(pk);
            Emit(cat("mov.", MovTy(pk), " ", pa, ", ", a_reg, ";"));
            Emit(cat("mov.", MovTy(pk), " ", pb, ", ", b_reg, ";"));
            vregs[fn->params[0]] = { pa, pk };
            vregs[fn->params[1]] = { pb, pk };
            EmitRetScope(fn->sf, fn->body, true, pk, dst_reg, "COMB_END");
        };

        auto l_gloop = NewLbl("GLOOP");
        auto l_gdone = NewLbl("GDONE");
        auto p_empty = AllocP();
        Emit(cat("setp.eq.u32 ", p_empty, ", ", r_n, ", 0;"));
        Emit(cat("@", p_empty, " bra ", l_gdone, ";"));
        if (is_comm) {
            // Coalesced grid-stride: idx = gid, gid + tot, ... < n (overflow-safe via 64-bit idx)
            auto rd_idx = AllocRD(), rd_end = AllocRD(), rd_step = AllocRD();
            Emit(cat("cvt.u64.u32 ", rd_idx, ", ", r_gid, ";"));
            Emit(cat("cvt.u64.u32 ", rd_end, ", ", r_n, ";"));
            Emit(cat("cvt.u64.u32 ", rd_step, ", ", r_tot, ";"));
            Emit(cat(l_gloop, ":"));
            auto p_ge = AllocP();
            Emit(cat("setp.ge.u64 ", p_ge, ", ", rd_idx, ", ", rd_end, ";"));
            Emit(cat("@", p_ge, " bra ", l_gdone, ";"));
            auto rd_off = AllocRD(), rd_addr = AllocRD();
            Emit(cat("shl.b64 ", rd_off, ", ", rd_idx, ", 2;"));
            Emit(cat("add.u64 ", rd_addr, ", ", rd_in, ", ", rd_off, ";"));
            auto velem = AllocFor(pk), vnext = AllocFor(pk);
            Emit(cat("ld.global.nc.", pty, " ", velem, ", [", rd_addr, "];"));
            emit_combine_into(val, velem, vnext);
            Emit(cat("mov.b32 ", val, ", ", vnext, ";"));
            Emit(cat("add.u64 ", rd_idx, ", ", rd_idx, ", ", rd_step, ";"));
            Emit(cat("bra ", l_gloop, ";"));
        } else {
            // Order-preserving contiguous chunk: [gid * ept, min((gid + 1) * ept, n)) in 64-bit
            auto r_nm1 = AllocR(), r_ept = AllocR();
            auto rd_idx = AllocRD(), rd_nxt = AllocRD(), rd_end = AllocRD(), rd_n64 = AllocRD(), rd_ept = AllocRD();
            Emit(cat("sub.u32 ", r_nm1, ", ", r_n, ", 1;"));
            Emit(cat("div.u32 ", r_ept, ", ", r_nm1, ", ", r_tot, ";"));
            Emit(cat("add.u32 ", r_ept, ", ", r_ept, ", 1;"));
            Emit(cat("mul.wide.u32 ", rd_idx, ", ", r_gid, ", ", r_ept, ";"));
            Emit(cat("cvt.u64.u32 ", rd_ept, ", ", r_ept, ";"));
            Emit(cat("cvt.u64.u32 ", rd_n64, ", ", r_n, ";"));
            Emit(cat("add.u64 ", rd_nxt, ", ", rd_idx, ", ", rd_ept, ";"));
            Emit(cat("min.u64 ", rd_end, ", ", rd_nxt, ", ", rd_n64, ";"));
            Emit(cat(l_gloop, ":"));
            auto p_ge = AllocP();
            Emit(cat("setp.ge.u64 ", p_ge, ", ", rd_idx, ", ", rd_end, ";"));
            Emit(cat("@", p_ge, " bra ", l_gdone, ";"));
            auto rd_off = AllocRD(), rd_addr = AllocRD();
            Emit(cat("shl.b64 ", rd_off, ", ", rd_idx, ", 2;"));
            Emit(cat("add.u64 ", rd_addr, ", ", rd_in, ", ", rd_off, ";"));
            auto velem = AllocFor(pk), vnext = AllocFor(pk);
            Emit(cat("ld.global.nc.", pty, " ", velem, ", [", rd_addr, "];"));
            emit_combine_into(val, velem, vnext);
            Emit(cat("mov.b32 ", val, ", ", vnext, ";"));
            Emit(cat("add.u64 ", rd_idx, ", ", rd_idx, ", 1;"));
            Emit(cat("bra ", l_gloop, ";"));
        }
        Emit(cat(l_gdone, ":"));

        auto addr_st = AddrOf(rd_smem, { r_tid, RK_U32 }, eb);
        Emit(cat("st.shared.", pty, " [", addr_st, "], ", val, ";"));
        Emit("bar.sync 0;");

        // Uniform power-of-two shared-memory tree reduction:
        // - Commutative (Z3-proved): bank-conflict-free sequential addressing down to warp 0,
        //   followed by 5 lock-step `shfl.sync.bfly.b32` warp reductions when block_x >= 32 (cuts 256-thread barriers 9 -> 4!).
        // - Non-commutative: order-preserving adjacent-pair tree (step = 1 .. bx/2, (tid & (2*step-1)) == 0).
        bool use_warp_tail = is_comm && block_x >= 32 && (block_x & (block_x - 1)) == 0 && eb == 4;
        auto r_stride = AllocR();
        Emit(cat("mov.u32 ", r_stride, ", ", is_comm ? (block_x / 2) : 1, ";"));
        auto l_loop = NewLbl("RED_LOOP");
        auto l_done = NewLbl("RED_DONE");
        auto l_sync = NewLbl("RED_SYNC");
        Emit(cat(l_loop, ":"));
        auto p_end = AllocP();
        if (is_comm) {
            if (use_warp_tail) {
                Emit(cat("setp.lt.u32 ", p_end, ", ", r_stride, ", 32;"));
            } else {
                Emit(cat("setp.eq.u32 ", p_end, ", ", r_stride, ", 0;"));
            }
            Emit(cat("@", p_end, " bra ", l_done, ";"));
            auto p_act = AllocP();
            Emit(cat("setp.ge.u32 ", p_act, ", ", r_tid, ", ", r_stride, ";"));
            Emit(cat("@", p_act, " bra ", l_sync, ";"));
        } else {
            Emit(cat("setp.ge.u32 ", p_end, ", ", r_stride, ", ", block_x, ";"));
            Emit(cat("@", p_end, " bra ", l_done, ";"));
            auto r_mask = AllocR(), r_rem = AllocR();
            Emit(cat("shl.b32 ", r_mask, ", ", r_stride, ", 1;"));
            Emit(cat("sub.u32 ", r_mask, ", ", r_mask, ", 1;"));
            Emit(cat("and.b32 ", r_rem, ", ", r_tid, ", ", r_mask, ";"));
            auto p_act = AllocP();
            Emit(cat("setp.ne.u32 ", p_act, ", ", r_rem, ", 0;"));
            Emit(cat("@", p_act, " bra ", l_sync, ";"));
        }

        // a = smem[tid], b = smem[tid + stride]
        auto r_tid2 = AllocR();
        Emit(cat("add.u32 ", r_tid2, ", ", r_tid, ", ", r_stride, ";"));
        auto addr_a = AddrOf(rd_smem, { r_tid, RK_U32 }, eb);
        auto addr_b = AddrOf(rd_smem, { r_tid2, RK_U32 }, eb);
        auto va = AllocFor(pk), vb = AllocFor(pk), vres = AllocFor(pk);
        Emit(cat("ld.shared.", pty, " ", va, ", [", addr_a, "];"));
        Emit(cat("ld.shared.", pty, " ", vb, ", [", addr_b, "];"));

        emit_combine_into(va, vb, vres);
        Emit(cat("st.shared.", pty, " [", addr_a, "], ", vres, ";"));

        Emit(cat(l_sync, ":"));
        Emit("bar.sync 0;");
        if (is_comm) Emit(cat("shr.u32 ", r_stride, ", ", r_stride, ", 1;"));
        else Emit(cat("shl.b32 ", r_stride, ", ", r_stride, ", 1;"));
        Emit(cat("bra ", l_loop, ";"));

        Emit(cat(l_done, ":"));
        auto l_ret = NewLbl("RED_RET");
        string res_v;
        if (use_warp_tail) {
            auto p_w0 = AllocP();
            Emit(cat("setp.ge.u32 ", p_w0, ", ", r_tid, ", 32;"));
            Emit(cat("@", p_w0, " bra ", l_ret, ";"));
            auto addr_w = AddrOf(rd_smem, { r_tid, RK_U32 }, eb);
            auto wv = AllocFor(pk);
            Emit(cat("ld.shared.", pty, " ", wv, ", [", addr_w, "];"));
            for (int delta = 16; delta >= 1; delta >>= 1) {
                auto wp = AllocFor(pk), wr = AllocFor(pk);
                Emit(cat("shfl.sync.bfly.b32 ", wp, ", ", wv, ", ", delta, ", 31, 0xffffffff;"));
                emit_combine_into(wv, wp, wr);
                Emit(cat("mov.b32 ", wv, ", ", wr, ";"));
            }
            res_v = wv;
        }
        auto p_t0 = AllocP();
        Emit(cat("setp.ne.u32 ", p_t0, ", ", r_tid, ", 0;"));
        Emit(cat("@", p_t0, " bra ", l_ret, ";"));
        if (!use_warp_tail) {
            res_v = AllocFor(pk);
            Emit(cat("ld.shared.", pty, " ", res_v, ", [", rd_smem, "];"));
        }
        auto addr_out = AddrOf(rd_out, { r_bid, RK_U32 }, eb);
        Emit(cat("st.global.", pty, " [", addr_out, "], ", res_v, ";"));
        Emit(cat(l_ret, ":\n    ret;"));

        string params_src = "    .param .u32 p_n,\n    .param .u64 p_in,\n    .param .u64 p_out";
        return FinishPtx(cat("reduce_", fn->sf->name), params_src, block_x, 1, 1);
    }
};

// ------------------------------------------------------------------
// Direct GLSL 450 Compute Emitter (piped into cute_spirv for SPIR-V/MSL/HLSL)
// Stage 36C: 32-bit atomics w/ statement-level result hoisting, workgroup-shared
// warp_alloc_u32 (0 subgroup extensions), unit enums, slice aliases, MatchExpr,
// EarlyBlock/InlineBlock, helper functions, dead-column pruning, and @monoid reduce.
// ------------------------------------------------------------------
struct GlslEmitter {
    Ast &ast;
    string out;
    string stmt_pre;
    int ind = 1;
    bool bad = false;
    bool quiet = false;
    bool uses_warp_alloc = false;
    bool uses_dp4a = false;
    bool uses_emod = false;
    bool in_cond_rhs = false;
    int nsmem = 0;
    int ntmp = 0;
    int cur_bx = 1, cur_by = 1;
    enum ScopeKind { SK_LOOP, SK_EARLY, SK_PM, SK_INLINE };
    vector<ScopeKind> scope_stack;
    string cur_ret_ty;
    map<VarDef *, pair<string, int64_t>> smem_info; // VarDef -> (unique glsl sym, count)
    map<VarDef *, string> slice_alias;              // slice local alias -> base GLSL ident
    map<VarDef *, string> var_names;                // VarDef -> unique GLSL identifier (handles shadowing & InlineBlock)
    set<string> used_var_names;
    map<FnSpec *, string> helper_syms;              // reachable pure helper -> GLSL fn name
    vector<FnSpec *> helper_order;
    struct EbScope {
        string var; string ty; bool has_val = false;
        int target_depth = 0; bool pm_block = false; FnSpec *spec = nullptr;
    };
    vector<EbScope> eb_scopes;
    vector<EbScope> ib_scopes;

    explicit GlslEmitter(Ast &_ast, bool _quiet = false) : ast(_ast), quiet(_quiet) {}

    void Fail(Line at, const string &msg) {
        if (bad) return;
        bad = true;
        if (quiet) return;
        Diagnostic d;
        d.where = LocOf(at);
        d.message = msg;
        ast.Report(d);
    }

    static bool IsGlslBufElem(const TypeExpr *t) {
        if (!t) return false;
        if (t->kind == TY_FLT) return t->fltstorage == FS_F32;
        if (t->kind == TY_INT) return t->intstorage == IS_U32 || t->intstorage == IS_I32;
        return false;
    }

    static string GlslTy(const TypeExpr *t) {
        if (!t) return "uint";
        if (t->kind == TY_FLT) return "float";
        if (t->kind == TY_BOOL) return "bool";
        if (Ast::IsGpuUnitEnum(t)) return "uint";
        if (t->kind == TY_INT && (t->intstorage == IS_I32 || t->intstorage == IS_I64 || t->intstorage == IS_I8 || t->intstorage == IS_I16))
            return "int";
        return "uint";
    }

    static string ZeroLit(const string &dt) {
        if (dt == "float") return "0.0";
        if (dt == "bool") return "false";
        if (dt == "int") return "0";
        return "0u";
    }

    static string GlslId(string_view nm) { return cat("g_", nm); }
    string VarName(VarDef *vd) {
        if (!vd) return "_v";
        if (auto it = var_names.find(vd); it != var_names.end()) return it->second;
        string base = GlslId(vd->name);
        string nm = base;
        int suf = 2;
        while (used_var_names.count(nm)) nm = cat(base, "_", suf++);
        used_var_names.insert(nm);
        var_names[vd] = nm;
        return nm;
    }
    void IndentTo(string &dst) const { for (int i = 0; i < ind; i++) dst += "    "; }
    void Indent() { IndentTo(out); }
    void FlushPre() {
        if (!stmt_pre.empty()) {
            out += stmt_pre;
            stmt_pre.clear();
        }
    }

    string ResolveSliceName(Node *n) {
        if (auto id = Is<Ident>(n); id && id->vdef) {
            if (auto it = slice_alias.find(id->vdef); it != slice_alias.end()) return it->second;
            return GlslId(id->name);
        }
        return "";
    }

    string ExprTy(const Node *n) {
        if (!n) return "uint";
        if (auto c = Is<Call>(n)) {
            if (IsGpuCall(c, "gid_x") || IsGpuCall(c, "gid_y") || IsGpuCall(c, "tid_x") ||
                IsGpuCall(c, "tid_y") || IsGpuCall(c, "bid_x") || IsGpuCall(c, "bid_y") ||
                IsGpuCall(c, "bdim_x") || IsGpuCall(c, "bdim_y") || IsGpuCall(c, "popcount_u32") ||
                IsGpuCall(c, "atomic_add_u32") || IsGpuCall(c, "atomic_or_u32") ||
                IsGpuCall(c, "atomic_cas_u32") || IsGpuCall(c, "atomic_load_u32") ||
                IsGpuCall(c, "warp_alloc_u32") || c->builtin == B_LEN)
                return "uint";
            if (IsGpuCall(c, "dp4a_s32")) return "int";
            if (c->spec && !c->spec->rets.empty()) return GlslTy(c->spec->rets[0]);
        }
        if (auto d = Is<Dot>(n)) {
            if (d->variantconst && d->einst) return "uint";
            if (d->name == "len") return "uint";
            if (d->IsField()) {
                auto ot = d->obj ? d->obj->exprtype : nullptr;
                if (ot && ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                if (ot && ot->kind == TY_STRUCT && ot->struc && ot->struc->inst &&
                    d->fieldidx >= 0 && d->fieldidx < (int)ot->struc->inst->ftypes.size())
                    return GlslTy(ot->struc->inst->ftypes[d->fieldidx]);
            }
        }
        if (auto ix = Is<Index>(n); ix && ix->obj && ix->obj->exprtype) {
            auto ot = ix->obj->exprtype;
            if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
            if (ot->kind == TY_SLICE && ot->sub) return GlslTy(ot->sub);
            if (ot->kind == TY_ARRAY && ot->arr && ot->arr->sub) return GlslTy(ot->arr->sub);
        }
        if (auto ca = Is<AsCast>(n)) return GlslTy(ca->totype ? ca->totype : ca->exprtype);
        if (auto id = Is<Ident>(n); id && id->vdef) return GlslTy(id->vdef->type);
        if (auto u = Is<Unary>(n)) return u->op == T_NOT ? "bool" : ExprTy(u->child);
        if (auto b = Is<Binary>(n)) {
            if (b->op == T_EQ || b->op == T_NEQ || b->op == T_LT || b->op == T_LTEQ ||
                b->op == T_GT || b->op == T_GTEQ || b->op == T_ANDAND || b->op == T_OROR)
                return "bool";
            if (b->op == T_SHL || b->op == T_SHR) return ExprTy(b->left);
            auto lt = ExprTy(b->left), rt = ExprTy(b->right);
            if (lt == rt) return lt;
            if (lt == "float" || rt == "float") return "float";
            if (b->exprtype && b->exprtype->kind == TY_INT && GlslTy(b->exprtype) == "uint") return "uint";
            if (lt == "int" || rt == "int") return "int";
            return "uint";
        }
        return GlslTy(n->exprtype);
    }

    bool TryLenExpr(Node *obj, string &res) {
        if (auto od = Is<Dot>(obj)) obj = od->obj;
        auto id = Is<Ident>(obj);
        if (!id || !id->vdef) return false;
        if (auto sit = smem_info.find(id->vdef); sit != smem_info.end()) {
            res = cat((uint32_t)sit->second.second, "u");
            return true;
        }
        auto sn = ResolveSliceName(id);
        res = cat(sn.empty() ? GlslId(id->name) : sn, "__len");
        return true;
    }

    string MatchPatCond(const MatchArm &arm, const string &svar, const string &sty, SEnum *sen) {
        if (arm.pat.kind == P_WILDCARD) return "true";
        string cond;
        auto add_or = [&](const string &q) {
            if (cond.empty()) cond = q;
            else cond = cat("(", cond, " || ", q, ")");
        };
        if (!arm.variants.empty() && sen) {
            for (auto v : arm.variants) {
                auto vi = (uint32_t)sen->VariantIndex(v);
                add_or(cat("(", svar, " == ", vi, "u)"));
            }
            return cond.empty() ? "false" : cond;
        }
        if (!arm.ranges.empty()) {
            bool is_int = (sty == "int");
            auto lit = [&](int64_t val) -> string {
                return is_int ? cat((int32_t)val) : cat((uint32_t)val, "u");
            };
            for (auto &rng : arm.ranges) {
                if (rng.lo == rng.hi) add_or(cat("(", svar, " == ", lit(rng.lo), ")"));
                else add_or(cat("(", svar, " >= ", lit(rng.lo), " && ", svar, " <= ", lit(rng.hi), ")"));
            }
            return cond.empty() ? "false" : cond;
        }
        return "";
    }

    // Unified block emitter with optional tail value sink (assign to `assign_var` or `return`).
    static bool IsValueTail(Node *t) {
        return t && t->exprtype && t->exprtype->kind != TY_VOID &&
               !Is<Return>(t) && !Is<Break>(t) && !Is<Continue>(t);
    }

    void EmitBlockWithSink(Block *b, const string *assign_var, const string *assign_ty, const string *ret_ty = nullptr) {
        if (!b || bad) return;
        for (auto st : b->stmts) Stmt(st);
        if (b->tail) {
            if (assign_var && assign_ty && IsValueTail(b->tail)) {
                auto tv = Expr(b->tail);
                if (ExprTy(b->tail) != *assign_ty) tv = cat(*assign_ty, "(", tv, ")");
                FlushPre(); Indent(); Append(out, *assign_var, " = ", tv, ";\n");
            } else if (ret_ty && *ret_ty != "void" && IsValueTail(b->tail)) {
                auto tv = Expr(b->tail);
                if (ExprTy(b->tail) != *ret_ty) tv = cat(*ret_ty, "(", tv, ")");
                FlushPre(); Indent(); Append(out, "return ", tv, ";\n");
            } else {
                Stmt(b->tail);
            }
        }
        FlushPre();
    }

    // Emit a statement/block into a temporary string so hoisted expressions can flush into `stmt_pre`.
    string CaptureBlock(Block *b, const string *assign_var = nullptr, const string *assign_ty = nullptr) {
        string saved_out = std::move(out);
        string saved_pre = std::move(stmt_pre);
        out.clear(); stmt_pre.clear();
        EmitBlockWithSink(b, assign_var, assign_ty);
        string captured = std::move(out);
        out = std::move(saved_out);
        stmt_pre = std::move(saved_pre);
        return captured;
    }

    string EmitMatchTo(MatchExpr *me, const string *dst_var, const string *dst_ty) {
        if (me->lowered) {
            if (dst_var && dst_ty && IsValueTail(me->lowered)) {
                auto v = Expr(me->lowered);
                if (ExprTy(me->lowered) != *dst_ty) v = cat(*dst_ty, "(", v, ")");
                string r;
                if (!stmt_pre.empty()) { r += stmt_pre; stmt_pre.clear(); }
                IndentTo(r); Append(r, *dst_var, " = ", v, ";\n");
                return r;
            }
            string saved_out = std::move(out); out.clear();
            Stmt(me->lowered); FlushPre();
            string r = std::move(out); out = std::move(saved_out); return r;
        }
        auto sv = Expr(me->scrutinee);
        auto sty = ExprTy(me->scrutinee);
        if (sty == "bool") { sv = cat("uint(", sv, ")"); sty = "uint"; }
        auto st = me->scrutinee->exprtype;
        SEnum *sen = (st && st->kind == TY_ENUM && st->enu) ? st->enu->en : nullptr;
        auto svar = cat("_ms_", ntmp++);
        string code;
        if (!stmt_pre.empty()) { code += stmt_pre; stmt_pre.clear(); }
        IndentTo(code);
        Append(code, sty, " ", svar, " = ", sv, ";\n");
        bool first = true;
        for (size_t ai = 0; ai < me->arms.size(); ai++) {
            auto &arm = me->arms[ai];
            auto cond = MatchPatCond(arm, svar, sty, sen);
            if (cond.empty()) {
                Fail(me->line, "gpu_glsl: unsupported match pattern");
                return "";
            }
            bool unguarded_wild = (arm.pat.kind == P_WILDCARD && !arm.guard);
            if (arm.guard) {
                bool prev_cr = in_cond_rhs; in_cond_rhs = true;
                auto gs = Expr(arm.guard);
                in_cond_rhs = prev_cr;
                cond = (arm.pat.kind == P_WILDCARD) ? gs : cat("(", cond, " && (", gs, "))");
            }
            IndentTo(code);
            if (unguarded_wild && !first) {
                code += "else {\n";
            } else {
                Append(code, first ? "if (" : "else if (", cond, ") {\n");
            }
            first = false;
            ind++;
            if (auto b = Is<Block>(arm.body)) {
                code += CaptureBlock(b, dst_var, dst_ty);
            } else if (dst_var && dst_ty && IsValueTail(arm.body)) {
                string saved_pre = std::move(stmt_pre); stmt_pre.clear();
                auto tv = Expr(arm.body);
                if (ExprTy(arm.body) != *dst_ty) tv = cat(*dst_ty, "(", tv, ")");
                if (!stmt_pre.empty()) { code += stmt_pre; stmt_pre.clear(); }
                stmt_pre = std::move(saved_pre);
                IndentTo(code);
                Append(code, *dst_var, " = ", tv, ";\n");
            } else {
                string saved_out = std::move(out); out.clear();
                Stmt(arm.body); FlushPre();
                code += out; out = std::move(saved_out);
            }
            ind--;
            IndentTo(code);
            code += "}\n";
            if (unguarded_wild) break;
        }
        return code;
    }

    string Expr(Node *n) {
        if (!n || bad) return "0u";
        if (auto il = Is<IntLit>(n)) {
            auto gt = GlslTy(il->exprtype);
            bool bad_rng = il->uns || (gt == "int" ? (il->val < INT32_MIN || il->val > INT32_MAX)
                                                   : (il->val < 0 || il->val > (int64_t)UINT32_MAX));
            if (bad_rng) {
                Fail(il->line, "gpu_glsl: integer literal exceeds 32-bit GPU scalar range");
                return "0u";
            }
            return gt == "uint" ? cat((uint32_t)il->val, "u") : cat((int32_t)il->val);
        }
        if (auto fl = Is<FltLit>(n)) {
            char buf[64];
            snprintf(buf, sizeof(buf), "%.9g", (float)fl->val);
            string s = buf;
            if (s.find('.') == string::npos && s.find('e') == string::npos && s.find('E') == string::npos) s += ".0";
            return s;
        }
        if (auto bl = Is<BoolLit>(n)) return bl->val ? "true" : "false";
        if (auto id = Is<Ident>(n)) {
            if (id->vdef && id->vdef->isglobal && id->vdef->constknown) {
                if (IsWide64(id->vdef->type)) {
                    Fail(n->line, cat("gpu_glsl: 64-bit constant global `", id->name, "` is not supported in GPU kernels"));
                    return "0u";
                }
                auto gt = GlslTy(id->vdef->type);
                if (gt == "float") {
                    char buf[64];
                    snprintf(buf, sizeof(buf), "%.9g", (float)id->vdef->constfval);
                    string s = buf;
                    if (s.find('.') == string::npos && s.find('e') == string::npos && s.find('E') == string::npos) s += ".0";
                    return s;
                }
                bool bad_g = id->vdef->constuns ||
                             (gt == "int" ? (id->vdef->constval < INT32_MIN || id->vdef->constval > INT32_MAX)
                                          : (id->vdef->constval < 0 || id->vdef->constval > (int64_t)UINT32_MAX));
                if (bad_g) {
                    Fail(n->line, cat("gpu_glsl: constant global `", id->name, "` exceeds 32-bit range"));
                    return "0u";
                }
                return gt == "uint" ? cat((uint32_t)id->vdef->constval, "u") : cat((int32_t)id->vdef->constval);
            }
            auto sn = ResolveSliceName(id);
            if (!sn.empty() && id->vdef && slice_alias.count(id->vdef)) return sn;
            return id->vdef ? VarName(id->vdef) : GlslId(id->name);
        }
        if (auto ca = Is<AsCast>(n)) {
            auto ct = ca->totype ? ca->totype : ca->exprtype;
            if (!ca->implicit && IsWide64(ct)) {
                Fail(ca->line, "gpu_glsl: explicit 64-bit casts (i64/u64/f64) are not supported in GPU kernels");
                return "0u";
            }
            auto inner = cat(GlslTy(ct), "(", Expr(ca->child), ")");
            if (ct && ct->kind == TY_INT) {
                if (ct->intstorage == IS_U8) return cat("(", inner, " & 255u)");
                if (ct->intstorage == IS_U16) return cat("(", inner, " & 65535u)");
                if (ct->intstorage == IS_I8) return cat("((", inner, " << 24) >> 24)");
                if (ct->intstorage == IS_I16) return cat("((", inner, " << 16) >> 16)");
            }
            return inner;
        }
        if (auto d = Is<Dot>(n)) {
            if (d->variantconst && d->einst)
                return cat((uint32_t)d->einst->en->VariantIndex(d->variantconst), "u");
            string lres;
            if (d->name == "len" && TryLenExpr(d->obj, lres)) return lres;
            if (auto ix = Is<Index>(d->obj)) {
                auto sn = ResolveSliceName(ix->obj);
                if (!sn.empty()) return cat(sn, "_col_", d->name, "[", Expr(ix->idx), "]");
            }
            Fail(n->line, cat("gpu_glsl: unsupported field access `.", d->name, "`"));
            return "0u";
        }
        if (auto ix = Is<Index>(n)) {
            if (auto d = Is<Dot>(ix->obj); d && (d->IsField() || d->colidx >= 0)) {
                if (auto id = Is<Ident>(d->obj); id && id->vdef) {
                    if (auto sit = smem_info.find(id->vdef); sit != smem_info.end())
                        return cat(sit->second.first, "[", Expr(ix->idx), "]");
                    auto sn = ResolveSliceName(id);
                    return cat(sn.empty() ? GlslId(id->name) : sn, "_col_", d->name, "[", Expr(ix->idx), "]");
                }
            }
            return cat(Expr(ix->obj), "[", Expr(ix->idx), "]");
        }
        if (auto u = Is<Unary>(n)) {
            const char *op = u->op == T_MINUS ? "-" : u->op == T_NOT ? "!" : "~";
            return cat("(", op, Expr(u->child), ")");
        }
        if (auto b = Is<Binary>(n)) {
            if ((b->op == T_ANDAND || b->op == T_OROR) && !in_cond_rhs) {
                // GI-10: Lower short-circuit `&&`/`||` with RHS InlineBlock/IfExpr/MatchExpr via temp `bool`
                // so RHS pure-helper statements stay strictly inside the short-circuit guard.
                bool rhs_needs_sc = false;
                function<void(Node *)> scan_sc = [&](Node *x) {
                    if (!x || rhs_needs_sc) return;
                    if (Is<InlineBlock>(x) || Is<IfExpr>(x) || Is<MatchExpr>(x) || Is<EarlyBlock>(x)) { rhs_needs_sc = true; return; }
                    RunChildren(x, scan_sc);
                };
                scan_sc(b->right);
                if (rhs_needs_sc) {
                    auto ls = Expr(b->left);
                    auto tmp = cat("_sc_", ntmp++);
                    IndentTo(stmt_pre); Append(stmt_pre, "bool ", tmp, " = (", ls, ");\n");
                    IndentTo(stmt_pre); Append(stmt_pre, b->op == T_ANDAND ? "if (" : "if (!", tmp, ") {\n");
                    ind++;
                    string saved_pre = std::move(stmt_pre);
                    stmt_pre.clear();
                    auto rs = Expr(b->right);
                    string rhs_pre = std::move(stmt_pre);
                    stmt_pre = std::move(saved_pre);
                    stmt_pre += rhs_pre;
                    IndentTo(stmt_pre); Append(stmt_pre, tmp, " = (", rs, ");\n");
                    ind--;
                    IndentTo(stmt_pre); stmt_pre += "}\n";
                    return tmp;
                }
            }
            auto ls = Expr(b->left);
            bool prev_cr = in_cond_rhs;
            if (b->op == T_ANDAND || b->op == T_OROR) in_cond_rhs = true;
            auto rs = Expr(b->right);
            in_cond_rhs = prev_cr;
            auto lt = ExprTy(b->left), rt = ExprTy(b->right);
            if (b->op == T_SHL || b->op == T_SHR) {
                return cat("(", ls, b->op == T_SHL ? " << " : " >> ", "(uint(", rs, ") & 31u))");
            }
            if (b->op != T_ANDAND && b->op != T_OROR && lt != rt) {
                string ut = (lt == "float" || rt == "float") ? "float"
                          : (lt == "uint" && rt == "uint") ? "uint"
                          : (b->exprtype && b->exprtype->kind == TY_INT && GlslTy(b->exprtype) == "uint") ? "uint"
                          : (lt == "int" || rt == "int") ? "int" : "uint";
                if (lt != ut) ls = cat(ut, "(", ls, ")");
                if (rt != ut) rs = cat(ut, "(", rs, ")");
                lt = rt = ut;
            }
            if (b->op == T_MOD && lt == "int") {
                uses_emod = true;
                return cat("_gs_emod(", ls, ", ", rs, ")");
            }
            const char *op = b->op == T_PLUS ? "+" : b->op == T_MINUS ? "-" : b->op == T_MUL ? "*" :
                             b->op == T_DIV ? "/" : b->op == T_MOD ? "%" : b->op == T_BITAND ? "&" :
                             b->op == T_BITOR ? "|" : b->op == T_XOR ? "^" :
                             b->op == T_EQ ? "==" : b->op == T_NEQ ? "!=" :
                             b->op == T_LT ? "<" : b->op == T_LTEQ ? "<=" : b->op == T_GT ? ">" :
                             b->op == T_GTEQ ? ">=" : b->op == T_ANDAND ? "&&" : "||";
            return cat("(", ls, " ", op, " ", rs, ")");
        }
        if (auto ie = Is<IfExpr>(n); ie && ie->exprtype && ie->exprtype->kind != TY_VOID && ie->elseb) {
            if (ie->lowered) return Expr(ie->lowered);
            auto eb = Is<Block>(ie->elseb);
            auto rt = GlslTy(ie->exprtype);
            if (!in_cond_rhs) {
                auto tmp = cat("_ifv_", ntmp++);
                auto cond_s = Expr(ie->cond);
                IndentTo(stmt_pre); Append(stmt_pre, rt, " ", tmp, " = ", ZeroLit(rt), ";\n");
                IndentTo(stmt_pre); Append(stmt_pre, "if (", cond_s, ") {\n");
                ind++; stmt_pre += CaptureBlock(ie->thenb, &tmp, &rt); ind--;
                IndentTo(stmt_pre); stmt_pre += "} else {\n";
                ind++;
                if (eb) {
                    stmt_pre += CaptureBlock(eb, &tmp, &rt);
                } else {
                    string sp = std::move(stmt_pre); stmt_pre.clear();
                    auto ev = Expr(ie->elseb);
                    if (ExprTy(ie->elseb) != rt) ev = cat(rt, "(", ev, ")");
                    string sub_pre = std::move(stmt_pre); stmt_pre = std::move(sp);
                    stmt_pre += sub_pre;
                    IndentTo(stmt_pre); Append(stmt_pre, tmp, " = ", ev, ";\n");
                }
                ind--;
                IndentTo(stmt_pre); stmt_pre += "}\n";
                return tmp;
            }
            if (!ie->thenb->stmts.empty() || !ie->thenb->tail || (eb && (!eb->stmts.empty() || !eb->tail))) {
                Fail(n->line, "gpu_glsl: block if-expr inside short-circuit RHS");
                return "0u";
            }
            auto tn = ie->thenb->tail, en = eb ? eb->tail : ie->elseb;
            auto ts = Expr(tn), es = Expr(en);
            if (ExprTy(tn) != rt) ts = cat(rt, "(", ts, ")");
            if (ExprTy(en) != rt) es = cat(rt, "(", es, ")");
            return cat("(", Expr(ie->cond), " ? ", ts, " : ", es, ")");
        }
        if (auto me = Is<MatchExpr>(n)) {
            if (in_cond_rhs) { Fail(n->line, "gpu_glsl: match expression inside short-circuit RHS"); return "0u"; }
            if (me->lowered) return Expr(me->lowered);
            auto rt = GlslTy(me->exprtype);
            auto tmp = cat("_mv_", ntmp++);
            IndentTo(stmt_pre); Append(stmt_pre, rt, " ", tmp, " = ", ZeroLit(rt), ";\n");
            stmt_pre += EmitMatchTo(me, &tmp, &rt);
            return tmp;
        }
        if (auto eb = Is<EarlyBlock>(n)) {
            if (in_cond_rhs) { Fail(n->line, "gpu_glsl: early block inside short-circuit RHS"); return "0u"; }
            bool has_val = eb->exprtype && eb->exprtype->kind != TY_VOID;
            auto rt = has_val ? GlslTy(eb->exprtype) : string("uint");
            auto tmp = has_val ? cat("_ebv_", ntmp++) : string("");
            auto lp = cat("_ebl_", ntmp++);
            if (has_val) { IndentTo(stmt_pre); Append(stmt_pre, rt, " ", tmp, " = ", ZeroLit(rt), ";\n"); }
            IndentTo(stmt_pre); Append(stmt_pre, "for (int ", lp, " = 0; ", lp, " < 1; ", lp, "++) {\n");
            scope_stack.push_back(eb->pm_block ? SK_PM : SK_EARLY);
            eb_scopes.push_back({ tmp, rt, has_val, (int)scope_stack.size(), eb->pm_block, nullptr });
            ind++;
            stmt_pre += CaptureBlock(eb->body, has_val ? &tmp : nullptr, has_val ? &rt : nullptr);
            ind--;
            eb_scopes.pop_back();
            scope_stack.pop_back();
            IndentTo(stmt_pre); stmt_pre += "}\n";
            return has_val ? tmp : "0u";
        }
        if (auto ib = Is<InlineBlock>(n)) {
            if (in_cond_rhs) { Fail(n->line, "gpu_glsl: inline block inside short-circuit RHS"); return "0u"; }
            if (!ib->body) return "0u";
            bool has_val = ib->exprtype && ib->exprtype->kind != TY_VOID;
            auto rt = has_val ? GlslTy(ib->exprtype) : string("uint");
            auto tmp = has_val ? cat("_ibv_", ntmp++) : string("");
            auto lp = cat("_ibl_", ntmp++);
            if (has_val) { IndentTo(stmt_pre); Append(stmt_pre, rt, " ", tmp, " = ", ZeroLit(rt), ";\n"); }
            IndentTo(stmt_pre); Append(stmt_pre, "for (int ", lp, " = 0; ", lp, " < 1; ", lp, "++) {\n");
            scope_stack.push_back(SK_INLINE);
            ib_scopes.push_back({ tmp, rt, has_val, (int)scope_stack.size(), false, ib->spec });
            ind++;
            stmt_pre += CaptureBlock(ib->body, has_val ? &tmp : nullptr, has_val ? &rt : nullptr);
            ind--;
            ib_scopes.pop_back();
            scope_stack.pop_back();
            IndentTo(stmt_pre); stmt_pre += "}\n";
            return has_val ? tmp : "0u";
        }
        if (auto c = Is<Call>(n)) {
            if (IsGpuCall(c, "gid_x")) return "gl_GlobalInvocationID.x";
            if (IsGpuCall(c, "gid_y")) return "gl_GlobalInvocationID.y";
            if (IsGpuCall(c, "tid_x")) return "gl_LocalInvocationID.x";
            if (IsGpuCall(c, "tid_y")) return "gl_LocalInvocationID.y";
            if (IsGpuCall(c, "bid_x")) return "gl_WorkGroupID.x";
            if (IsGpuCall(c, "bid_y")) return "gl_WorkGroupID.y";
            if (IsGpuCall(c, "bdim_x")) return cat((uint32_t)cur_bx, "u");
            if (IsGpuCall(c, "bdim_y")) return cat((uint32_t)cur_by, "u");
            if (IsGpuCall(c, "workgroup_barrier")) return "barrier()";
            if (IsGpuCall(c, "popcount_u32") && c->args.size() == 1)
                return cat("uint(bitCount(uint(", Expr(c->args[0]), ")))");
            // Statement-level hoisted 32-bit atomics (100% cute_spirv SPIR-V + HLSL + MSL safe).
            if ((IsGpuCall(c, "atomic_add_u32") || IsGpuCall(c, "atomic_or_u32")) && c->args.size() == 3) {
                if (in_cond_rhs) { Fail(n->line, "gpu_glsl: GPU atomic inside short-circuit RHS is not supported"); return "0u"; }
                auto buf = Expr(c->args[0]);
                auto idx = Expr(c->args[1]);
                auto val = Expr(c->args[2]);
                auto tmp = cat("_at_", ntmp++);
                const char *fnm = IsGpuCall(c, "atomic_add_u32") ? "atomicAdd" : "atomicOr";
                IndentTo(stmt_pre);
                Append(stmt_pre, "uint ", tmp, " = ", fnm, "(", buf, "[uint(", idx, ")], uint(", val, "));\n");
                return tmp;
            }
            if (IsGpuCall(c, "atomic_cas_u32") && c->args.size() == 4) {
                if (in_cond_rhs) { Fail(n->line, "gpu_glsl: GPU atomic inside short-circuit RHS is not supported"); return "0u"; }
                auto buf = Expr(c->args[0]);
                auto idx = Expr(c->args[1]);
                auto exp = Expr(c->args[2]);
                auto des = Expr(c->args[3]);
                auto tmp = cat("_at_", ntmp++);
                IndentTo(stmt_pre);
                Append(stmt_pre, "uint ", tmp, " = atomicCompSwap(", buf, "[uint(", idx, ")], uint(", exp, "), uint(", des, "));\n");
                return tmp;
            }
            if (IsGpuCall(c, "atomic_load_u32") && c->args.size() == 2) {
                auto bid = Is<Ident>(c->args[0]);
                auto at = (bid && bid->vdef && bid->vdef->type) ? bid->vdef->type : c->args[0]->exprtype;
                bool is_ro = at && at->kind == TY_SLICE && (at->cq || (at->sub && at->sub->cq));
                auto buf = Expr(c->args[0]);
                auto idx = Expr(c->args[1]);
                if (is_ro)
                    return cat("uint(", buf, "[uint(", idx, ")])");
                if (in_cond_rhs) { Fail(n->line, "gpu_glsl: GPU atomic inside short-circuit RHS is not supported"); return "0u"; }
                auto tmp = cat("_at_", ntmp++);
                IndentTo(stmt_pre);
                Append(stmt_pre, "uint ", tmp, " = atomicOr(", buf, "[uint(", idx, ")], 0u);\n");
                return tmp;
            }
            if (IsGpuCall(c, "dp4a_s32") && c->args.size() == 3) {
                uses_dp4a = true;
                auto av = Expr(c->args[0]);
                auto bv = Expr(c->args[1]);
                auto cv = Expr(c->args[2]);
                return cat("_gs_dp4a_s32(uint(", av, "), uint(", bv, "), int(", cv, "))");
            }
            if (IsGpuCall(c, "warp_alloc_u32") && c->args.size() == 3) {
                if (in_cond_rhs) { Fail(n->line, "gpu_glsl: warp_alloc_u32 inside short-circuit RHS is not supported"); return "0u"; }
                uses_warp_alloc = true;
                auto buf = Expr(c->args[0]);
                auto idx = Expr(c->args[1]);
                auto act = Expr(c->args[2]);
                int id = ntmp++;
                auto tmp = cat("_wa_res_", id);
                IndentTo(stmt_pre); Append(stmt_pre, "uint ", tmp, " = 4294967295u;\n");
                IndentTo(stmt_pre); stmt_pre += "{\n"; ind++;
                IndentTo(stmt_pre); Append(stmt_pre, "bool _wa_act_", id, " = ", act, ";\n");
                IndentTo(stmt_pre); Append(stmt_pre, "uint _wa_idx_", id, " = uint(", idx, ");\n");
                IndentTo(stmt_pre); stmt_pre += "if (gl_LocalInvocationIndex == 0u) { _g_wa_cnt = 0u; }\n";
                IndentTo(stmt_pre); stmt_pre += "barrier();\n";
                IndentTo(stmt_pre); Append(stmt_pre, "uint _wa_off_", id, " = 0u;\n");
                IndentTo(stmt_pre); Append(stmt_pre, "if (_wa_act_", id, ") { _wa_off_", id, " = atomicAdd(_g_wa_cnt, 1u); }\n");
                IndentTo(stmt_pre); stmt_pre += "barrier();\n";
                IndentTo(stmt_pre); stmt_pre += "if (gl_LocalInvocationIndex == 0u) {\n"; ind++;
                IndentTo(stmt_pre); Append(stmt_pre, "uint _wa_tot_", id, " = _g_wa_cnt;\n");
                IndentTo(stmt_pre); Append(stmt_pre, "if (_wa_tot_", id, " > 0u) { _g_wa_base = atomicAdd(", buf, "[_wa_idx_", id, "], _wa_tot_", id, "); }\n");
                IndentTo(stmt_pre); stmt_pre += "else { _g_wa_base = 0u; }\n";
                ind--; IndentTo(stmt_pre); stmt_pre += "}\n";
                IndentTo(stmt_pre); stmt_pre += "barrier();\n";
                IndentTo(stmt_pre); Append(stmt_pre, "if (_wa_act_", id, ") { ", tmp, " = _g_wa_base + _wa_off_", id, "; }\n");
                ind--; IndentTo(stmt_pre); stmt_pre += "}\n";
                return tmp;
            }
            if (IsMathCall(c, "sqrt") && c->args.size() == 1) return cat("sqrt(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "rsqrt") && c->args.size() == 1) return cat("inversesqrt(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "sin") && c->args.size() == 1) return cat("sin(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "cos") && c->args.size() == 1) return cat("cos(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "exp") && c->args.size() == 1) return cat("exp(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "exp2") && c->args.size() == 1) return cat("exp2(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "log2") && c->args.size() == 1) return cat("log2(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "floor") && c->args.size() == 1) return cat("floor(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "ceil") && c->args.size() == 1) return cat("ceil(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "fract") && c->args.size() == 1) return cat("fract(", Expr(c->args[0]), ")");
            if (IsMathCall(c, "abs") && c->args.size() == 1) {
                if (GlslTy(c->exprtype) == "uint") return Expr(c->args[0]);
                return cat("abs(", Expr(c->args[0]), ")");
            }
            if (IsMathCall(c, "min") && c->args.size() == 2) {
                auto rt = GlslTy(c->exprtype);
                auto a = Expr(c->args[0]), b = Expr(c->args[1]);
                if (ExprTy(c->args[0]) != rt) a = cat(rt, "(", a, ")");
                if (ExprTy(c->args[1]) != rt) b = cat(rt, "(", b, ")");
                return cat("min(", a, ", ", b, ")");
            }
            if (IsMathCall(c, "max") && c->args.size() == 2) {
                auto rt = GlslTy(c->exprtype);
                auto a = Expr(c->args[0]), b = Expr(c->args[1]);
                if (ExprTy(c->args[0]) != rt) a = cat(rt, "(", a, ")");
                if (ExprTy(c->args[1]) != rt) b = cat(rt, "(", b, ")");
                return cat("max(", a, ", ", b, ")");
            }
            if (IsMathCall(c, "clamp") && c->args.size() == 3) {
                auto rt = GlslTy(c->exprtype);
                auto x = Expr(c->args[0]), lo = Expr(c->args[1]), hi = Expr(c->args[2]);
                if (ExprTy(c->args[0]) != rt) x = cat(rt, "(", x, ")");
                if (ExprTy(c->args[1]) != rt) lo = cat(rt, "(", lo, ")");
                if (ExprTy(c->args[2]) != rt) hi = cat(rt, "(", hi, ")");
                return cat("clamp(", x, ", ", lo, ", ", hi, ")");
            }
            if (IsMathCall(c, "mul_add") && c->args.size() == 3)
                return cat("fma(", Expr(c->args[0]), ", ", Expr(c->args[1]), ", ", Expr(c->args[2]), ")");
            if (c->builtin == B_LEN && c->args.size() == 1) {
                string lres;
                if (TryLenExpr(c->args[0], lres)) return lres;
            }
            if (c->builtin == B_SELECT && c->args.size() == 3) {
                if (IsWide64(c->exprtype)) {
                    Fail(n->line, "gpu_glsl: 64-bit select() is not supported in GLSL/SPIR-V kernels");
                    return "0u";
                }
                auto rt = GlslTy(c->exprtype);
                auto cs = Expr(c->args[0]);
                auto ts = Expr(c->args[1]), es = Expr(c->args[2]);
                if (ExprTy(c->args[1]) != rt) ts = cat(rt, "(", ts, ")");
                if (ExprTy(c->args[2]) != rt) es = cat(rt, "(", es, ")");
                return cat("(", cs, " ? ", ts, " : ", es, ")");
            }
            if (c->spec && helper_syms.count(c->spec)) {
                string call = cat(helper_syms[c->spec], "(");
                for (size_t i = 0; i < c->args.size(); i++) {
                    if (i > 0) call += ", ";
                    auto as = Expr(c->args[i]);
                    auto pt = i < c->spec->params.size() ? GlslTy(c->spec->params[i]->type) : ExprTy(c->args[i]);
                    if (ExprTy(c->args[i]) != pt) as = cat(pt, "(", as, ")");
                    call += as;
                }
                call += ")";
                return call;
            }
            Fail(n->line, cat("gpu_glsl: unsupported call `", c->spec ? string(c->spec->sf->qname) : string("builtin"), "`"));
            return "0u";
        }
        Fail(n->line, "gpu_glsl: unsupported expression node");
        return "0u";
    }

    void Stmt(Node *st) {
        if (!st || bad) return;
        if (auto vd = Is<VarDecl>(st)) {
            for (size_t i = 0; i < vd->defs.size(); i++) {
                auto def = vd->defs[i];
                if (smem_info.count(def)) continue; // Declared at file scope as `shared`.
                if (IsWide64(def->type)) {
                    Fail(vd->line, cat("gpu_glsl: 64-bit local `", def->name, "` is not supported in GLSL/SPIR-V kernels"));
                    return;
                }
                if (def->type && def->type->kind == TY_SLICE) {
                    if (i < vd->inits.size() && vd->inits[i]) {
                        auto sn = ResolveSliceName(vd->inits[i]);
                        if (!sn.empty()) { slice_alias[def] = sn; continue; }
                    }
                    Fail(vd->line, cat("gpu_glsl: slice local `", def->name, "` must alias a slice parameter"));
                    return;
                }
                auto dt = GlslTy(def->type);
                string rhs;
                if (i < vd->inits.size() && vd->inits[i]) {
                    rhs = Expr(vd->inits[i]);
                    if (ExprTy(vd->inits[i]) != dt) rhs = cat(dt, "(", rhs, ")");
                } else {
                    rhs = ZeroLit(dt);
                }
                FlushPre();
                Indent();
                Append(out, dt, " ", VarName(def), " = ", rhs, ";\n");
            }
            return;
        }
        if (auto a = Is<Assign>(st)) {
            auto lv = Expr(a->lval), rv = Expr(a->rhs);
            auto lt = ExprTy(a->lval), rt = ExprTy(a->rhs);
            FlushPre();
            if (a->op == T_MODEQ) {
                Indent();
                if (lt == "int") {
                    uses_emod = true;
                    if (rt != "int") rv = cat("int(", rv, ")");
                    Append(out, lv, " = _gs_emod(", lv, ", ", rv, ");\n");
                } else {
                    if (rt != lt) rv = cat(lt, "(", rv, ")");
                    Append(out, lv, " %= ", rv, ";\n");
                }
                return;
            }
            const char *op = a->op == T_ASSIGN ? "=" : a->op == T_PLUSEQ ? "+=" :
                             a->op == T_MINUSEQ ? "-=" : a->op == T_MULEQ ? "*=" :
                             a->op == T_DIVEQ ? "/=" : a->op == T_ANDEQ ? "&=" :
                             a->op == T_OREQ ? "|=" : a->op == T_XOREQ ? "^=" :
                             a->op == T_SHLEQ ? "<<=" : a->op == T_SHREQ ? ">>=" : nullptr;
            if (!op) { Fail(a->line, "gpu_glsl: unsupported compound assignment"); return; }
            Indent();
            if (a->op == T_SHLEQ || a->op == T_SHREQ) rv = cat("(uint(", rv, ") & 31u)");
            else if (lt != rt) rv = cat(lt, "(", rv, ")");
            Append(out, lv, " ", op, " ", rv, ";\n");
            return;
        }
        if (auto inc = Is<IncDec>(st)) {
            auto lv = Expr(inc->lval);
            FlushPre();
            Indent();
            Append(out, lv, inc->op == T_INC ? "++;\n" : "--;\n");
            return;
        }
        if (auto ie = Is<IfExpr>(st)) {
            if (ie->lowered) { Stmt(ie->lowered); return; }
            auto cs = Expr(ie->cond);
            FlushPre();
            Indent(); Append(out, "if (", cs, ") {\n");
            ind++; BlockOut(ie->thenb); ind--;
            if (ie->elseb) {
                Indent(); out += "} else {\n";
                ind++;
                if (auto eb = Is<Block>(ie->elseb)) BlockOut(eb);
                else Stmt(ie->elseb);
                ind--;
            }
            Indent(); out += "}\n";
            return;
        }
        if (auto me = Is<MatchExpr>(st)) {
            out += EmitMatchTo(me, nullptr, nullptr);
            return;
        }
        if (auto eb = Is<EarlyBlock>(st)) {
            auto lp = cat("_ebl_", ntmp++);
            Indent(); Append(out, "for (int ", lp, " = 0; ", lp, " < 1; ", lp, "++) {\n");
            scope_stack.push_back(eb->pm_block ? SK_PM : SK_EARLY);
            eb_scopes.push_back({ "", "", false, (int)scope_stack.size(), eb->pm_block, nullptr });
            ind++; BlockOut(eb->body); ind--;
            eb_scopes.pop_back();
            scope_stack.pop_back();
            Indent(); out += "}\n";
            return;
        }
        if (auto w = Is<While>(st)) {
            bool prev_cr = in_cond_rhs; in_cond_rhs = true;
            auto cs = Expr(w->cond);
            in_cond_rhs = prev_cr;
            FlushPre();
            Indent(); Append(out, "while (", cs, ") {\n");
            scope_stack.push_back(SK_LOOP);
            ind++; BlockOut(w->body); ind--;
            scope_stack.pop_back();
            Indent(); out += "}\n";
            return;
        }
        if (auto lp = Is<LoopExpr>(st)) {
            if (lp->exprtype && lp->exprtype->kind != TY_VOID) {
                Fail(lp->line, "gpu_glsl: value-returning `loop` expression is not supported in GPU kernels");
                return;
            }
            Indent(); out += "while (true) {\n";
            scope_stack.push_back(SK_LOOP);
            ind++; BlockOut(lp->body); ind--;
            scope_stack.pop_back();
            Indent(); out += "}\n";
            return;
        }
        if (auto fl = Is<ForLoop>(st)) {
            auto rng = Is<RangeExpr>(fl->iter);
            if (!fl->vdef || !rng) {
                Fail(fl->line, "gpu_glsl: only range `for i in start..end` loops are supported in GPU kernels");
                return;
            }
            auto vt = GlslTy(fl->vdef->type);
            auto vn = VarName(fl->vdef);
            auto endv = cat("_end_", ntmp++);
            auto his = Expr(rng->hi);
            auto los = Expr(rng->lo);
            FlushPre();
            Indent();
            Append(out, vt, " ", endv, " = ", vt, "(", his, ");\n");
            Indent();
            Append(out, "for (", vt, " ", vn, " = ", vt, "(", los, "); ",
                   vn, " < ", endv, "; ", vn, "++) {\n");
            scope_stack.push_back(SK_LOOP);
            ind++; BlockOut(fl->body); ind--;
            scope_stack.pop_back();
            Indent(); out += "}\n";
            return;
        }
        if (auto ib = Is<InlineBlock>(st)) {
            auto lp = cat("_ibl_", ntmp++);
            Indent(); Append(out, "for (int ", lp, " = 0; ", lp, " < 1; ", lp, "++) {\n");
            scope_stack.push_back(SK_INLINE);
            ib_scopes.push_back({ "", "", false, (int)scope_stack.size(), false, ib->spec });
            ind++; BlockOut(ib->body); ind--;
            ib_scopes.pop_back();
            scope_stack.pop_back();
            Indent(); out += "}\n";
            return;
        }
        if (auto br = Is<Break>(st)) {
            int cur_depth = (int)scope_stack.size();
            if (br->val) {
                if (eb_scopes.empty() || cur_depth != eb_scopes.back().target_depth) {
                    Fail(br->line, "gpu_glsl: value break across inner loop/block is not supported");
                    return;
                }
                if (eb_scopes.back().has_val) {
                    auto bv = Expr(br->val);
                    if (ExprTy(br->val) != eb_scopes.back().ty) bv = cat(eb_scopes.back().ty, "(", bv, ")");
                    FlushPre();
                    Indent(); Append(out, eb_scopes.back().var, " = ", bv, ";\n");
                }
            } else if (br->pm_exit) {
                if (eb_scopes.empty() || !eb_scopes.back().pm_block || cur_depth != eb_scopes.back().target_depth) {
                    Fail(br->line, "gpu_glsl: pattern-match exit across inner loop is not supported");
                    return;
                }
            } else {
                if (scope_stack.empty() || (scope_stack.back() != SK_LOOP && scope_stack.back() != SK_EARLY)) {
                    Fail(br->line, "gpu_glsl: break across pattern-match/inline block is not supported");
                    return;
                }
            }
            Indent(); out += "break;\n";
            return;
        }
        if (Is<Continue>(st)) {
            if (scope_stack.empty() || scope_stack.back() != SK_LOOP) {
                Fail(st->line, "gpu_glsl: continue across early/inline block is not supported");
                return;
            }
            Indent(); out += "continue;\n";
            return;
        }
        if (auto r = Is<Return>(st)) {
            if (!ib_scopes.empty()) {
                if (r->targetspec && ib_scopes.back().spec && r->targetspec != ib_scopes.back().spec) {
                    Fail(r->line, "gpu_glsl: non-local return out of inlined helper is not supported");
                    return;
                }
                if ((int)scope_stack.size() != ib_scopes.back().target_depth) {
                    Fail(r->line, "gpu_glsl: return inside loop/nested block within inlined helper is not supported");
                    return;
                }
                if (!r->vals.empty() && r->vals[0] && ib_scopes.back().has_val) {
                    auto rv = Expr(r->vals[0]);
                    if (ExprTy(r->vals[0]) != ib_scopes.back().ty) rv = cat(ib_scopes.back().ty, "(", rv, ")");
                    FlushPre();
                    Indent(); Append(out, ib_scopes.back().var, " = ", rv, ";\n");
                }
                Indent(); out += "break;\n";
                return;
            }
            if (!r->vals.empty() && r->vals[0]) {
                auto rv = Expr(r->vals[0]);
                if (!cur_ret_ty.empty() && cur_ret_ty != "void" && ExprTy(r->vals[0]) != cur_ret_ty)
                    rv = cat(cur_ret_ty, "(", rv, ")");
                FlushPre();
                Indent(); Append(out, "return ", rv, ";\n");
            } else {
                Indent(); out += "return;\n";
            }
            return;
        }
        if (auto b = Is<Block>(st)) { BlockOut(b); return; }
        auto es = Expr(st);
        FlushPre();
        if (!es.empty()) { Indent(); Append(out, es, ";\n"); }
    }

    void BlockOut(Block *b) {
        if (!b || bad) return;
        for (auto st : b->stmts) Stmt(st);
        if (b->tail) Stmt(b->tail);
    }

    void CollectHelpers(FnSpec *root) {
        set<FnSpec *> visiting, visited;
        function<void(FnSpec *)> dfs = [&](FnSpec *cur_sp) {
            if (!cur_sp || !cur_sp->body || bad) return;
            function<void(Node *)> scan = [&](Node *x) {
                if (!x || bad) return;
                if (auto c = Is<Call>(x)) {
                    if (c->spec && c->spec->body && !c->spec->sf->isextern &&
                        c->spec->sf->ns != "gpu" && c->spec->sf->ns != "math" &&
                        !IsGpuMathBuiltin(c)) {
                        auto hsp = c->spec;
                        if (visiting.count(hsp)) {
                            Fail(c->line, cat("gpu_glsl: recursive helper `", hsp->sf->qname, "` is not supported"));
                            return;
                        }
                        if (!visited.count(hsp)) {
                            visiting.insert(hsp);
                            dfs(hsp);
                            visiting.erase(hsp);
                            visited.insert(hsp);
                            helper_syms[hsp] = cat("_gh_", helper_order.size());
                            helper_order.push_back(hsp);
                        }
                    }
                }
                RunChildren(x, scan);
            };
            scan(cur_sp->body);
        };
        dfs(root);
    }

    string EmitHelpersSrc() {
        string hsrc;
        for (auto hsp : helper_order) {
            if (bad) return "";
            if (hsp->rets.size() > 1) {
                Fail(hsp->sf->line, cat("gpu_glsl: multi-return helper `", hsp->sf->qname, "` is not supported"));
                return "";
            }
            string rty = hsp->rets.empty() ? "void" : GlslTy(hsp->rets[0]);
            if (!hsp->rets.empty() && IsWide64(hsp->rets[0])) {
                Fail(hsp->sf->line, cat("gpu_glsl: 64-bit return helper `", hsp->sf->qname, "` is not supported"));
                return "";
            }
            auto saved_vn = std::move(var_names);
            auto saved_uvn = std::move(used_var_names);
            var_names.clear(); used_var_names.clear();
            Append(hsrc, rty, " ", helper_syms[hsp], "(");
            for (size_t i = 0; i < hsp->params.size(); i++) {
                auto hp = hsp->params[i];
                if (hp->type->kind == TY_SLICE || IsWide64(hp->type)) {
                    Fail(hsp->sf->line, cat("gpu_glsl: helper `", hsp->sf->qname, "` param `", hp->name, "` must be 32-bit scalar"));
                    return "";
                }
                if (i > 0) hsrc += ", ";
                Append(hsrc, GlslTy(hp->type), " ", VarName(hp));
            }
            hsrc += ") {\n";
            string saved_out = std::move(out); out.clear();
            string saved_pre = std::move(stmt_pre); stmt_pre.clear();
            string saved_ret = std::move(cur_ret_ty); cur_ret_ty = rty;
            int saved_ind = ind; ind = 1;
            EmitBlockWithSink(hsp->body, nullptr, nullptr, &rty);
            hsrc += out;
            hsrc += "}\n\n";
            out = std::move(saved_out);
            stmt_pre = std::move(saved_pre);
            cur_ret_ty = std::move(saved_ret);
            ind = saved_ind;
            var_names = std::move(saved_vn);
            used_var_names = std::move(saved_uvn);
        }
        return hsrc;
    }

    string EmitKernel(FnSpec *fn, int bx, int by, int bz) {
        cur_bx = bx; cur_by = by;
        string hdr;
        Append(hdr, "#version 450\nlayout(local_size_x = ", bx, ", local_size_y = ", by,
               ", local_size_z = ", bz, ") in;\n\n");
        int ro_bind = 0, rw_bind = 0;
        string ubo;
        auto used_cols = CollectGpuUsedCols(fn);
        var_names.clear(); used_var_names.clear(); uses_dp4a = false;
        for (auto p : fn->params) {
            auto pnm = GlslId(p->name);
            var_names[p] = pnm;
            used_var_names.insert(pnm);
            auto t = p->type;
            if (t->kind == TY_SLICE && t->sub) {
                bool ro = t->cq || t->sub->cq;
                if (t->sub->kind == TY_STRUCT && t->sub->struc->st->issoa && t->sub->struc->inst) {
                    auto si = t->sub->struc->inst;
                    auto ucit = used_cols.find(p);
                    for (size_t fi = 0; fi < si->st->fields.size(); fi++) {
                        if (ucit == used_cols.end() || !ucit->second.count((int)fi)) continue;
                        if (!IsGlslBufElem(si->ftypes[fi])) {
                            Fail(fn->sf->line, cat("gpu_glsl: SoA field `", si->st->fields[fi].name, "` must be 32-bit scalar (f32/u32/i32) for std430"));
                            return "";
                        }
                        auto fnm = string(si->st->fields[fi].name);
                        Append(hdr, "layout(std430, set = ", ro ? 0 : 1, ", binding = ",
                               ro ? ro_bind++ : rw_bind++, ") ", ro ? "readonly restrict " : "restrict ",
                               "buffer Buf_", p->name, "_col_", fnm, " { ", GlslTy(si->ftypes[fi]),
                               " ", GlslId(p->name), "_col_", fnm, "[]; };\n");
                    }
                } else {
                    if (!IsGlslBufElem(t->sub)) {
                        Fail(fn->sf->line, cat("gpu_glsl: buffer `", p->name, "` element type must be 32-bit scalar (f32/u32/i32) for std430"));
                        return "";
                    }
                    Append(hdr, "layout(std430, set = ", ro ? 0 : 1, ", binding = ",
                           ro ? ro_bind++ : rw_bind++, ") ", ro ? "readonly restrict " : "restrict ",
                           "buffer Buf_", p->name, " { ", GlslTy(t->sub), " ", GlslId(p->name), "[]; };\n");
                }
                Append(ubo, "    uint ", GlslId(p->name), "__len;\n");
                used_var_names.insert(cat(GlslId(p->name), "__len"));
            } else {
                if (!IsGlslBufElem(t) && !Ast::IsGpuUnitEnum(t)) {
                    Fail(fn->sf->line, cat("gpu_glsl: uniform param `", p->name, "` must be 32-bit scalar (f32/u32/i32) for std140"));
                    return "";
                }
                Append(ubo, "    ", GlslTy(t), " ", GlslId(p->name), ";\n");
            }
        }
        if (!ubo.empty())
            Append(hdr, "layout(std140, set = 2, binding = 0) uniform Params {\n", ubo, "};\n\n");
        if (ro_bind + rw_bind + (ubo.empty() ? 0 : 1) > 31) {
            Fail(fn->sf->line, "gpu_glsl: kernel exceeds 31-buffer portable/Metal binding limit");
            return "";
        }

        // Hoist SharedTile<T, N> locals to GLSL `shared` declarations.
        int64_t glsl_smem_bytes = 0;
        function<void(Node *)> collect_smem = [&](Node *n) {
            if (!n || bad) return;
            if (auto vd = Is<VarDecl>(n)) {
                for (auto def : vd->defs) {
                    TypeExpr *elem = nullptr; int64_t cnt = 0;
                    if (Ast::IsSharedTileType(def->type, &elem, &cnt)) {
                        if (!IsGlslBufElem(elem)) {
                            Fail(vd->line, cat("gpu_glsl: SharedTile `", def->name, "` element must be 32-bit scalar (f32/u32/i32)"));
                            return;
                        }
                        if (cnt < 0 || cnt > (INT64_MAX - glsl_smem_bytes) / 4) {
                            Fail(vd->line, "gpu_glsl: SharedTile size overflows 32768-byte portable/Metal cap");
                            return;
                        }
                        glsl_smem_bytes += cnt * 4;
                        auto sym = cat("smem_", nsmem++);
                        smem_info[def] = { sym, cnt };
                        Append(hdr, "shared ", GlslTy(elem), " ", sym, "[", cnt, "];\n");
                    }
                }
            }
            RunChildren(n, collect_smem);
        };
        collect_smem(fn->body);
        CollectHelpers(fn);
        if (bad) return "";
        string hsrc = EmitHelpersSrc();
        if (bad) return "";
        out.clear(); stmt_pre.clear(); cur_ret_ty = "void"; ind = 1;
        BlockOut(fn->body);
        FlushPre();
        if (bad) return "";
        if (uses_emod) hdr += "int _gs_emod(int a, int b) { int r = a % b; return (r < 0) ? int(uint(r) + ((b < 0) ? (0u - uint(b)) : uint(b))) : r; }\n";
        if (uses_dp4a) hdr += "int _gs_dp4a_s32(uint a, uint b, int c) { int s0 = (int(a << 24u) >> 24) * (int(b << 24u) >> 24); int s1 = (int(a << 16u) >> 24) * (int(b << 16u) >> 24); int s2 = (int(a << 8u) >> 24) * (int(b << 8u) >> 24); int s3 = (int(a) >> 24) * (int(b) >> 24); return int(uint(c) + uint(s0 + s1 + s2 + s3)); }\n";
        if (uses_warp_alloc) {
            if (glsl_smem_bytes > INT64_MAX - 8) {
                Fail(fn->sf->line, "gpu_glsl: shared memory usage overflows 32768-byte portable/Metal cap");
                return "";
            }
            glsl_smem_bytes += 8;
            hdr += "shared uint _g_wa_cnt;\nshared uint _g_wa_base;\n";
        }
        if (glsl_smem_bytes > 32768) {
            Fail(fn->sf->line, cat("gpu_glsl: shared memory usage (", glsl_smem_bytes, " bytes) exceeds 32768-byte portable/Metal cap"));
            return "";
        }
        return cat(hdr, "\n", hsrc, "void main() {\n", out, "}\n");
    }

    // Stage 36C: Portable GLSL 450 workgroup tree reduction for Z3-verified `@monoid(id)`.
    // Matches PtxEmitter::EmitMonoidReduce semantics 1:1 (comm: coalesced grid-stride + seq tree;
    // assoc-only: contiguous chunk + order-preserving adjacent-pair tree; `g_gdim` = launched `gx`).
    string EmitMonoidReduceGlsl(FnSpec *fn, int64_t id_val, int block_x, bool is_comm) {
        auto pt = fn->params[0]->type;
        if (!pt || pt->kind != TY_INT || (pt->intstorage != IS_U32 && pt->intstorage != IS_I32)) {
            Fail(fn->sf->line, "gpu_bundle: @monoid reducer element type must be 32-bit u32/i32 for SPIR-V");
            return "";
        }
        string ty = GlslTy(pt);
        string id_lit = ty == "int" ? cat((int32_t)id_val) : cat((uint32_t)id_val, "u");
        CollectHelpers(fn);
        if (bad) return "";
        string hsrc = EmitHelpersSrc();
        if (bad) return "";

        // Emit combiner helper `_red_comb(ty a, ty b) -> ty`.
        var_names.clear(); used_var_names.clear();
        string p0n = VarName(fn->params[0]);
        string p1n = VarName(fn->params[1]);
        string comb = cat(ty, " _red_comb(", ty, " ", p0n,
                          ", ", ty, " ", p1n, ") {\n");
        out.clear(); stmt_pre.clear(); cur_ret_ty = ty; ind = 1;
        EmitBlockWithSink(fn->body, nullptr, nullptr, &ty);
        if (bad) return "";
        comb += out;
        comb += "}\n\n";

        string src;
        Append(src, "#version 450\nlayout(local_size_x = ", block_x, ", local_size_y = 1, local_size_z = 1) in;\n\n");
        Append(src, "layout(std430, set = 0, binding = 0) readonly restrict buffer Buf_in { ", ty, " g_in[]; };\n");
        Append(src, "layout(std430, set = 1, binding = 0) restrict buffer Buf_out { ", ty, " g_out[]; };\n");
        src += "layout(std140, set = 2, binding = 0) uniform Params {\n    uint g_n;\n    uint g_gdim;\n};\n\n";
        if (uses_emod) src += "int _gs_emod(int a, int b) { int r = a % b; return (r < 0) ? int(uint(r) + ((b < 0) ? (0u - uint(b)) : uint(b))) : r; }\n";
        Append(src, "shared ", ty, " smem_red[", block_x, "];\n\n", hsrc, comb);
        src += "void main() {\n";
        src += "    uint tid = gl_LocalInvocationID.x;\n";
        src += "    uint bid = gl_WorkGroupID.x;\n";
        Append(src, "    uint bdim = ", block_x, "u;\n");
        src += "    uint gdim = (g_gdim > 0u) ? g_gdim : 1u;\n";
        src += "    uint gid = bid * bdim + tid;\n";
        src += "    uint tot = gdim * bdim;\n";
        Append(src, "    ", ty, " acc = ", id_lit, ";\n");
        src += "    if (g_n > 0u) {\n";
        if (is_comm) {
            src += "        for (uint idx = gid; idx < g_n; idx += tot) {\n";
            src += "            acc = _red_comb(acc, g_in[idx]);\n";
            src += "            if (g_n - idx <= tot) { break; }\n";
            src += "        }\n";
        } else {
            src += "        uint ept = ((g_n - 1u) / tot) + 1u;\n";
            src += "        uint start = gid * ept;\n";
            src += "        if (gid <= (g_n - 1u) / ept) {\n";
            src += "            uint end = (g_n - start < ept) ? g_n : (start + ept);\n";
            src += "            for (uint idx = start; idx < end; idx++) {\n";
            src += "                acc = _red_comb(acc, g_in[idx]);\n";
            src += "            }\n";
            src += "        }\n";
        }
        src += "    }\n";
        src += "    smem_red[tid] = acc;\n";
        src += "    barrier();\n";
        if (is_comm) {
            Append(src, "    for (uint s = ", block_x / 2, "u; s > 0u; s >>= 1u) {\n");
            src += "        if (tid < s) { smem_red[tid] = _red_comb(smem_red[tid], smem_red[tid + s]); }\n";
            src += "        barrier();\n";
            src += "    }\n";
        } else {
            Append(src, "    for (uint s = 1u; s < ", block_x, "u; s <<= 1u) {\n");
            src += "        if ((tid & ((s << 1u) - 1u)) == 0u) { smem_red[tid] = _red_comb(smem_red[tid], smem_red[tid + s]); }\n";
            src += "        barrier();\n";
            src += "    }\n";
        }
        src += "    if (tid == 0u) { g_out[bid] = smem_red[0]; }\n";
        src += "}\n";
        return src;
    }
};

inline string BuildGpuBundleMeta(FnSpec *fn, bool is_reduce) {
    string meta;
    if (is_reduce) {
        // Matches EmitMonoidReduce ABI: [n: u32, auto gx: u32 ('G'), in_buf, out_buf].
        meta.push_back('S');
        meta.push_back('G');
        meta.push_back('r');
        meta.push_back('w');
        return meta;
    }
    auto used_cols = CollectGpuUsedCols(fn);
    for (auto p : fn->params) {
        auto t = p->type;
        if (t->kind == TY_SLICE && t->sub) {
            bool ro = t->cq || t->sub->cq;
            if (t->sub->kind == TY_STRUCT && t->sub->struc->st->issoa && t->sub->struc->inst) {
                auto si = t->sub->struc->inst;
                auto ucit = used_cols.find(p);
                vector<uint8_t> cols;
                for (size_t fi = 0; fi < si->st->fields.size(); fi++)
                    if (ucit != used_cols.end() && ucit->second.count((int)fi))
                        cols.push_back((uint8_t)fi);
                meta.push_back('A');
                meta.push_back(ro ? 1 : 0);
                meta.push_back((uint8_t)cols.size());
                for (auto c : cols) meta.push_back(c);
            } else {
                meta.push_back(ro ? 'R' : 'W');
            }
        } else if (IsWide64(t)) {
            meta.push_back('Q');
        } else {
            meta.push_back('S');
        }
    }
    return meta;
}

inline string PackGpuBundle(const string &ptx, const string &gshd, const string &meta,
                            int bx, int by, int bz, bool is_reduce, uint8_t param_count,
                            bool pure_elem = false) {
    auto push_u16 = [](string &s, uint16_t v) {
        s.push_back((char)(v & 0xff)); s.push_back((char)((v >> 8) & 0xff));
    };
    auto push_u32 = [](string &s, uint32_t v) {
        for (int k = 0; k < 4; k++) s.push_back((char)((v >> (k * 8)) & 0xff));
    };
    uint32_t hdr_sz = 44;
    uint32_t meta_off = hdr_sz;
    uint32_t meta_len = (uint32_t)meta.size();
    uint32_t ptx_off = (meta_off + meta_len + 3u) & ~3u;
    uint32_t ptx_len = (uint32_t)ptx.size();
    uint32_t gshd_off = (ptx_off + ptx_len + 3u) & ~3u;
    uint32_t gshd_len = (uint32_t)gshd.size();
    uint8_t flags = (is_reduce ? 1u : 0u) | (ptx_len ? 2u : 0u) | (gshd_len ? 4u : 0u) |
                    (pure_elem ? 8u : 0u);
    string b;
    b.reserve(gshd_off + gshd_len);
    b.append("GBDL", 4);
    push_u16(b, 1);
    b.push_back((char)flags);
    b.push_back((char)param_count);
    push_u32(b, (uint32_t)bx);
    push_u32(b, (uint32_t)by);
    push_u32(b, (uint32_t)bz);
    push_u32(b, ptx_off);
    push_u32(b, ptx_len);
    push_u32(b, gshd_off);
    push_u32(b, gshd_len);
    push_u32(b, meta_off);
    push_u32(b, meta_len);
    b.append(meta);
    while (b.size() < ptx_off) b.push_back(0);
    b.append(ptx);
    while (b.size() < gshd_off) b.push_back(0);
    b.append(gshd);
    return b;
}

} // namespace gpu_detail

inline void EmitGpuKernels(Ast &ast, const function<string(const string &, const string &)> &compile_comp) {
    map<const FnSpec *, GpuUniformInfo> uinfo_map;
    VerifyGpuAbortFree(ast, true, &uinfo_map);
    if (!ast.errors.empty()) return;
    ast_hash::AstSemanticHasher hasher(ast);
    for (auto &rq : ast.gpu_reqs) {
        if (rq.kind == Ast::GpuEmitReq::PTX) {
            auto key = cas::KeyHex2("ptx", cat(CompilerVersion(), "|v4|", rq.block_x, ",", rq.block_y, ",",
                                               rq.block_z, "|", rq.smem_max, "|", rq.fast_math ? "1" : "0"),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "ptx") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            auto uit = uinfo_map.find(rq.spec);
            gpu_detail::PtxEmitter em(ast, uit != uinfo_map.end() ? &uit->second : nullptr);
            auto ptx = em.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z, rq.fast_math);
            if (!em.bad && !ptx.empty()) cas::Put(key, ptx, "ptx");
            ast.shaders[rq.key] = std::move(ptx);
        } else if (rq.kind == Ast::GpuEmitReq::GLSL) {
            auto key = cas::KeyHex2("glsl", cat(CompilerVersion(), "|v3|", rq.block_x, ",", rq.block_y, ",",
                                                rq.block_z, "|", rq.smem_max),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "glsl") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            gpu_detail::GlslEmitter em(ast);
            auto glsl = em.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z);
            if (!em.bad && !glsl.empty()) cas::Put(key, glsl, "glsl");
            ast.shaders[rq.key] = std::move(glsl);
        } else if (rq.kind == Ast::GpuEmitReq::SPIRV) {
            auto key = cas::KeyHex2("spv", cat(CompilerVersion(), "|v3|", rq.block_x, ",", rq.block_y, ",",
                                               rq.block_z, "|", rq.smem_max),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "spv") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            gpu_detail::GlslEmitter em(ast);
            auto glsl = em.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z);
            if (em.bad) continue;
            try {
                auto spv = compile_comp(glsl, cat(rq.spec->sf->name, ".comp"));
                if (!spv.empty()) cas::Put(key, spv, "spv");
                ast.shaders[rq.key] = std::move(spv);
            } catch (CompileError &e) {
                Diagnostic d;
                d.where = LocOf(rq.call_line);
                d.message = cat("gpu_spirv(`", rq.spec->sf->qname, "`): ", e.msg);
                ast.Report(d);
            }
        } else if (rq.kind == Ast::GpuEmitReq::WGSL) {
            auto key = cas::KeyHex2("wgsl", cat(CompilerVersion(), "|v1|", rq.block_x, ",", rq.block_y, ",",
                                                rq.block_z, "|", rq.smem_max),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "wgsl") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            gpu_detail::GlslEmitter em(ast);
            auto glsl = em.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z);
            if (em.bad) continue;
            auto path = cat(rq.spec->sf->name, ".comp");
            auto wr = gs_shaderc_compile_wgsl(glsl.c_str(), path.c_str(), GS_GFX_STAGE_COMPUTE);
            if (wr.error || !wr.blob) {
                Diagnostic d;
                d.where = LocOf(rq.call_line);
                d.message = cat("gpu_wgsl(`", rq.spec->sf->qname, "`): ",
                                wr.error ? wr.error : "empty WGSL output");
                gs_shaderc_free(&wr);
                ast.Report(d);
            } else {
                string wgsl((const char *)wr.blob, wr.size);
                gs_shaderc_free(&wr);
                if (!wgsl.empty()) cas::Put(key, wgsl, "wgsl");
                ast.shaders[rq.key] = std::move(wgsl);
            }
        } else if (rq.kind == Ast::GpuEmitReq::REDUCE_PTX) {
            auto it = ast.proved_monoids.find(rq.spec);
            if (it == ast.proved_monoids.end()) continue; // Already reported in VerifyGpuAbortFree.
            auto key = cas::KeyHex2("ptx_red", cat(CompilerVersion(), "|v2|", rq.block_x, "|",
                                                   rq.smem_max, "|", it->second.first, "|",
                                                   it->second.second ? "1" : "0"),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "ptx") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            gpu_detail::PtxEmitter em(ast);
            auto ptx = em.EmitMonoidReduce(rq.spec, it->second.first, rq.block_x, it->second.second);
            if (!em.bad && !ptx.empty()) cas::Put(key, ptx, "ptx");
            ast.shaders[rq.key] = std::move(ptx);
        } else if (rq.kind == Ast::GpuEmitReq::BUNDLE) {
            int64_t id_val = 0; bool is_comm = false;
            if (rq.is_reduce) {
                auto it = ast.proved_monoids.find(rq.spec);
                if (it == ast.proved_monoids.end()) continue;
                id_val = it->second.first;
                is_comm = it->second.second;
            }
            bool pure_elem = !rq.is_reduce && ast.gpu_pure_elem.count(rq.spec) > 0;
            auto key = cas::KeyHex2("bundle", cat(CompilerVersion(), "|v5|", rq.is_reduce ? "r|" : "k|",
                                                  rq.block_x, ",", rq.block_y, ",", rq.block_z, "|",
                                                  rq.smem_max, "|", rq.fast_math ? "1" : "0", "|",
                                                  id_val, "|", is_comm ? "1" : "0", "|", pure_elem ? "1" : "0"),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "gbin") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            gpu_detail::PtxEmitter pem(ast);
            string ptx = rq.is_reduce
                ? pem.EmitMonoidReduce(rq.spec, id_val, rq.block_x, is_comm)
                : pem.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z, rq.fast_math);
            if (pem.bad) continue;
            string gshd;
            gpu_detail::GlslEmitter gem(ast, /*quiet=*/true); // soft-fail SPIR-V for PTX-only 64-bit kernels/reducers
            string glsl = rq.is_reduce
                ? gem.EmitMonoidReduceGlsl(rq.spec, id_val, rq.block_x, is_comm)
                : gem.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z);
            if (!gem.bad && !glsl.empty()) {
                try {
                    gshd = compile_comp(glsl, cat(rq.spec->sf->name, ".comp"));
                } catch (CompileError &) {
                    gshd.clear();
                }
            }
            auto meta = gpu_detail::BuildGpuBundleMeta(rq.spec, rq.is_reduce);
            uint8_t pcnt = rq.is_reduce ? 3 : (uint8_t)rq.spec->params.size();
            auto blob = gpu_detail::PackGpuBundle(ptx, gshd, meta, rq.block_x, rq.block_y, rq.block_z, rq.is_reduce, pcnt, pure_elem);
            if (!blob.empty()) cas::Put(key, blob, "gbin");
            ast.shaders[rq.key] = std::move(blob);
        }
    }
}

} // namespace goose
