// Phase 28B & 28C: Proven `abortfree` GPU Kernel Verification + Direct PTX 6.0 (sm_61)
// & GLSL 450 (cute_spirv) Lowering + Z3-Verified `@monoid(id)` Workgroup Tree Reduction.
#pragma once

namespace goose {

// Verifies that every live `#gpu::kernel` is 100% `abortfree` (0 unproven bounds/slice
// checks after BCE + Z3, 0 reachable abort/assert, 0 unproven integer div/mod by 0)
// and that every `gpu_reduce_ptx` target has a Z3-proved `@monoid(id)` law.
// Populates `ast.gpu_kernels_{total,proved,failed}` & `ast.gpu_verdict_items` for `--verdict`.
inline void VerifyGpuAbortFree(Ast &ast, bool report_errors = true) {
    if (ast.gpu_verified) return;
    ast.gpu_verified = true;
    ast.gpu_kernels_total = 0;
    ast.gpu_kernels_proved = 0;
    ast.gpu_kernels_failed = 0;
    ast.gpu_verdict_items.clear();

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
        set<FnSpec *> visited_helpers;
        auto strip_widen_int_cast = [](Node *n) -> Node * {
            while (auto ca = Is<AsCast>(n)) {
                auto ct = ca->totype ? ca->totype : ca->exprtype;
                auto ft = ca->child ? ca->child->exprtype : nullptr;
                if (auto cid = Is<Ident>(ca->child); cid && cid->vdef && cid->vdef->type) ft = cid->vdef->type;
                if (!ct || !ft || ct->kind != TY_INT || ft->kind != TY_INT ||
                    IntBits(ct->intstorage) < IntBits(ft->intstorage))
                    break;
                n = ca->child;
            }
            return n;
        };
        auto check_div_rhs = [&](Node *rhs, Line at) {
            auto r = strip_widen_int_cast(rhs);
            auto il = Is<IntLit>(r);
            auto id = Is<Ident>(r);
            bool safe = (il && il->val != 0) || (id && id->vdef && nonzero_vars.count(id->vdef) > 0);
            if (!safe) {
                errs++;
                report_fail(at, cat(label, " `", root_sp->sf->qname,
                                    "` is not abortfree: integer division/modulo divisor not proven non-zero"));
            }
        };
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto ix = Is<Index>(n)) {
                if (!ix->nobc) {
                    errs++;
                    report_fail(ix->line, cat(label, " `", root_sp->sf->qname,
                                              "` is not abortfree: unproven bounds check on index access"));
                }
            } else if (auto sl = Is<SliceExpr>(n)) {
                if (!sl->nobc) {
                    errs++;
                    report_fail(sl->line, cat(label, " `", root_sp->sf->qname,
                                              "` is not abortfree: unproven slice bounds check"));
                }
            } else if (auto cl = Is<Call>(n)) {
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
                    if (visited_helpers.insert(cl->spec).second) {
                        auto saved_nz = std::move(nonzero_vars);
                        nonzero_vars.clear();
                        walk(cl->spec->body);
                        nonzero_vars = std::move(saved_nz);
                    }
                }
            } else if (auto bin = Is<Binary>(n); bin && (bin->op == T_DIV || bin->op == T_MOD)) {
                if (bin->exprtype && bin->exprtype->kind == TY_INT && !bin->nonneg && !bin->nochk)
                    check_div_rhs(bin->right, bin->line);
            } else if (auto asg = Is<Assign>(n); asg && (asg->op == T_DIVEQ || asg->op == T_MODEQ)) {
                if (asg->lval && asg->lval->exprtype && asg->lval->exprtype->kind == TY_INT && !asg->nochk)
                    check_div_rhs(asg->rhs, asg->line);
            } else if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) { walk(ie->lowered); return; }
                walk(ie->cond);
                VarDef *guarded = nullptr;
                if (auto b = Is<Binary>(ie->cond); b && (b->op == T_NEQ || b->op == T_GT)) {
                    auto l = strip_widen_int_cast(b->left), r = strip_widen_int_cast(b->right);
                    if (auto id = Is<Ident>(l); id && id->vdef && !id->vdef->isvar)
                        if (auto il = Is<IntLit>(r); il && il->val == 0) guarded = id->vdef;
                }
                bool inserted = guarded && nonzero_vars.insert(guarded).second;
                walk(ie->thenb);
                if (inserted) nonzero_vars.erase(guarded);
                if (ie->elseb) walk(ie->elseb);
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

    // Verify every `gpu_reduce_ptx` request has a Z3-verified `@monoid(id)` combiner + abortfree body.
    for (auto &rq : ast.gpu_reqs) {
        if (rq.kind != Ast::GpuEmitReq::REDUCE_PTX) continue;
        ast.gpu_kernels_total++;
        if (!ast.proved_monoids.count(rq.spec)) {
            ast.gpu_kernels_failed++;
            report_fail(rq.call_line, cat("gpu_reduce_ptx(`", rq.spec->sf->qname,
                                          "`): combiner `@monoid` law was not proved by Z3 (run without --no-z3 and ensure associativity + identity hold)"));
        } else if (check_body_abortfree(rq.spec, "gpu_reduce_ptx") > 0) {
            ast.gpu_kernels_failed++;
        } else {
            ast.gpu_kernels_proved++;
            ast.gpu_verdict_items.push_back({ rq.call_line.fileidx, rq.call_line.line, rq.call_line.col,
                                              "goose/gpu/proved", "note",
                                              cat("gpu_reduce_ptx `", rq.spec->sf->qname, "` proved @monoid associative + identity") });
        }
    }
}

namespace gpu_detail {

inline bool IsGpuCall(const Call *c, const char *leaf) {
    return c && c->spec && c->spec->sf && c->spec->sf->ns == "gpu" && c->spec->sf->name == leaf;
}

inline bool IsMathCall(const Call *c, const char *leaf) {
    return c && c->spec && c->spec->sf && c->spec->sf->ns == "math" && c->spec->sf->name == leaf;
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

    explicit PtxEmitter(Ast &_ast) : ast(_ast) {}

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

    bool ResolveMemAccess(Node *n, bool &is_shared, string &base_rd, TypeExpr *&elem_ty, Node *&idx_node) {
        is_shared = false; base_rd.clear(); elem_ty = nullptr; idx_node = nullptr;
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
                    return true;
                }
            }
            return false;
        }
        base_rd = pit->second.ptr_reg;
        elem_ty = pit->second.elem;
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
        bool sh = false; string base; TypeExpr *ety = nullptr; Node *idxn = nullptr;
        if (!ResolveMemAccess(n, sh, base, ety, idxn)) return false;
        auto idx = EmitExpr(idxn);
        auto addr = AddrOf(base, idx, ElemBytes(ety));
        auto k = KindOf(ety);
        auto dst = AllocFor(k == RK_PRED ? RK_U32 : k);
        Emit(cat("ld.", sh ? "shared." : "global.", PtxElemTy(ety), " ", dst, ", [", addr, "];"));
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
                Emit(cat(b->op == T_ANDAND ? "@!" : "@", p1.reg, " bra ", l_end, ";"));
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
                if (Is<Assign>(x) || Is<IncDec>(x) || Is<While>(x) || Is<ForLoop>(x) ||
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
            ValReg res { "%r0", RK_U32 };
            if (has_val) {
                res.kind = KindOf(ie->exprtype);
                res.reg = AllocFor(res.kind);
            }
            auto l_else = NewLbl("ELSE");
            auto l_end = NewLbl("ENDIF");
            Emit(cat("@!", cond.reg, " bra ", ie->elseb ? l_else : l_end, ";"));
            auto tv = EmitBlock(ie->thenb, has_val);
            if (has_val) {
                tv = ToReg(tv, res.kind);
                Emit(cat("mov.", MovTy(res.kind), " ", res.reg, ", ", tv.reg, ";"));
            }
            if (ie->elseb) {
                Emit(cat("bra ", l_end, ";"));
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
            if (IsMathCall(c, "sqrt") && c->args.size() == 1) {
                auto v = ToReg(EmitExpr(c->args[0]), RK_F32);
                auto d = AllocF();
                Emit(cat(fast_math ? "sqrt.approx.f32 " : "sqrt.rn.f32 ", d, ", ", v.reg, ";"));
                return { d, RK_F32 };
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
            Emit(cat("@!", c.reg, " bra ", l_end, ";"));
            scopes.push_back({ true, false, l_top, l_end, { "%r0", RK_U32 }, false });
            EmitBlock(w->body);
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
            Emit(cat(l_top, ":"));
            auto p = AllocP();
            Emit(cat("setp.ge.", ity, " ", p, ", ", iv, ", ", ev.reg, ";"));
            Emit(cat("@", p, " bra ", l_end, ";"));
            scopes.push_back({ true, false, l_step, l_end, { "%r0", RK_U32 }, false });
            EmitBlock(fl->body);
            scopes.pop_back();
            Emit(cat(l_step, ":"));
            Emit(cat("add.", ity, " ", iv, ", ", iv, ", 1;"));
            Emit(cat("bra ", l_top, ";"));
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
                Is<While>(b->tail) || Is<ForLoop>(b->tail)) {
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
        for (size_t i = 0; i < fn->params.size(); i++) {
            auto p = fn->params[i];
            auto t = p->type;
            if (t->kind == TY_SLICE && t->sub) {
                SliceParam sparam;
                sparam.len_reg = AllocR();
                if (t->sub->kind == TY_STRUCT && t->sub->struc->st->issoa && t->sub->struc->inst) {
                    sparam.is_soa = true;
                    auto si = t->sub->struc->inst;
                    for (size_t fi = 0; fi < si->st->fields.size(); fi++) {
                        auto fnm = string(si->st->fields[fi].name);
                        auto pn = cat("p_", p->name, "_col_", fnm);
                        add_param(cat(".param .u64 ", pn));
                        auto rd = AllocRD();
                        Emit(cat("ld.param.u64 ", rd, ", [", pn, "];"));
                        sparam.col_ptrs.push_back({ fnm, rd });
                        sparam.col_types.push_back(si->ftypes[fi]);
                    }
                } else {
                    sparam.elem = t->sub;
                    auto pn = cat("p_", p->name, "_ptr");
                    add_param(cat(".param .u64 ", pn));
                    sparam.ptr_reg = AllocRD();
                    Emit(cat("ld.param.u64 ", sparam.ptr_reg, ", [", pn, "];"));
                }
                auto ln = cat("p_", p->name, "_len");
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
            Emit(cat("ld.global.", pty, " ", velem, ", [", rd_addr, "];"));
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
            Emit(cat("ld.global.", pty, " ", velem, ", [", rd_addr, "];"));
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
        // - Commutative (Z3-proved): bank-conflict-free sequential addressing (stride = bx/2 .. 1).
        // - Non-commutative: order-preserving adjacent-pair tree (step = 1 .. bx/2, (tid & (2*step-1)) == 0).
        auto r_stride = AllocR();
        Emit(cat("mov.u32 ", r_stride, ", ", is_comm ? (block_x / 2) : 1, ";"));
        auto l_loop = NewLbl("RED_LOOP");
        auto l_done = NewLbl("RED_DONE");
        auto l_sync = NewLbl("RED_SYNC");
        Emit(cat(l_loop, ":"));
        auto p_end = AllocP();
        if (is_comm) {
            Emit(cat("setp.eq.u32 ", p_end, ", ", r_stride, ", 0;"));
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
        auto p_t0 = AllocP();
        auto l_ret = NewLbl("RED_RET");
        Emit(cat("setp.ne.u32 ", p_t0, ", ", r_tid, ", 0;"));
        Emit(cat("@", p_t0, " bra ", l_ret, ";"));
        auto v0 = AllocFor(pk);
        Emit(cat("ld.shared.", pty, " ", v0, ", [", rd_smem, "];"));
        auto addr_out = AddrOf(rd_out, { r_bid, RK_U32 }, eb);
        Emit(cat("st.global.", pty, " [", addr_out, "], ", v0, ";"));
        Emit(cat(l_ret, ":\n    ret;"));

        string params_src = "    .param .u32 p_n,\n    .param .u64 p_in,\n    .param .u64 p_out";
        return FinishPtx(cat("reduce_", fn->sf->name), params_src, block_x, 1, 1);
    }
};

// ------------------------------------------------------------------
// Direct GLSL 450 Compute Emitter (piped into cute_spirv for SPIR-V/MSL/HLSL)
// ------------------------------------------------------------------
struct GlslEmitter {
    Ast &ast;
    string out;
    int ind = 1;
    bool bad = false;
    int nsmem = 0;
    int ntmp = 0;
    map<VarDef *, pair<string, int64_t>> smem_info; // VarDef -> (unique glsl sym, count)

    explicit GlslEmitter(Ast &_ast) : ast(_ast) {}

    void Fail(Line at, const string &msg) {
        if (bad) return;
        bad = true;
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
        if (t->kind == TY_INT && (t->intstorage == IS_I32 || t->intstorage == IS_I64 || t->intstorage == IS_I8 || t->intstorage == IS_I16))
            return "int";
        return "uint";
    }

    static string GlslId(string_view nm) { return cat("g_", nm); }
    void Indent() { for (int i = 0; i < ind; i++) out += "    "; }

    string ExprTy(const Node *n) {
        if (!n) return "uint";
        if (auto c = Is<Call>(n)) {
            if (IsGpuCall(c, "gid_x") || IsGpuCall(c, "gid_y") || IsGpuCall(c, "tid_x") ||
                IsGpuCall(c, "tid_y") || IsGpuCall(c, "bid_x") || IsGpuCall(c, "bid_y") ||
                IsGpuCall(c, "bdim_x") || IsGpuCall(c, "bdim_y") || c->builtin == B_LEN)
                return "uint";
        }
        if (auto d = Is<Dot>(n)) {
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
        res = cat(GlslId(id->name), "_len");
        return true;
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
            return GlslId(id->name);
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
            string lres;
            if (d->name == "len" && TryLenExpr(d->obj, lres)) return lres;
            if (auto ix = Is<Index>(d->obj)) {
                if (auto id = Is<Ident>(ix->obj))
                    return cat(GlslId(id->name), "_col_", d->name, "[", Expr(ix->idx), "]");
            }
            Fail(n->line, cat("gpu_glsl: unsupported field access `.", d->name, "`"));
            return "0u";
        }
        if (auto ix = Is<Index>(n)) {
            if (auto d = Is<Dot>(ix->obj); d && (d->IsField() || d->colidx >= 0)) {
                if (auto id = Is<Ident>(d->obj); id && id->vdef) {
                    if (auto sit = smem_info.find(id->vdef); sit != smem_info.end())
                        return cat(sit->second.first, "[", Expr(ix->idx), "]");
                    return cat(GlslId(id->name), "_col_", d->name, "[", Expr(ix->idx), "]");
                }
            }
            return cat(Expr(ix->obj), "[", Expr(ix->idx), "]");
        }
        if (auto u = Is<Unary>(n)) {
            const char *op = u->op == T_MINUS ? "-" : u->op == T_NOT ? "!" : "~";
            return cat("(", op, Expr(u->child), ")");
        }
        if (auto b = Is<Binary>(n)) {
            auto ls = Expr(b->left), rs = Expr(b->right);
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
                return cat("(((", ls, " % ", rs, ") < 0) ? ((", ls, " % ", rs, ") + abs(", rs, ")) : (", ls, " % ", rs, "))");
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
            auto eb = Is<Block>(ie->elseb);
            if (!ie->thenb->stmts.empty() || !ie->thenb->tail || (eb && (!eb->stmts.empty() || !eb->tail))) {
                Fail(n->line, "gpu_glsl: value `if` expression with inner statements is not supported");
                return "0u";
            }
            auto rt = GlslTy(ie->exprtype);
            auto tn = ie->thenb->tail, en = eb ? eb->tail : ie->elseb;
            auto ts = Expr(tn), es = Expr(en);
            if (ExprTy(tn) != rt) ts = cat(rt, "(", ts, ")");
            if (ExprTy(en) != rt) es = cat(rt, "(", es, ")");
            return cat("(", Expr(ie->cond), " ? ", ts, " : ", es, ")");
        }
        if (auto c = Is<Call>(n)) {
            if (IsGpuCall(c, "gid_x")) return "gl_GlobalInvocationID.x";
            if (IsGpuCall(c, "gid_y")) return "gl_GlobalInvocationID.y";
            if (IsGpuCall(c, "tid_x")) return "gl_LocalInvocationID.x";
            if (IsGpuCall(c, "tid_y")) return "gl_LocalInvocationID.y";
            if (IsGpuCall(c, "bid_x")) return "gl_WorkGroupID.x";
            if (IsGpuCall(c, "bid_y")) return "gl_WorkGroupID.y";
            if (IsGpuCall(c, "bdim_x")) return "gl_WorkGroupSize.x";
            if (IsGpuCall(c, "bdim_y")) return "gl_WorkGroupSize.y";
            if (IsGpuCall(c, "workgroup_barrier")) return "memoryBarrierShared(); barrier()";
            if (IsGpuCall(c, "popcount_u32") && c->args.size() == 1)
                return cat("uint(bitCount(uint(", Expr(c->args[0]), ")))");
            if (IsMathCall(c, "sqrt") && c->args.size() == 1) return cat("sqrt(", Expr(c->args[0]), ")");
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
                auto ts = Expr(c->args[1]), es = Expr(c->args[2]);
                if (ExprTy(c->args[1]) != rt) ts = cat(rt, "(", ts, ")");
                if (ExprTy(c->args[2]) != rt) es = cat(rt, "(", es, ")");
                return cat("(", Expr(c->args[0]), " ? ", ts, " : ", es, ")");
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
                if ((def->type && def->type->kind == TY_SLICE) || Ast::IsGpuUnitEnum(def->type)) {
                    Fail(vd->line, cat("gpu_glsl: slice alias or unit-enum local `", def->name, "` is not supported in GLSL/SPIR-V kernels"));
                    return;
                }
                Indent();
                auto dt = GlslTy(def->type);
                Append(out, dt, " ", GlslId(def->name));
                if (i < vd->inits.size() && vd->inits[i]) {
                    auto iv = Expr(vd->inits[i]);
                    if (ExprTy(vd->inits[i]) != dt) iv = cat(dt, "(", iv, ")");
                    Append(out, " = ", iv);
                } else {
                    Append(out, " = ", dt == "float" ? "0.0" : dt == "bool" ? "false" : dt == "int" ? "0" : "0u");
                }
                out += ";\n";
            }
            return;
        }
        if (auto a = Is<Assign>(st)) {
            auto lv = Expr(a->lval), rv = Expr(a->rhs);
            auto lt = ExprTy(a->lval), rt = ExprTy(a->rhs);
            if (a->op == T_MODEQ) {
                Indent();
                if (lt == "int") {
                    auto dv = cat("_mod_r", ntmp++);
                    auto rm = cat("_mod_m", ntmp++);
                    if (rt != "int") rv = cat("int(", rv, ")");
                    Append(out, "{ int ", dv, " = ", rv, "; int ", rm, " = ", lv, " % ", dv,
                           "; ", lv, " = (", rm, " < 0) ? (", rm, " + abs(", dv, ")) : ", rm, "; }\n");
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
            Indent();
            Append(out, Expr(inc->lval), inc->op == T_INC ? "++;\n" : "--;\n");
            return;
        }
        if (auto ie = Is<IfExpr>(st)) {
            Indent(); Append(out, "if (", Expr(ie->cond), ") {\n");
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
        if (auto w = Is<While>(st)) {
            Indent(); Append(out, "while (", Expr(w->cond), ") {\n");
            ind++; BlockOut(w->body); ind--;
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
            auto vn = GlslId(fl->vdef->name);
            auto endv = cat("_end_", ntmp++);
            Indent();
            Append(out, vt, " ", endv, " = ", vt, "(", Expr(rng->hi), ");\n");
            Indent();
            Append(out, "for (", vt, " ", vn, " = ", vt, "(", Expr(rng->lo), "); ",
                   vn, " < ", endv, "; ", vn, "++) {\n");
            ind++; BlockOut(fl->body); ind--;
            Indent(); out += "}\n";
            return;
        }
        if (auto ib = Is<InlineBlock>(st)) { BlockOut(ib->body); return; }
        if (Is<Break>(st)) { Indent(); out += "break;\n"; return; }
        if (Is<Continue>(st)) { Indent(); out += "continue;\n"; return; }
        if (Is<Return>(st)) { Indent(); out += "return;\n"; return; }
        if (auto b = Is<Block>(st)) { BlockOut(b); return; }
        Indent(); Append(out, Expr(st), ";\n");
    }

    void BlockOut(Block *b) {
        if (!b || bad) return;
        for (auto st : b->stmts) Stmt(st);
        if (b->tail) Stmt(b->tail);
    }

    string EmitKernel(FnSpec *fn, int bx, int by, int bz) {
        Append(out, "#version 450\nlayout(local_size_x = ", bx, ", local_size_y = ", by,
               ", local_size_z = ", bz, ") in;\n\n");
        int ro_bind = 0, rw_bind = 0;
        string ubo;
        for (auto p : fn->params) {
            auto t = p->type;
            if (t->kind == TY_SLICE && t->sub) {
                bool ro = t->cq || t->sub->cq;
                if (t->sub->kind == TY_STRUCT && t->sub->struc->st->issoa && t->sub->struc->inst) {
                    auto si = t->sub->struc->inst;
                    for (size_t fi = 0; fi < si->st->fields.size(); fi++) {
                        if (!IsGlslBufElem(si->ftypes[fi])) {
                            Fail(fn->sf->line, cat("gpu_glsl: SoA field `", si->st->fields[fi].name, "` must be 32-bit scalar (f32/u32/i32) for std430"));
                            return "";
                        }
                        auto fnm = string(si->st->fields[fi].name);
                        Append(out, "layout(std430, set = ", ro ? 0 : 1, ", binding = ",
                               ro ? ro_bind++ : rw_bind++, ") ", ro ? "readonly " : "",
                               "buffer Buf_", p->name, "_col_", fnm, " { ", GlslTy(si->ftypes[fi]),
                               " ", GlslId(p->name), "_col_", fnm, "[]; };\n");
                    }
                } else {
                    if (!IsGlslBufElem(t->sub)) {
                        Fail(fn->sf->line, cat("gpu_glsl: buffer `", p->name, "` element type must be 32-bit scalar (f32/u32/i32) for std430"));
                        return "";
                    }
                    Append(out, "layout(std430, set = ", ro ? 0 : 1, ", binding = ",
                           ro ? ro_bind++ : rw_bind++, ") ", ro ? "readonly " : "",
                           "buffer Buf_", p->name, " { ", GlslTy(t->sub), " ", GlslId(p->name), "[]; };\n");
                }
                Append(ubo, "    uint ", GlslId(p->name), "_len;\n");
            } else {
                if (!IsGlslBufElem(t)) {
                    Fail(fn->sf->line, cat("gpu_glsl: uniform param `", p->name, "` must be 32-bit scalar (f32/u32/i32) for std140"));
                    return "";
                }
                Append(ubo, "    ", GlslTy(t), " ", GlslId(p->name), ";\n");
            }
        }
        if (!ubo.empty())
            Append(out, "layout(std140, set = 2, binding = 0) uniform Params {\n", ubo, "};\n\n");

        // Hoist SharedTile<T, N> locals to GLSL `shared` declarations.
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
                        auto sym = cat("smem_", nsmem++);
                        smem_info[def] = { sym, cnt };
                        Append(out, "shared ", GlslTy(elem), " ", sym, "[", cnt, "];\n");
                    }
                }
            }
            RunChildren(n, collect_smem);
        };
        collect_smem(fn->body);
        if (bad) return "";
        out += "\nvoid main() {\n";
        BlockOut(fn->body);
        out += "}\n";
        return out;
    }
};

} // namespace gpu_detail

inline void EmitGpuKernels(Ast &ast, const function<string(const string &, const string &)> &compile_comp) {
    VerifyGpuAbortFree(ast, true);
    if (!ast.errors.empty()) return;
    ast_hash::AstSemanticHasher hasher(ast);
    for (auto &rq : ast.gpu_reqs) {
        if (rq.kind == Ast::GpuEmitReq::PTX) {
            auto key = cas::KeyHex2("ptx", cat(CompilerVersion(), "|", rq.block_x, ",", rq.block_y, ",",
                                               rq.block_z, "|", rq.smem_max, "|", rq.fast_math ? "1" : "0"),
                                    hasher.HashFnSpec(rq.spec));
            string cached;
            if (cas::Get(key, cached, "ptx") && !cached.empty()) {
                ast.shaders[rq.key] = std::move(cached);
                continue;
            }
            gpu_detail::PtxEmitter em(ast);
            auto ptx = em.EmitKernel(rq.spec, rq.block_x, rq.block_y, rq.block_z, rq.fast_math);
            if (!em.bad && !ptx.empty()) cas::Put(key, ptx, "ptx");
            ast.shaders[rq.key] = std::move(ptx);
        } else if (rq.kind == Ast::GpuEmitReq::GLSL) {
            auto key = cas::KeyHex2("glsl", cat(CompilerVersion(), "|", rq.block_x, ",", rq.block_y, ",",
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
            auto key = cas::KeyHex2("spv", cat(CompilerVersion(), "|", rq.block_x, ",", rq.block_y, ",",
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
        } else if (rq.kind == Ast::GpuEmitReq::REDUCE_PTX) {
            auto it = ast.proved_monoids.find(rq.spec);
            if (it == ast.proved_monoids.end()) continue; // Already reported in VerifyGpuAbortFree.
            auto key = cas::KeyHex2("ptx_red", cat(CompilerVersion(), "|", rq.block_x, "|",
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
        }
    }
}

} // namespace goose
