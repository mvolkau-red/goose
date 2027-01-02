// Goose compiler — codegen's builtins (definitions of CodeGen members,
// codegen.h): the builtin functions and array members (§3.3, §5.4), queues
// and threads (§11.2).
#pragma once

namespace goose {

GOOSE_IMPL string CodeGen::QueueFor(TypeExpr *t) {
    BailIfWorker();
    usesthreads = true;
    auto m = Mangle(t);
    auto it = queues.find(m);
    if (it != queues.end()) return it->second;
    auto name = Unique(cat("gs_q_", m));
    StaticData(data, cat("gs_queue ", name), "GS_QUEUE_INIT");
    return queues[m] = name;
}

// The receiver of a member operation, dereferenced, with its stack. The
// arguments run after it and may rebind a reference it is reached through
// (Loc::viaref), so such a receiver is resolved first: a reference is read
// into a temporary, anything else to the addresses it names. A stack whose
// top this body caches is named by a binding nothing rebinds, so it keeps
// that name.
GOOSE_IMPL CodeGen::Loc CodeGen::RecvLoc(Node *n) {
    auto lv = GenLoc(n);
    if (lv.t->kind == TY_REF) {
        auto orig = lv;
        DerefLoc(orig);
        if (lv.viaref && lv.val && lv.t->ref->lenstorage < 0 && !lv.ispref &&
            (orig.stk.empty() || !CacheableStk(orig.stk))) {
            lv.s = Snapshot(lv.t, lv.s);
            DerefLoc(lv);
        } else {
            lv = orig;
        }
        return lv;
    }
    if (!lv.viaref || (!lv.stk.empty() && CacheableStk(lv.stk))) return lv;
    PinLoc(lv);
    return lv;
}

// The C type a length-field write casts to, per receiver representation.
GOOSE_IMPL string CodeGen::LenCast(const Loc &lv) {
    auto ak = lv.t->arr->akind;
    if (ak == A_LIMITED) return lv.val ? IntCT(LenStore(lv.t->arr)) : "uint32_t";
    if (ak == A_VAR) return IntCT(LenStore(lv.t->arr));
    return "int64_t";
}

GOOSE_IMPL vector<string> CodeGen::EmitBuiltin(Call *c, Dst d0) {
    auto an = c->ArgNodes();
    auto ln = c->line;
    // An element or fill value that cannot complete (§7.3) ends the call: a
    // result something is written to use is a zero that nothing reads.
    // Guard `exprtype != nullptr` so compile-time-only builtins whose syntactic
    // arguments are not value-typed (e.g. `gpu_bundle(monoid_fn, 256)`) never
    // fall through to `RecvLoc(an[0])` on a function identifier.
    if (an.size() > 1 && an.back()->exprtype && an.back()->exprtype->kind == TY_VOID) {
        RecvLoc(an[0]);
        for (size_t i = 1; i + 1 < an.size(); i++) GenPure(an[i]);
        GenAny(an.back(), Dst {});
        if (c->rettypes.empty()) return {};
        auto t = T();
        FixedLocal(c->rettypes[0], t, "{0}");
        return { t };
    }
    switch ((BuiltinKind)c->builtin) {
        case B_PUSH: case B_APPEND: case B_POP: case B_POP_N: case B_RESIZE: case B_CLEAR: {
            auto rt = an[0]->exprtype;
            if (rt && rt->kind == TY_REF) rt = rt->ref->sub;
            if (rt && IsColsArr(rt)) return EmitColsOp(c, an, ln);
            break;
        }
        default: break;
    }
    switch ((BuiltinKind)c->builtin) {
        case B_PRINT:
        case B_EPRINT: {
            // The whole line, newline included, is rendered before any of
            // it is written, so an argument that prints on its own (a call)
            // cannot interleave with it, and it goes out as one write (§3.7).
            auto b = TempBuilder();
            for (auto a : an) EmitFormatInto(b, a, ln, c);
            RenderLit(b, "\n");
            L(c->builtin == B_EPRINT ? "gs_err_bytes(" : "gs_out_bytes(", b.hdr, ".base, ", b.hdr, ".len);");
            return {};
        }
        case B_STR: return EmitStr(c, an, d0, ln);
        case B_FORMAT: {
            auto lv = RecvLoc(an[0]);
            for (size_t i = 1; i < an.size(); i++) EmitFormatInto(lv, an[i], ln, c);
            return {};
        }
        case B_ASSERT: {
            // A condition proven to hold (Call::nobc) is still evaluated,
            // for the checks and effects of its own, which leaves nothing in
            // the C of one that has none.
            // A `requires` clause's are those of its arithmetic, overflow in a
            // debug build among them.
            function<bool(Node *)> aborts = [&](Node *n) {
                auto b = Is<Binary>(n);
                auto any = Is<AsCast>(n) || Is<Unary>(n) ||
                           (b && (b->op == T_PLUS || b->op == T_MINUS || b->op == T_MUL ||
                                  b->op == T_DIV || b->op == T_MOD));
                n->Children([&](Node *ch) { any = any || aborts(ch); });
                return any;
            };
            if (c->req && c->nobc && !aborts(an[0])) return {};
            auto fail = [&] {
                // What the report says of a clause it says of the calls.
                return c->req ? cat(AbortCall("GS_E_REQUIRES", ln, nullptr), ";")
                              : cat(AbortCall("GS_E_ASSERT", ln, AB_ASSERT), ";");
            };
            if (BranchChain(an[0])) {
                auto ok = Lbl();
                GenBranch(an[0], true, ok);
                if (!c->nobc) L(fail());
                L(ok, ":;");
                return {};
            }
            auto x = GenTruth(an[0]);
            if (c->nobc) L("(void)(", x, ");");
            else L("if (GS_UNLIKELY(!(", x, "))) ", fail());
            return {};
        }
        case B_ABORT: {
            if (c->nobc && !ast.propmode) {
                L("GS_UNREACHABLE(", DebugLocArgs(ln), ");");
                return {};
            }
            auto x = GenPure(an[0]);
            L("gs_abort_msg(", x, ".data, ", x, ".len, ",
              c->nobc ? DebugLocArgs(ln) : LocArgs(ln, AB_ABORT), ");");
            return {};
        }
        case B_EXIT:
            L("gs_exit(", GenX(an[0]), ");");
            return {};
        case B_PREFETCH_READ:
        case B_PREFETCH_WRITE: {
            auto lv = GenLoc(an[0]);
            if (lv.t && IsPlainRef(lv.t)) DerefLoc(lv);
            auto fn = c->builtin == B_PREFETCH_READ ? "GS_PREFETCH_READ" : "GS_PREFETCH_WRITE";
            int loc = c->prefetch_loc;
            if (!lv.colbase.empty()) {
                L(fn, "(", lv.colbase, ", ", loc, ");");
            } else if (!lv.val) {
                L(fn, "(", lv.s, ", ", loc, ");");
            } else if (!lv.s.empty() && (!lv.t || !ZeroField(lv.t))) {
                L(fn, "(&(", lv.s, "), ", loc, ");");
            }
            return {};
        }
        case B_LIKELY:
        case B_UNLIKELY: {
            auto x = GenXD(an[0], ast.booltype);
            auto macro = c->builtin == B_LIKELY ? "GS_LIKELY" : "GS_UNLIKELY";
            return { cat("((uint8_t)", macro, "(", x, "))") };
        }
        case B_CPU_PAUSE:
            L("gs_cpu_pause();");
            return {};
        case B_CT_MASK: {
            auto cond = Snapshot(ast.booltype, cat("((uint8_t)(!!(", GenTruth(an[0]), ")))"));
            return { cat("gs_ct_mask(", cond, ")") };
        }
        case B_CT_SELECT: {
            auto rt = c->rettypes[0];
            auto cond = Snapshot(ast.booltype, cat("((uint8_t)(!!(", GenTruth(an[0]), ")))"));
            auto va = T(), vb = T(), tv = T();
            FixedLocal(rt, va);
            GenAny(an[1], FreshLv(va, rt));
            FixedLocal(rt, vb);
            GenAny(an[2], FreshLv(vb, rt));
            FixedLocal(rt, tv);
            L(tv, " = (", CT(rt, false), ")gs_ct_select_u64(", cond, ", (uint64_t)", va, ", (uint64_t)", vb, ");");
            return { tv };
        }
        case B_CT_CSWAP: {
            auto rt = an[1]->exprtype;
            if (rt && rt->kind == TY_REF) rt = rt->ref->sub;
            auto cond = Snapshot(ast.booltype, cat("((uint8_t)(!!(", GenTruth(an[0]), ")))"));
            auto pa = LinearPlace(an[1], rt);
            auto pb = LinearPlace(an[2], rt);
            auto va = T(), vb = T(), m = T(), x = T();
            L("uint64_t ", va, " = (uint64_t)(", pa, ");");
            L("uint64_t ", vb, " = (uint64_t)(", pb, ");");
            L("uint64_t ", m, " = gs_ct_mask(", cond, ");");
            L("uint64_t ", x, " = (", va, " ^ ", vb, ") & ", m, ";");
            L(pa, " = (", CT(rt, false), ")(", va, " ^ ", x, ");");
            L(pb, " = (", CT(rt, false), ")(", vb, " ^ ", x, ");");
            return {};
        }
        case B_SECURE_ZERO: {
            auto dst = ArrayView(RecvLoc(an[0]));
            L("gs_secure_zero((void *)(", dst.elems, "), ", dst.len, ");");
            return {};
        }
        case B_SELECT: {
            auto rt = c->rettypes[0];
            auto cond = Snapshot(ast.booltype, cat("((uint8_t)(!!(", GenTruth(an[0]), ")))"));
            auto va = T(), vb = T(), tv = T();
            FixedLocal(rt, va);
            GenAny(an[1], FreshLv(va, rt));
            FixedLocal(rt, vb);
            GenAny(an[2], FreshLv(vb, rt));
            FixedLocal(rt, tv);
            if (rt->kind == TY_INT || rt->kind == TY_BOOL)
                L(tv, " = GS_SELECT_SCALAR(", CT(rt, false), ", ", cond, ", ", va, ", ", vb, ");");
            else if (rt->kind == TY_FLT)
                L(tv, " = ", IsF32(rt) ? "GS_SELECT_F32(" : "GS_SELECT_F64(", cond, ", ", va, ", ", vb, ");");
            else
                L(tv, " = GS_UNPREDICTABLE(", cond, ") ? ", va, " : ", vb, ";");
            return { tv };
        }
        case B_COPY: {
            if (c->exprtype->kind != TY_SLICE)
                return { LoadLoc(GenLoc(an[0]), c->exprtype, ln) };
            // A slice destination views the copy's temporary, not its source.
            BailIfWorker();
            auto slice = c->exprtype;
            c->exprtype = c->rettypes[0];
            auto lv = GenLoc(c);
            c->exprtype = slice;
            return { LoadLoc(lv, slice, ln) };
        }
        case B_MOVE_FROM: {
            auto dst = ArrayView(RecvLoc(an[0]));
            auto base = T(), count = T();
            L("uint8_t *", base, " = (uint8_t *)(", dst.elems, ");");
            L("int64_t ", count, " = ", dst.len, ";");
            auto src = GenPure(an[1]);
            if (!c->nobc) L("if (", count, " != ", src,
              ".len) gs_abort_msg((const uint8_t *)\"move_from lengths differ\", "
              "sizeof(\"move_from lengths differ\") - 1, ", LocArgs(ln, AB_LENGTH), ");");
            auto size = FixedSize(dst.elem);
            if (size) L("if (", count, ") memmove(", base, ", ", src, ".data, (size_t)", count, " * ", size, ");");
            return {};
        }
        case B_TO_BYTES: return EmitToBytes(an, d0, ln);
        case B_BYTES_OF: return EmitBytesOf(c, an, ln);
        case B_RAW_SLICE:
        case B_RAW_SLICE_MUT: {
            if (an[0]->exprtype && IsPlainRef(an[0]->exprtype)) (void)GenX(an[0]);
            else (void)GenLoc(an[0]);
            auto pv = GenPure(an[1]);
            auto lv = GenPure(an[2]);
            auto p = T(), n = T(), s = T();
            L("uint64_t ", p, " = (uint64_t)(", pv, ");");
            L("int64_t ", n, " = (int64_t)(", lv, ");");
            L(CT(c->rettypes[0]), " ", s, " = (", p, " && ", n, " > 0) ? (", CT(c->rettypes[0]),
              "){ (uint8_t *)(uintptr_t)", p, ", ", n, " } : (", CT(c->rettypes[0]), "){ NULL, 0 };");
            return { s };
        }
        case B_REQUIRE_STATIC: (void)GenX(an[0]); return {};
        case B_FROM_BYTES: return EmitFromBytes(c, an, d0, ln);
        case B_DEFAULT: {
            auto t = c->rettypes[0];
            auto tv = T();
            FixedLocal(t, tv);
            if (!HasFieldDefaults(t)) EmitDefaultInto(tv, t);
            else if (t->kind == TY_ARRAY) {
                auto i = T();
                L("for (int64_t ", i, " = 0; ", i, " < ", ArrSize(t->arr), "; ", i, "++) {");
                ind++;
                PushSc(SC_PLAIN);
                GenAny(c->defaultinit, Dst { DK_LVALUE, cat(tv, ".e[", i, "]"), t->arr->sub });
                PopSc();
                ind--;
                L("}");
            } else GenAny(c->defaultinit, Dst { DK_LVALUE, tv, t });
            return { tv };
        }
        case B_HARDWARE_THREADS: return { "gs_hardware_threads()" };
        case B_FILE: {
            // The last path segment (honoring `//#line` via `PlaceOf`), not the full directory path.
            string path(ast.PlaceOf(c->line.fileidx, c->line.line).first);
            auto slash = path.find_last_of("/\\");
            auto name = slash == string::npos ? path : path.substr(slash + 1);
            auto t = T();
            L(CT(c->rettypes[0]), " ", t, " = { ", StrRaw(name), ", ", name.size(), " };");
            return { t };
        }
        case B_LINE: {
            int pline = ast.PlaceOf(c->line.fileidx, c->line.line).second;
            return { cat((int64_t)pline) };
        }
        case B_FUNC: {
            string name = c->srcfunc.empty() ? string("<global>") : string(c->srcfunc);
            auto t = T();
            L(CT(c->rettypes[0]), " ", t, " = { ", StrRaw(name), ", ", name.size(), " };");
            return { t };
        }
        case B_GPU_PTX:
        case B_GPU_GLSL:
        case B_GPU_SPIRV:
        case B_GPU_WGSL:
        case B_GPU_REDUCE_PTX:
        case B_GPU_BUNDLE:
        case B_EMBED_SHADER:
        case B_EMBED_FILE: {
            auto &blob = *c->shaderblob;
            auto t = T();
            L(CT(c->rettypes[0]), " ", t, " = { ", BlobRaw(blob), ", ", blob.size(), " };");
            return { t };
        }
        case B_CT_BAKE: {
            // The value's bytes go to the compiler as the text of an `emit` does: the element
            // region of an array or slice, else the value itself in a local (typecheck).
            EmitLeCheck(ln);
            auto nt = an[0]->exprtype;
            auto rt = nt->kind == TY_REF ? nt->ref->sub : nt;
            string src, sz;
            if (rt->kind == TY_ARRAY || rt->kind == TY_SLICE) {
                PayloadOf(an[0], src, sz);
            } else {
                auto tv = T();
                FixedLocal(rt, tv, GenX(an[0]));
                src = cat("(const uint8_t *)&", tv);
                sz = cat("sizeof(", tv, ")");
            }
            auto s = T();
            L("sl_u8 ", s, " = { (uint8_t *)", src, ", ", sz, " };");
            L("gs_ct_emit(", s, ");");
            return {};
        }
        case B_BAKED: {
            // The static bytes of a `#run`'s value: a view of them for an array, else a copy
            // into a value of the type (the layout is the type's, as an image's is).
            auto &blob = *c->shaderblob;
            auto t = c->rettypes[0];
            auto tv = T();
            auto tn = [](TypeExpr *x) { string s; x->Dump(s); return s; };
            unordered_set<const void *> ptr_seen;
            function<bool(TypeExpr *)> has_ptr_like = [&](TypeExpr *x) -> bool {
                if (!x) return false;
                if (x->kind == TY_SLICE) return true;
                if (x->kind == TY_REF) return x->ref->lenstorage < 0;
                if (x->kind == TY_ARRAY) return has_ptr_like(x->arr->sub);
                if (x->kind == TY_STRUCT) {
                    auto si = SI(x);
                    if (!si || !ptr_seen.insert(si).second) return false;
                    for (auto ft : si->ftypes) if (has_ptr_like(ft)) return true;
                    return false;
                }
                if (x->kind == TY_ENUM) {
                    auto ei = EIOf(x);
                    if (!ei || !ptr_seen.insert(ei).second) return false;
                    for (auto &vf : ei->vftypes)
                        for (auto ft : vf) if (has_ptr_like(ft)) return true;
                    return false;
                }
                if (x->kind == TY_VARIANT) {
                    auto ei = EIVar(x);
                    auto vi = ei ? ei->en->VariantIndex(x->var->variant) : -1;
                    if (!ei || vi < 0 || (size_t)vi >= ei->vftypes.size() ||
                        !ptr_seen.insert(&ei->vftypes[vi]).second) return false;
                    for (auto ft : ei->vftypes[vi]) if (has_ptr_like(ft)) return true;
                    return false;
                }
                return false;
            };
            if (ast.target.ptr_bits != (int)(sizeof(void *) * 8)) {
                auto check_t = t->kind == TY_SLICE ? t->sub : t;
                if (has_ptr_like(check_t))
                    Fail(ln, cat("cannot bake `#run` value of type ", tn(t),
                                 " containing pointers/slices across ", (int)(sizeof(void *) * 8),
                                 "-bit host and ", ast.target.ptr_bits, "-bit target"));
            }
            if (t->kind == TY_SLICE) {
                auto es = FixedSize(t->sub);
                if (es ? blob.size() % es : blob.size())
                    Fail(ln, cat("the #run's value is ", (int64_t)blob.size(), " bytes: not a whole number of ",
                                 tn(t->sub), " elements"));
                L(CT(t), " ", tv, " = { (void *)", BlobRaw(blob), ", ", es ? (int64_t)blob.size() / es : 0, " };");
            } else {
                if ((int64_t)blob.size() != FixedSize(t))
                    Fail(ln, cat("the #run's value is ", (int64_t)blob.size(), " bytes, not the ",
                                 FixedSize(t), " of a ", tn(t)));
                FixedLocal(t, tv);
                L("GS_MEMCPY(&", tv, ", ", BlobRaw(blob), ", ", (int64_t)blob.size(), ");");
            }
            return { tv };
        }
        case B_THREAD_WAIT: {
            if (!usesthreads) BailIfWorker();
            usesthreads = true;
            // Emitted here, not returned as text: a discarded result would
            // drop the wait.
            auto t = T();
            if (an.size() == 1) {
                auto id = GenX(an[0]);
                L("uint8_t ", t, " = gs_thread_wait(", id, ", NULL, NULL, ",
                  LocArgs(ln, AB_THREAD), ");");
                return { t };
            }
            // thread_wait(id, msg): the abort's message, which this wait takes
            // if no wait has, appended to msg.
            // Resolve both arguments before waiting, even when there is no
            // message. Computing the output location may change the id.
            auto id = GenPure(an[0]);
            auto out = RecvLoc(an[1]);
            PinLoc(out);
            auto m = T(), n = T();
            L("uint8_t *", m, ";");
            L("int64_t ", n, ";");
            L("uint8_t ", t, " = gs_thread_wait(", id, ", &", m, ", &", n, ", ",
              LocArgs(ln, AB_THREAD),
              ");");
            L("if (", m, ") {");
            ind++;
            AppendBytes(out, m, n, ln);
            L("gs_free_msg(", m, ");");
            ind--;
            L("}");
            return { t };
        }
        case B_THREAD_SPAWN: case B_THREAD_SPAWN_CONTAINED: return EmitThreadSpawn(c, an);
        case B_QPUT: case B_MPUT: case B_MPUT_ALL: {
            // mput(worker, v) and mput_all(v) put in mailboxes, the worker
            // evaluated first (docs/design/addressed_queues.md).
            auto vi = c->builtin == B_MPUT ? 1 : 0;
            auto t = an[vi]->exprtype;
            auto q = QueueFor(t);
            auto put = c->builtin == B_QPUT ? cat("gs_qput(&", q, ", ")
                     : c->builtin == B_MPUT ? cat("gs_mput(", GenX(an[0]), ", &", q, ", ")
                                            : cat("gs_mput_all(&", q, ", ");
            auto rt = c->builtin == B_MPUT_ALL ? "int64_t " : "uint8_t ";
            // Emitted here, not returned as text: a discarded result would
            // drop the put.
            auto ok = T();
            if (IsResz(t)) {
                auto src = GenLoc(an[vi]);
                if (src.t->kind == TY_REF) DerefLoc(src);
                string stk;
                auto base = BytesTemp(stk);
                EmitRzImage(src, t, stk, ln);
                L(rt, ok, " = ", put, base, ", ", Top(stk), " - ", base, ");");
            } else if (IsBytesT(t)) {
                auto p = GenPtr(an[vi]);
                L(rt, ok, " = ", put, p, ", ", SizeX(t, p), ");");
            } else {
                auto tv = T();
                FixedLocal(t, tv, GenX(an[vi]));
                L(rt, ok, " = ", put, "&", tv, ", ", FixedSize(t), ");");
            }
            return { ok };
        }
        case B_QLIMIT: {
            auto q = QueueFor(c->qtype);
            auto n = GenX(an[0]);
            L("gs_qlimit(&", q, ", ", n, ", ", c->nobc ? DebugLocArgs(ln) : LocArgs(ln, AB_THREAD), ");");
            return {};
        }
        case B_QGET: case B_QPOLL: case B_MGET: case B_MPOLL: {
            auto t = c->rettypes[0];
            auto q = QueueFor(t);
            auto nn = T();
            // qpoll<T>() and qget<T>(ms) say whether a value came; mget and
            // mpoll are the same on the caller's mailbox.
            auto poll = c->rettypes.size() > 1;
            if (!poll) MayAbort(ln, AB_WAIT);
            auto mail = c->builtin == B_MGET || c->builtin == B_MPOLL ? "gs_m" : "gs_q";
            if (c->builtin == B_QPOLL || c->builtin == B_MPOLL) L("gs_qnode *", nn, " = ", mail, "poll(&", q, ");");
            else if (poll) L("gs_qnode *", nn, " = ", mail, "wait(&", q, ", ", GenX(an[0]), ");");
            else L("gs_qnode *", nn, " = ", mail, "get(&", q, ");");
            string got;
            if (poll) {
                got = T();
                L("uint8_t ", got, " = ", nn, " != NULL;");
            }
            if (IsResz(t)) {
                // The image is [int64 count][fixed fields][tail elements]
                // (see qput). The elements go to the destination's top;
                // the count, and a frame object's fixed fields, to the
                // receiving header or frame object (a temporary without
                // a receiver).
                EmitCoreTypes();
                string stk = d0.k == DK_STACK && !d0.lenlv.empty() ? d0.s : "";
                string lenlv = d0.k == DK_STACK ? d0.lenlv : "";
                string hv;
                if (stk.empty()) {
                    hv = RzTemp(t, stk);
                    lenlv = RzLenLv(t, hv);
                }
                auto fo = IsFrameObj(t);
                TypeExpr *ca = IsColsArr(t) ? t : (fo && IsColsArr(FoTailArr(t))) ? FoTailArr(t) : nullptr;
                auto cnt = fo ? cat(FoTailHdr(t, lenlv), ".len") : lenlv;
                auto hdr = fo ? FoTailHdr(t, lenlv)
                              : (lenlv.size() >= 4 && lenlv.compare(lenlv.size() - 4, 4, ".len") == 0
                                     ? lenlv.substr(0, lenlv.size() - 4) : string());
                auto image = cat("(uint8_t *)(", nn, " + 1) + 8");
                auto n = cat("(", nn, "->size - 8)");
                if (fo) {
                    // The zero value until the image is read (a missed poll
                    // leaves it), with the tail header at the top, where
                    // the elements land.
                    L("GS_MEMZERO(&", lenlv, ", sizeof(", lenlv, "));");
                    if (ca) {
                        if (poll) EmitColsPlace(ca, hdr, Top(stk), true);
                    } else {
                        AlignStk(stk, ReszElemAlign(t));
                        L(hdr, ".base = ", Top(stk), ";");
                    }
                } else if (poll) {
                    if (ca) {
                        if (!hdr.empty()) EmitColsPlace(ca, hdr, Top(stk), true);
                        else {
                            auto &ci = Cols(ca->arr->sub);
                            L("(void)gs_cols_place(", Top(stk), ", ", ci.fld.size(), ", ", ci.szname, ", 1);");
                        }
                    }
                    L(lenlv, " = 0;");
                }
                L(poll ? cat("if (", nn, ") {") : string("{"));
                ind++;
                if (fo) {
                    auto pre = FoPrefixSize(t);
                    L("GS_MEMCPY(&", lenlv, ", ", image, ", ", pre, ");");
                    image = cat(image, " + ", pre);
                    n = cat("(", nn, "->size - 8 - ", pre, ")");
                }
                if (ca) {
                    EmitColsUnpack(body, string(ind * 4, ' '), ca, hdr, cnt, Top(stk), image,
                                   cat("*(gs_i64 *)(", nn, " + 1)"));
                } else {
                    L(cnt, " = *(gs_i64 *)(", nn, " + 1);");
                    Reserve(stk, n);
                    L("GS_MEMCPY(", Top(stk), ", ", image, ", (size_t)", n, ");");
                    Bump(stk, n);
                }
                L("gs_qnode_free(", nn, ");");
                ind--;
                L("}");
                return poll ? vector<string> { hv, got } : vector<string> { hv };
            }
            if (IsBytesT(t)) {
                string stk = d0.k == DK_STACK ? d0.s : "";
                string base = T();
                if (stk.empty()) {
                    stk = AllocStk(false);
                    L("uint8_t *", base, " = ", Top(stk), ";");
                    SaveBase(false, stk, base);
                } else {
                    L("uint8_t *", base, " = ", Top(stk), ";");
                }
                if (poll) L("if (", nn, ") {");
                else L("{");
                ind++;
                Reserve(stk, cat(nn, "->size"));
                L("GS_MEMCPY(", Top(stk), ", ", nn, " + 1, (size_t)", nn, "->size);");
                Bump(stk, cat(nn, "->size"));
                L("gs_qnode_free(", nn, ");");
                ind--;
                if (poll) {
                    // A missed poll still yields a valid (zero) value.
                    L("} else {");
                    ind++;
                    Reserve(stk, cat(MinBytes(t, true)));
                    L("GS_MEMZERO(", Top(stk), ", ", MinBytes(t, true), ");");
                    Bump(stk, cat(MinBytes(t, true)));
                    ind--;
                }
                L("}");
                return poll ? vector<string> { base, got } : vector<string> { base };
            }
            auto tv = T();
            FixedLocal(t, tv);
            if (!FixedSize(t)) {
                // A value of no bytes (§3.4): the node holds none to fill the
                // object C gives it.
                L("GS_MEMZERO(&", tv, ", sizeof(", tv, "));");
                L("gs_qnode_free(", nn, ");");
            } else if (poll) {
                L("GS_MEMZERO(&", tv, ", sizeof(", tv, "));");
                L("if (", nn, ") { GS_MEMCPY(&", tv, ", ", nn, " + 1, sizeof(", tv,
                  ")); gs_qnode_free(", nn, "); }");
            } else {
                L("GS_MEMCPY(&", tv, ", ", nn, " + 1, sizeof(", tv, "));");
                L("gs_qnode_free(", nn, ");");
            }
            return poll ? vector<string> { tv, got } : vector<string> { tv };
        }
        case B_PUSH: return EmitPush(an, ln, c->nobc);
        case B_APPEND: EmitAppend(an, ln, c->nobc); return {};
        case B_INDEX_OF: {
            // The checker proved the reference is an element of this very
            // array (§3.3), so the distance is a whole number of elements
            // inside the length: an exact divide, nothing to check.
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            auto rx = GenX(an[1]);
            if (c->poolcheck) {
                // Not provably an element of this array: one compare rejects
                // an address before the elements, which wraps, or past them.
                auto esz = FixedSize(v.elem);
                auto off = T(), i = T();
                L("uint64_t ", off, " = (uint64_t)((uintptr_t)(", rx, ") - (uintptr_t)(",
                  v.elems, "));");
                L("if (", off, " % ", esz, " || ", off, " / ", esz, " >= (uint64_t)(", v.len,
                  ")) ", FailCall("GS_E_ARRAYSLICE", an.size() > 2 ? an[2] : nullptr, ln), ";");
                L("int64_t ", i, " = (int64_t)(", off, " / ", esz, ");");
                return { i };
            }
            return { cat("(((uint8_t *)(", rx, ") - (uint8_t *)(", v.elems, ")) / ",
                         FixedSize(v.elem), ")") };
        }
        case B_CHECK_LENGTH: {
            auto lv = RecvLoc(an[0]);
            return { SliceLen(an[1], ArrayView(lv).elem, ln, "GS_E_ARRAYLEN",
                              an.size() > 2 ? an[2] : nullptr) };
        }
        case B_CHUNK: case B_CHUNK_AT: {
            // The run's bounds come from the runtime, which checks them;
            // the slice is then the receiver's elements between them, as
            // GenSlice makes one.
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            auto elems = T();
            L(v.typedelems ? CT(v.elem) : string("uint8_t"), " *", elems, " = ", v.elems, ";");
            auto lenv = T();
            L("int64_t ", lenv, " = ", v.len, ";");
            auto lo = T(), hi = T();
            L("int64_t ", lo, ", ", hi, ";");
            if (c->builtin == B_CHUNK) {
                auto k = GenPure(an[1]);
                auto n = GenPure(an[2]);
                L("gs_chunk(", lenv, ", ", k, ", ", n, ", &", lo, ", &", hi, ", ",
                  c->nobc ? DebugLocArgs(ln) : LocArgs(ln, AB_CHUNK),
                  ");");
            } else {
                auto b = GenPure(an[1]);
                auto k = GenPure(an[2]);
                L("gs_chunk_at(", lenv, ", (const gs_i64 *)", b, ".data, ", b, ".len, ", k,
                  ", ", checkedchunks.count(c), ", &", lo, ", &", hi, ", ",
                  LocArgs(ln, AB_CHUNK), ");");
            }
            auto et = ast.SliceOf(v.elem, ln);
            auto dp = v.typedelems ? elems : cat("(", CT(v.elem), " *)(", elems, ")");
            auto t = T();
            L(CT(et), " ", t, " = { ", dp, " + ", lo, ", ", hi, " - ", lo, " };");
            return { t };
        }
        case B_RANGE_INDEX: {
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            auto sv = GenPure(an[1]);
            auto esz = FixedSize(v.elem);
            auto fail = FailCall("GS_E_ARRAYSLICE", an.size() > 2 ? an[2] : nullptr, ln);
            auto i = T();
            L("int64_t ", i, " = 0;");
            if (!esz) {
                L("if ((uint64_t)", sv, ".len > (uint64_t)(", v.len, ")) ", fail, ";");
            } else if (!c->poolcheck) {
                L("if (", sv, ".len) ", i, " = ((uint8_t *)", sv,
                  ".data - (uint8_t *)(", v.elems, ")) / ", esz, ";");
            } else {
                L("if (", sv, ".len) {");
                ind++;
                auto off = T();
                L("uint64_t ", off, " = (uint64_t)((uintptr_t)", sv,
                  ".data - (uintptr_t)(", v.elems, "));");
                L("if (", off, " % ", esz, " || ", off, " / ", esz,
                  " >= (uint64_t)(", v.len, ") || (uint64_t)", sv,
                  ".len > (uint64_t)(", v.len, ") - ", off, " / ", esz, ") ", fail, ";");
                L(i, " = (int64_t)(", off, " / ", esz, ");");
                ind--;
                L("}");
            }
            return { i };
        }
        case B_POP: {
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            auto elem = v.elem;
            auto esz = FixedSize(elem);
            auto ak = lv.t->arr->akind;
            string at;
            if (ak == A_GROWSHRINK || ak == A_GROW) {
                NoteLen(lv.stk, v.lenlv, lv.lenroot);
                // On empty, the stack top would drop below the elements.
                if (!c->nobc)
                    L("if (", v.len, " <= 0) ", AbortCall("GS_E_POP", ln, AB_POP), ";");
                L(v.lenlv, "--;");
                // The array tops its stack: the element region ends at top.
                L(TopW(lv.stk), " -= ", esz, ";");
                at = Top(lv.stk);
            } else {
                auto nl = T();
                L("int64_t ", nl, " = ", v.len, " - 1;");
                // On empty, the stored length would wrap.
                if (!c->nobc) L("if (", nl, " < 0) ", AbortCall("GS_E_POP", ln, AB_POP), ";");
                L(v.lenlv, " = (", LenCast(lv), ")", nl, ";");
                at = cat("(", ElemAddr(v, nl), ")");
            }
            // The element leaves as a read of the slot it leaves, whose
            // bytes nothing writes over until the array grows again: a
            // destination stores it at once, and an operand followed by
            // statements is read into a temporary first (GenOperandVal). A
            // relative-reference element is the plain reference it loads as
            // (§3.9), its offset measured from that slot.
            if (IsRelRef(elem))
                return { LoadLoc(BytesLoc(at, elem, lv), c->rettypes[0], ln) };
            return { cat("(*(", CT(elem), " *)", at, ")") };
        }
        case B_POP_N: {
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            auto ak = lv.t->arr->akind;
            if (ak != A_LIMITED) NoteLen(lv.stk, v.lenlv, lv.lenroot);
            auto nn = GenPure(an[1]);
            // The length is read after the count, which may have changed it.
            auto ol = T();
            L("int64_t ", ol, " = ", v.len, ";");
            // One unsigned compare rejects both a count past the length and
            // a negative one, which wraps to above any length.
            if (!c->nobc)
                L("if ((uint64_t)(", nn, ") > (uint64_t)", ol, ") ", AbortCall("GS_E_POPN", ln, AB_POPN), ";");
            L(v.lenlv, " = (", LenCast(lv), ")(", ol, " - (int64_t)(", nn, "));");
            if (ak == A_GROWSHRINK || ak == A_GROW)
                L(TopW(lv.stk), " -= (int64_t)(", nn, ") * ", FixedSize(v.elem), ";");
            return {};
        }
        case B_RESIZE: {
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            auto elem = v.elem;
            auto esz = FixedSize(elem);
            auto ak = lv.t->arr->akind;
            auto relref = IsRelRef(elem);
            if (ak != A_LIMITED) NoteLen(lv.stk, v.lenlv, lv.lenroot);
            auto nn = T();
            L("int64_t ", nn, " = (int64_t)(", GenX(an[1]), ");");
            string fv;
            if (an.size() > 2) {
                if (relref) {
                    fv = T();
                    L("uint8_t *", fv, " = (uint8_t *)(", GenX(an[2]), ");");
                } else fv = GenPure(an[2]);
            }
            auto ol = T();
            L("int64_t ", ol, " = ", v.len, ";");
            // A negative target length shrinks past empty: the same
            // corruption as a pop on an empty array. An unsigned `n` above
            // INT64_MAX casts negative and is rejected here as well.
            if (!c->nobc) L("if ((int64_t)(", nn, ") < 0) ", AbortCall("GS_E_RESIZENEG", ln, AB_RESIZE), ";");
            L("if (", nn, " < ", ol, ") {");
            ind++;
            L(v.lenlv, " = (", LenCast(lv), ")", nn, ";");
            if (ak == A_GROWSHRINK || ak == A_GROW)
                L(TopW(lv.stk), " = (uint8_t *)(", v.elems, ") + ", nn, " * ", esz, ";");
            ind--;
            if (fv.empty() && c->nobc) {
                L("}");
                return {};
            }
            L("} else if (", nn, " > ", ol, ") {");
            ind++;
            if (fv.empty()) {
                L(AbortCall("GS_E_RESIZEFILL", ln, AB_RESIZE), ";");
            } else {
                if (ak == A_LIMITED && !c->nobc)
                    L("if (", nn, " > ", LimitedCap(lv), ") ", AbortCall("GS_E_CAPACITY", ln, AB_CAPACITY), ";");
                // The new slots of a resizable are filled through a cursor of
                // their own, so no element store can be taken to change the
                // stack's top (a byte store may alias it in C), and the top
                // is written once, after the fill.
                string cur;
                if (ak != A_LIMITED && !(relref && elem->ref->lenstorage == IS_VARINT)) {
                    ReserveMul(lv.stk, cat("(", nn, " - ", ol, ")"), esz);
                    cur = T();
                    L("uint8_t *", cur, " = ", Top(lv.stk), ";");
                }
                int fillbyte = 0;
                if (!cur.empty() && !relref && UniformFillByte(an[2], elem, fillbyte)) {
                    L("if ((uint64_t)(", nn, ") > GS_STACK_RESERVE / ", esz,
                      ") gs_stack_overflow(", cur, ");");
                    auto bytes = cat("(", nn, " - ", ol, ") * ", esz);
                    L("memset(", cur, ", ", fillbyte, ", (size_t)(", bytes, "));");
                    L(cur, " += ", bytes, ";");
                } else {
                    auto iv = T();
                    L("for (int64_t ", iv, " = ", ol, "; ", iv, " < ", nn, "; ", iv, "++) {");
                    ind++;
                    if (relref) {
                        if (ak == A_LIMITED) {
                            EmitRelStoreAt(cat("(uint8_t *)(", ElemAddr(v, iv), ")"), elem, fv, ln,
                                           true);
                        } else if (cur.empty()) {
                            EmitRelStore(lv.stk, elem, fv, ln);
                        } else {
                            EmitRelStoreAt(cur, elem, fv, ln, true);
                            L(cur, " += ", esz, ";");
                        }
                    } else if (ak == A_LIMITED) {
                        if (v.typedelems) L(v.elems, "[", iv, "] = ", fv, ";");
                        else L("*(", CT(elem), " *)(", ElemAddr(v, iv), ") = ", fv, ";");
                    } else {
                        L("*(", CT(elem), " *)", cur, " = ", fv, ";");
                        L(cur, " += ", esz, ";");
                    }
                    ind--;
                    L("}");
                }
                if (!cur.empty()) L(TopW(lv.stk), " = ", cur, ";");
                L(v.lenlv, " = (", LenCast(lv), ")", nn, ";");
            }
            ind--;
            L("}");
            return {};
        }
        case B_CLEAR: {
            auto lv = RecvLoc(an[0]);
            auto v = ArrayView(lv);
            // A resizable is the topmost value on its stack for its whole
            // life (§1.3), so both flavors hand the element region back by
            // dropping the top to the base; a limited array's capacity is
            // reserved and only its length moves.
            auto ak = lv.t->arr->akind;
            if (ak == A_GROWSHRINK || ak == A_GROW) {
                NoteLen(lv.stk, v.lenlv, lv.lenroot);
                L(TopW(lv.stk), " = (uint8_t *)(", v.elems, ");");
            }
            L(v.lenlv, " = 0;");
            return {};
        }
        case B_ALLOC_INDEX: case B_ALLOC_REF: return EmitAlloc(c, an, ln);
        case B_ALLOC_SLICE: case B_REALLOC_SLICE: case B_FREE_SLICE:
            return EmitSlicePool(c, an, ln);
        case B_FREE: {
            auto lv = RecvLoc(an[0]);
            assert(!lv.fl.empty());
            // A freelist entry will become an unchecked element address at
            // allocation, so only an existing slot may enter it. Evaluate
            // the argument once, then use the ordinary array bounds check
            // (including its unsigned comparison for negative/large indices),
            // unless it is proven.
            auto x = GenPure(an[1]);
            string i;
            if (c->nobc) {
                i = Checked("int64_t", x);
            } else {
                MayAbort(ln, AB_INDEX);
                i = Checked("int64_t", IndexCheck(x, lv.lenlv, CallerLoc(ln)));
            }
            Reserve(lv.flstk, "8");
            L("*(gs_i64 *)", Top(lv.flstk), " = ", i, ";");
            L(TopW(lv.flstk), " += 8;");
            L(lv.fl, ".len++;");
            return {};
        }
        case B_TAKE: {
            // The value leaves its place, which is left holding nothing.
            auto t = c->rettypes[0];
            if (auto st = an[0]->exprtype; st && IsRelRef(st)) {
                // A relative link: the reference it stands for is loaded,
                // and the slot left with the null offset.
                auto slot = RelSlotNow(an[0]);
                auto v = Snapshot(t, LoadLoc(slot, t, ln));
                L("*(", RelCT(st), " *)(", slot.s, ") = 0;");
                return { v };
            }
            auto place = LinearPlace(an[0], t);
            auto v = Snapshot(t, place);
            EmitLinearEmpty(place, t);
            return { v };
        }
        case B_REPLACE: {
            // The new value is evaluated before the old one is read: what
            // computing it takes out of the place is not read out again.
            auto t = c->rettypes[0];
            if (auto st = an[0]->exprtype; st && IsRelRef(st)) {
                auto slot = RelSlotNow(an[0]);
                auto nv = Snapshot(t, GenX(an[1]));
                auto old = Snapshot(t, LoadLoc(slot, t, ln));
                EmitRelStoreAt(slot.s, st, nv, ln, false, RelFacts {});
                return { old };
            }
            auto place = LinearPlace(an[0], t);
            auto nv = Snapshot(t, GenXD(an[1], t));
            auto old = Snapshot(t, place);
            L(place, " = ", nv, ";");
            return { old };
        }
        default:
            Fail(ln, cat("builtin not implemented: ", builtindefs[c->builtin].name));
    }
}

// Check every value-bearing byte against the first one. A nested repeat
// contributes the same bytes no matter how many times it is repeated.
GOOSE_IMPL bool CodeGen::CheckFillBytes(Node *n, TypeExpr *t, int &byte) {
    if (!n || !t || !IsFix(t)) return false;
    auto put = [&](uint64_t v, int64_t size) {
        for (int64_t i = 0; i < size; i++, v >>= 8) {
            if (byte < 0) byte = (uint8_t)v;
            if (byte != (uint8_t)v) return false;
        }
        return true;
    };
    if (Is<NullLit>(n)) {
        // The null of every optional reference is all zero bytes: a null
        // pointer, a fat reference's { 0, 0 }, a relative offset of 0. An
        // optional index's is all ones.
        if (IsIndexOpt(t)) return put(IndexNull(t->intstorage), IntSize(t->intstorage));
        if (t->kind != TY_REF || !t->ref->optional) return false;
        return put(0, 1);
    }
    if (n->exprtype && !TEq(n->exprtype, t)) return false;
    switch (t->kind) {
        case TY_INT: {
            auto i = Is<IntLit>(n);
            if (!i || t->intstorage == IS_VARINT) return false;
            return put((uint64_t)i->val, IntSize(t->intstorage));
        }
        case TY_BOOL: {
            auto b = Is<BoolLit>(n);
            return b && put(b->val ? 1 : 0, 1);
        }
        case TY_FLT: {
            auto f = Is<FltLit>(n);
            if (!f) return false;
            if (t->fltstorage == FS_F32) {
                auto v = (float)f->val;
                uint32_t b32;
                memcpy(&b32, &v, 4);
                return put(b32, 4);
            }
            uint64_t bits;
            memcpy(&bits, &f->val, 8);
            return put(bits, 8);
        }
        case TY_STRUCT: {
            auto sl = Is<StructLit>(n);
            auto si = SI(t);
            if (!sl || sl->sinst != si) return false;
            for (size_t fi = 0; fi < si->st->fields.size(); fi++) {
                if (si->st->fields[fi].ispad) continue;
                auto init = sl->InitFor((int)fi);
                auto ft = si->ftypes[fi];
                // An omitted field is an optional reference left null.
                if (!init) {
                    if (ft->kind != TY_REF || !ft->ref->optional) return false;
                    if (!put(0, 1)) return false;
                } else if (!CheckFillBytes(init, ft, byte)) {
                    return false;
                }
            }
            return true;
        }
        case TY_ARRAY: {
            auto al = Is<ArrayLit>(n);
            if (!al || t->arr->akind != A_FIXED) return false;
            if (al->fillval) return CheckFillBytes(al->fillval, t->arr->sub, byte);
            if ((int64_t)al->elems.size() != ArrSize(t->arr)) return false;
            for (auto e : al->elems)
                if (!CheckFillBytes(e, t->arr->sub, byte)) return false;
            return true;
        }
        default: return false;
    }
}

// Whether every value-bearing byte a fill of literal n stores into slots of
// type t is the same byte, which a memset can then write.
GOOSE_IMPL bool CodeGen::UniformFillByte(Node *n, TypeExpr *t, int &byte) {
    byte = -1;
    return CheckFillBytes(n, t, byte) && byte >= 0;
}

// The element `n` a push or an alloc adds to an array of `elem`, as far as
// it goes before its slot is claimed. The receiver is evaluated, then the
// argument, then the element is added (§2), and the argument may itself
// grow the array. A fixed-size element is therefore evaluated here, so that
// it follows whatever the argument added and the returned reference names
// it, and a relative-reference element is the plain reference its slot
// encodes. A variable-size element, and a fixed one holding relative
// references of either form (a self-relative offset measures from where the
// element lives, an `in pool` `self` is its position in the pool), are built
// at the slot instead and give nothing here; the checker keeps the array
// from growing while such a value is under construction (§1.3,
// BuiltInPlace).
GOOSE_IMPL string CodeGen::ElemValue(Node *n, TypeExpr *elem) {
    if (IsRelRef(elem)) {
        auto ev = T();
        L("uint8_t *", ev, " = (uint8_t *)(", GenX(n), ");");
        return ev;
    }
    if (IsBytesT(elem) || HasRelRef(elem)) return "";
    // A local variable keeps its value up to the store: only the array's
    // own bookkeeping runs in between.
    auto x = GenXD(n, elem);
    return Is<Ident>(n) && IsCName(x) ? x : Snapshot(elem, x);
}

// Writes the fixed-size element `n`, given what ElemValue made of it, into
// the claimed slot the typed pointer `e` names.
GOOSE_IMPL void CodeGen::StoreElemAt(Node *n, TypeExpr *elem, const string &e, const string &ev,
                                 Line ln) {
    // A relative-reference element stores the offset from its own slot,
    // not the pointer (§3.9).
    if (IsRelRef(elem))
        EmitRelStoreAt(cat("(uint8_t *)", e), elem, ev, ln, true, RelValue(n));
    else if (ev.empty()) GenAny(n, Dst { DK_LVALUE, cat("(*", e, ")"), elem });
    else StoreWhole(e, elem, ev);
}

GOOSE_IMPL vector<string> CodeGen::EmitPush(vector<Node *> &an, Line ln, bool nobc) {
    auto lv = RecvLoc(an[0]);
    auto v = ArrayView(lv);
    auto elem = v.elem;
    auto ak = lv.t->arr->akind;
    auto ev = ElemValue(an[1], elem);
    string ref;
    if (ak == A_LIMITED) {
        auto nl = T();
        L("int64_t ", nl, " = ", v.len, ";");
        if (!nobc)
            L("if (", nl, " >= ", LimitedCap(lv), ") ", AbortCall("GS_E_CAPACITY", ln, AB_CAPACITY), ";");
        auto e = T();
        L(CT(elem), " *", e, " = (", CT(elem), " *)(", ElemAddr(v, nl), ");");
        StoreElemAt(an[1], elem, e, ev, ln);
        L(v.lenlv, " = (", LenCast(lv), ")(", nl, " + 1);");
        ref = e;
    } else {
        assert(!lv.stk.empty());
        NoteLen(lv.stk, v.lenlv, lv.lenroot);
        // A value evaluated ahead goes out at the top, and the element is
        // then the one just below it: a read of the top a destination takes
        // at once, and an operand followed by statements into a temporary
        // (GenOperandVal), as a pop's value is.
        if (!ev.empty() && !IsRelRef(elem)) {
            EmitValStore(lv.stk, elem, ev);
            L(v.lenlv, "++;");
            ref = cat("((", CT(elem), " *)(", Top(lv.stk), " - ", FixedSize(elem), "))");
            return { NewElemResult(ref, elem, lv, ln) };
        }
        auto e = T();
        if (IsBytesT(elem)) {
            L("uint8_t *", e, " = ", Top(lv.stk), ";");
        } else {
            L(CT(elem), " *", e, " = (", CT(elem), " *)", Top(lv.stk), ";");
        }
        // StoreElemAt's three cases, at the stack's top, which each moves
        // past the element.
        Abandoning elemexit(*this, { lv.stk, cat("(uint8_t *)", e), "" });
        if (IsRelRef(elem))
            EmitRelStore(lv.stk, elem, ev, ln, RelValue(an[1]));
        else if (ev.empty()) GenConstruct(an[1], lv.stk, elem);
        else EmitValStore(lv.stk, elem, ev);
        L(v.lenlv, "++;");
        ref = e;
    }
    return { NewElemResult(ref, elem, lv, ln) };
}

// What push and alloc_ref return for the element just added at `e`, a
// pointer to its slot: a reference to it (§3.3), which a receiver decaying it
// loads from (CallVal0). An element that is itself a reference gives the one
// it holds instead, loaded if relative, as `&` of it does: there are no
// references to references (§3.8).
GOOSE_IMPL string CodeGen::NewElemResult(const string &e, TypeExpr *elem, const Loc &lv, Line ln) {
    if (elem->kind != TY_REF) return e;
    if (elem->ref->lenstorage >= 0) return LoadLoc(BytesLoc(e, elem, lv), elem, ln);
    return Snapshot(elem, cat("*", e));
}

GOOSE_IMPL void CodeGen::EmitAppend(vector<Node *> &an, Line ln, bool nobc) {
    auto lv = RecvLoc(an[0]);
    auto v = ArrayView(lv);
    auto elem = v.elem;
    auto ak = lv.t->arr->akind;
    auto src = an[1];
    // Appending copy(x) appends x: the run is a copy of its elements
    // either way.
    if (auto c = Is<Call>(src); c && c->builtin == B_COPY) src = c->FirstArg();
    // append(f()) where f returns a resizable, or a variable array in the
    // element-run form (C.3): the callee emits raw elements at our top and
    // hands back the count -- contiguous by construction (§7.3). A callee
    // with no run form falls back to a value-form call with its length
    // prefix slid out (inside EmitSpecCall). Control expressions, including
    // inlined calls, pass the same destination to each branch.
    auto st = src->exprtype;
    auto asrun = IsResz(st) || (st->kind == TY_ARRAY && st->arr->akind == A_VAR);
    auto fresh = Is<Call>(src) || IsCtl(src);
    if (ak != A_LIMITED) NoteLen(lv.stk, v.lenlv, lv.lenroot);
    if (fresh && asrun && ak != A_LIMITED) {
        auto nn = T(), base = T();
        L("int64_t ", nn, " = 0;");
        L("uint8_t *", base, " = ", Top(lv.stk), ";");
        Abandoning runexit(*this, { lv.stk, base, "" });
        GenAny(src, Dst { DK_STACK, lv.stk, st, nn });
        L(v.lenlv, " += ", nn, ";");
        return;
    }
    if (fresh && st->kind == TY_ARRAY && st->arr->akind == A_LIMITED &&
        ArrSize(st->arr) < 0 && ak != A_LIMITED) {
        // Build the limited result on the receiving stack, then remove its
        // capacity/length header and unused capacity in place. Only its live
        // elements belong to the appended run.
        auto base = T(), nn = T(), bytes = T();
        L("uint8_t *", base, " = ", Top(lv.stk), ";");
        Abandoning runexit(*this, { lv.stk, base, "" });
        GenAny(src, Dst { DK_STACK, lv.stk, st });
        L("int64_t ", nn, " = *(gs_u32 *)(", base, " + 4);");
        L("int64_t ", bytes, " = ", nn, " * ", FixedSize(elem), ";");
        L("memmove(", base, ", ", base, " + 8, (size_t)", bytes, ");");
        L(TopW(lv.stk), " = ", base, " + ", bytes, ";");
        L(v.lenlv, " += ", nn, ";");
        return;
    }
    // A literal of elements that are not fixed-size, or that hold relative
    // references (measured from where they are written), builds its run
    // where the elements stay (§4.3): at the receiver's top, or in a limited
    // array's free slots, the checker keeping the receiver from growing
    // meanwhile. Other elements are evaluated first, as a pushed fixed-size
    // one is, and copied.
    if (auto al = Is<ArrayLit>(src); al && (IsBytesT(elem) || HasRelRef(elem))) {
        if (IsBytesT(elem)) {
            auto nn = T(), base = T();
            L("int64_t ", nn, " = 0;");
            L("uint8_t *", base, " = ", Top(lv.stk), ";");
            Abandoning runexit(*this, { lv.stk, base, "" });
            GenArrayLit(al, lv.stk, nn);
            L(v.lenlv, " += ", nn, ";");
            return;
        }
        auto count = LitCount(al);
        string ol, at = Top(lv.stk);
        if (ak == A_LIMITED) {
            ol = T();
            L("int64_t ", ol, " = ", v.len, ";");
            if (!nobc)
                L("if (", ol, " + ", count, " > ", LimitedCap(lv), ") ", AbortCall("GS_E_CAPACITY", ln, AB_CAPACITY), ";");
            at = ElemAddr(v, ol);
        } else {
            ReserveMul(lv.stk, cat(count), FixedSize(elem));
            at = Top(lv.stk);
        }
        // The run is a fixed array of the literal's type laid over the slots.
        auto rt = CT(src->exprtype);
        auto p = T();
        L(rt, " *", p, " = (", rt, " *)(", at, ");");
        FixedArrayLitAt(al, cat("(*", p, ")"), true);
        if (ak == A_LIMITED) {
            L(v.lenlv, " = (", LenCast(lv), ")(", ol, " + ", count, ");");
        } else {
            Bump(lv.stk, cat(count * FixedSize(elem)));
            L(v.lenlv, " += ", count, ";");
        }
        return;
    }
    auto se = GenSrcElems(src);
    auto nn = T();
    L("int64_t ", nn, " = ", se.n, ";");
    if (ak == A_LIMITED) {
        auto ol = T();
        L("int64_t ", ol, " = ", v.len, ";");
        if (!nobc)
            L("if (", ol, " + ", nn, " > ", LimitedCap(lv), ") ", AbortCall("GS_E_CAPACITY", ln, AB_CAPACITY), ";");
        L(CopyFn(), "(", ElemAddr(v, ol), ", ", se.elems, ", (size_t)(", nn, " * ",
          FixedSize(elem), "));");
        L(v.lenlv, " = (", LenCast(lv), ")(", ol, " + ", nn, ");");
        return;
    }
    assert(!lv.stk.empty());
    EmitCopyElems(lv.stk, elem, se.elems, nn, se.bytes);
    L(v.lenlv, " += ", nn, ";");
}

GOOSE_IMPL vector<string> CodeGen::EmitAlloc(Call *c, vector<Node *> &an, Line ln) {
    auto lv = RecvLoc(an[0]);
    assert(!lv.fl.empty() && !lv.stk.empty());
    auto v = ArrayView(lv);
    auto elem = v.elem;
    auto esz = FixedSize(elem);
    // The element is evaluated ahead of the freelist bookkeeping, or built
    // at the slot once that is known, as a pushed one is (ElemValue).
    auto ev = ElemValue(an[1], elem);
    // A freelist slot is taken before an element built at it runs its
    // initializers, so nothing they free can change which one it is. A
    // fresh slot at the top joins the array only once the element is
    // written, as a pushed one does: until then no index reaches it, and the
    // checker keeps the array from growing into it meanwhile (§1.3(4)).
    // Freed slots all lie below the length, since a pool never shrinks, so
    // the index tells which kind was taken.
    auto iv = T();
    L("int64_t ", iv, ";");
    L("if (", lv.fl, ".len > 0) {");
    ind++;
    L(lv.fl, ".len--;");
    L(TopW(lv.flstk), " -= 8;");
    L(iv, " = *(gs_i64 *)", Top(lv.flstk), ";");
    ind--;
    L("} else {");
    ind++;
    Reserve(lv.stk, cat(esz));
    L(iv, " = ", lv.lenlv, ";");
    ind--;
    L("}");
    auto e = T();
    L(CT(elem), " *", e, " = (", CT(elem), " *)(", ElemAddr(v, iv), ");");
    StoreElemAt(an[1], elem, e, ev, ln);
    L("if (", iv, " == ", lv.lenlv, ") {");
    ind++;
    L(lv.lenlv, "++;");
    L(TopW(lv.stk), " += ", esz, ";");
    ind--;
    L("}");
    if (c->builtin == B_ALLOC_INDEX) return { iv };
    return { NewElemResult(e, elem, lv, c->line) };
}

// A slice pool (§5.4): the element region grows like any grow-only array's,
// and the runtime's gs_spans_* keep the freelist of (index, count) spans.
GOOSE_IMPL vector<string> CodeGen::EmitSlicePool(Call *c, vector<Node *> &an, Line ln) {
    auto lv = RecvLoc(an[0]);
    assert(!lv.fl.empty() && !lv.stk.empty());
    auto v = ArrayView(lv);
    auto elem = v.elem;
    auto esz = FixedSize(elem);
    assert(esz > 0);   // No element is zero-size (§3.4).
    // A slice handed back becomes an index into the pool. An empty one can be
    // a default slice pointing at no storage at all; with no cells to free or
    // keep, index 0 serves it. A non-empty one the checker rooted at this pool
    // exactly starts a whole number of elements into the length; any other
    // one is checked to, and to end inside the length (§5.4).
    auto indexof = [&](const string &sv) {
        auto i = T();
        if (!c->poolcheck) {
            L("int64_t ", i, " = ", sv, ".len ? ((uint8_t *)", sv, ".data - (uint8_t *)", v.elems,
              ") / ", esz, " : 0;");
            return i;
        }
        L("int64_t ", i, " = 0;");
        L("if (", sv, ".len) {");
        ind++;
        auto off = T();
        L("uint64_t ", off, " = (uint64_t)((uintptr_t)", sv, ".data - (uintptr_t)", v.elems, ");");
        L("if (", off, " % ", esz, " || ", off, " / ", esz, " >= (uint64_t)", lv.lenlv,
          " || (uint64_t)", sv, ".len > (uint64_t)", lv.lenlv, " - ", off, " / ", esz,
          ") ", AbortCall("GS_E_POOLSLICE", ln, AB_POOL), ";");
        L(i, " = (int64_t)(", off, " / ", esz, ");");
        ind--;
        L("}");
        return i;
    };
    if (c->builtin == B_FREE_SLICE) {
        auto sv = GenPure(an[1]);
        L("gs_spans_free(", SpanArgs(lv), ", ", indexof(sv), ", ", sv, ".len);");
        return {};
    }
    string i, n;
    if (c->builtin == B_ALLOC_SLICE) {
        n = SliceLen(an[1], elem, ln);
        i = T();
        L("int64_t ", i, " = ", PlaceRun(lv, n), ";");
        EmitSliceExtend(lv, cat(i, " + ", n), esz);
        EmitDefaultElems(v, i, n, c->defaultinit);
    } else {
        auto sv = GenPure(an[1]);
        n = SliceLen(an[2], elem, ln);
        i = indexof(sv);
        auto ol = T();
        L("int64_t ", ol, " = ", sv, ".len;");
        L("if (", n, " <= ", ol, ") {");
        ind++;
        L("gs_spans_free(", SpanArgs(lv), ", ", i, " + ", n, ", ", ol, " - ", n, ");");
        ind--;
        L("} else {");
        ind++;
        // Growth stays in place where the slice ends the array or free
        // elements follow it. Otherwise the slice moves where alloc_slice
        // would put the grown run, with its own place freed first so that,
        // merged with free elements beside it, it can be that place; the
        // copy then overlaps its source. An empty slice has nothing to keep
        // in place, so it is always placed like a new run.
        L("if (", ol, " == 0) {");
        ind++;
        L(i, " = ", PlaceRun(lv, n), ";");
        EmitSliceExtend(lv, cat(i, " + ", n), esz);
        ind--;
        L("} else if (", i, " + ", ol, " != ", lv.lenlv, ") {");
        ind++;
        auto ni = T();
        L("int64_t ", ni, " = gs_spans_regrow(", SpanArgs(lv), ", ", lv.lenlv, ", ", i, ", ", ol,
          ", ", n, ");");
        EmitSliceExtend(lv, cat(ni, " + ", n), esz);
        L("if (", ni, " != ", i, ") memmove(", ElemAddr(v, ni), ", ", ElemAddr(v, i),
          ", (size_t)(", ol, " * ", esz, "));");
        L(i, " = ", ni, ";");
        ind--;
        L("} else {");
        ind++;
        EmitSliceExtend(lv, cat(i, " + ", n), esz);
        ind--;
        L("}");
        EmitDefaultElems(v, cat(i, " + ", ol), cat(n, " - ", ol), c->defaultinit);
        ind--;
        L("}");
    }
    auto r = T();
    BailIfWorker();
    auto sct = CT(ast.SliceOf(elem, ln)), ect = CT(elem);
    L(sct, " ", r, " = { (", ect, " *)(", ElemAddr(v, i), "), ", n, " };");
    return { r };
}

// Where a slice pool places a run of n elements: past the end of the array
// while the freelist is empty, as it stays in a pool nothing is freed from,
// and otherwise where the runtime finds room.
GOOSE_IMPL string CodeGen::PlaceRun(const Loc &lv, const string &n) {
    return cat("(", lv.fl, ".len ? gs_spans_alloc(", SpanArgs(lv), ", ", lv.lenlv, ", ", n,
               ") : ", lv.lenlv, ")");
}

// The freelist as the gs_spans_* helpers take it: its base, its node count
// and its stack's top, which they move.
GOOSE_IMPL string CodeGen::SpanArgs(const Loc &lv) {
    return cat(lv.fl, ".base, &", lv.fl, ".len, &(", TopW(lv.flstk), "), ", lv.flstk);
}

// A slice pool's length argument, evaluated once. A negative length, or one
// no data stack could hold, aborts before anything changes.
GOOSE_IMPL string CodeGen::SliceLen(Node *n, TypeExpr *elem, Line ln, const char *error,
                                Node *msg) {
    auto nv = T();
    L("int64_t ", nv, " = (int64_t)(", GenX(n), ");");
    auto esz = FixedSize(elem);
    if (esz) {
        L("#if GS_GROW_CHECK");
        L("if (", nv, " < 0 || (uint64_t)", nv, " > (((uint64_t)SIZE_MAX < (1ull << 48) ? (uint64_t)SIZE_MAX : (1ull << 48)) / ", esz, ")) ", FailCall(error, msg, ln), ";");
        L("#else");
        L("if ((uint64_t)", nv, " > GS_STACK_RESERVE / ", esz, ") ", FailCall(error, msg, ln), ";");
        L("#endif");
    } else
        L("if (", nv, " < 0) ", FailCall(error, msg, ln), ";");
    return nv;
}

// The call a failed check makes: the runtime's message for `error`, or the
// string literal a range_index or check_length was given in its place.
GOOSE_IMPL string CodeGen::FailCall(const char *error, Node *msg, Line ln) {
    if (auto s = msg ? Is<StrLit>(msg) : nullptr)
        return cat("gs_abort_msg(", StrRaw(s->val), ", ", s->val.size(), ", ",
                   LocArgs(ln), ")");
    return AbortCall(error, ln);
}

// Grows a slice pool's element region to `end` elements where it is shorter.
GOOSE_IMPL void CodeGen::EmitSliceExtend(const Loc &lv, const string &end, int64_t esz) {
    auto ext = T();
    L("int64_t ", ext, " = ", end, " - ", lv.lenlv, ";");
    L("if (", ext, " > 0) {");
    ind++;
    ReserveMul(lv.stk, ext, esz);
    L(lv.lenlv, " += ", ext, ";");
    Bump(lv.stk, cat(ext, " * ", esz));
    ind--;
    L("}");
}

// Two checked loop idioms whose zero defaults have no observable per-element
// work: filling a whole slice, and appending from an array's length to an end.
// Field defaults, relative references and arbitrary expressions keep their
// ordinary evaluation order and construction code.
GOOSE_IMPL bool CodeGen::BulkDefaultLoop(ForLoop *loop) {
    if (loop->idxdef || loop->vdef->captured || loop->vdef->type->kind != TY_INT ||
        loop->vdef->type->intstorage != IS_I64) return false;
    auto loopbody = loop->body;
    if (loopbody->stmts.size() != 1 || loopbody->tail) return false;
    auto unref = [](Node *n) {
        auto u = Is<Unary>(n);
        return u && u->op == T_BITAND ? u->child : n;
    };
    auto lenof = [&](Node *n, Node *array) {
        auto dot = Is<Dot>(n);
        return dot && !dot->IsField() && dot->name == "len" && SamePath(dot->obj, unref(array));
    };
    Node *array = nullptr, *value = nullptr, *end = nullptr;
    auto append = false;
    if (auto a = Is<Assign>(loopbody->stmts[0]); a &&
        (a->op == T_ASSIGN || a->op == T_DOTASSIGN) && loop->iterkind == IK_COUNT) {
        auto index = Is<Index>(a->lval);
        auto id = index ? Is<Ident>(index->idx) : nullptr;
        if (!id || id->vdef != loop->vdef || !lenof(loop->iter, index->obj)) return false;
        array = index->obj; value = a->rhs;
    } else if (auto call = Is<Call>(loopbody->stmts[0]); call &&
               call->builtin == B_PUSH && loop->iterkind == IK_RANGE) {
        auto args = call->ValueArgNodes();
        auto range = Is<RangeExpr>(loop->iter);
        if (args.size() != 2 || !range || !lenof(range->lo, args[0]) ||
            (!Is<Ident>(range->hi) && !Is<IntLit>(range->hi)) ||
            range->exprtype->kind != TY_INT || range->exprtype->intstorage != IS_I64)
            return false;
        array = args[0]; value = args[1]; end = range->hi; append = true;
    } else return false;
    auto type = unref(array)->exprtype;
    if (type->kind == TY_REF) type = type->ref->sub;
    if (append ? !IsResz(type) || type->kind != TY_ARRAY : type->kind != TY_SLICE) return false;
    auto elem = append ? type->arr->sub : type->sub;
    if (!FieldChainRoot(unref(array), true) || !ZeroDefaultValue(value, elem)) return false;
    auto lv = RecvLoc(array);
    auto view = ArrayView(lv);
    auto esz = FixedSize(elem);
    if (append) {
        NoteLen(lv.stk, view.lenlv, lv.lenroot);
        auto first = T(), limit = T();
        L("int64_t ", first, " = ", view.len, ";");
        L("int64_t ", limit, " = ", GenX(end), ";");
        L("if (", limit, " > ", first, ") {");
        ind++;
        // Check stack capacity before zero-filling (also guards `GS_GROW_CHECK` targets).
        ReserveMul(lv.stk, cat("(", limit, " - ", first, ")"), esz);
        L("#if !GS_GROW_CHECK");
        L("if ((uint64_t)", limit, " > GS_STACK_RESERVE / ", esz, ") gs_stack_overflow(",
          Top(lv.stk), ");");
        L("#endif");
        L("GS_MEMZERO(", Top(lv.stk), ", (size_t)((", limit, " - ", first, ") * ", esz, "));");
        Bump(lv.stk, cat("(", limit, " - ", first, ") * ", esz));
        L(view.lenlv, " = ", limit, ";");
        ind--;
        L("}");
    } else {
        L("if (", view.len, ") GS_MEMZERO(", view.elems, ", (size_t)(", view.len, " * ", esz, "));");
    }
    return true;
}

// Default values (§4.2) for `count` elements of an array view from index
// `first`: one clear where the default is all zero bytes, else each built.
GOOSE_IMPL void CodeGen::EmitDefaultElems(const ArrView &v, const string &first,
                                      const string &count, Node *init) {
    auto esz = FixedSize(v.elem);
    if (!HasFieldDefaults(v.elem)) {
        L("GS_MEMZERO(", ElemAddr(v, cat("(", first, ")")), ", (size_t)((", count, ") * ", esz,
          "));");
        return;
    }
    auto k = T();
    L("for (int64_t ", k, " = 0; ", k, " < ", count, "; ", k, "++) {");
    ind++;
    auto e = T();
    L(CT(v.elem), " *", e, " = (", CT(v.elem), " *)(", ElemAddr(v, cat("(", first, " + ", k, ")")),
      ");");
    PushSc(SC_PLAIN);
    GenAny(init, Dst { DK_LVALUE, cat("(*", e, ")"), v.elem });
    PopSc();
    ind--;
    L("}");
}

// The image of a resizable at the top of `stk`: a frame object's fixed
// fields are the bytes before its innermost tail header, any other shape's
// the static prefix EmitRzCopy walks.
GOOSE_IMPL void CodeGen::EmitRzImage(Loc src, TypeExpr *t, const string &stk, Line ln) {
    if (IsFrameObj(t)) {
        if (!src.val) src = FoView(src);
        auto th = FoTailHdr(t, src.s);
        EmitValStore(stk, ast.inttypes[IS_I64], cat(th, ".len"));
        auto pre = FoPrefixSize(t);
        Reserve(stk, pre);
        L("GS_MEMCPY(", Top(stk), ", &", src.s, ", ", pre, ");");
        Bump(stk, pre);
        auto ta = FoTailArr(t);
        if (IsColsArr(ta)) EmitColsPack(ta, cat(th, ".base"), cat(th, ".len"), stk);
        else EmitCopyElems(stk, ta->arr->sub, cat(th, ".base"), cat(th, ".len"));
        return;
    }
    if (IsColsArr(t)) {
        auto v = ArrayView(src);
        EmitValStore(stk, ast.inttypes[IS_I64], v.len);
        EmitColsPack(t, cat("(uint8_t *)(", v.elems, ")"), v.len, stk);
        return;
    }
    auto cntp = T();
    L("gs_i64 *", cntp, " = (gs_i64 *)", Top(stk), ";");
    auto lenv = T();
    L("int64_t ", lenv, ";");
    EmitValStore(stk, ast.inttypes[IS_I64], "0");
    EmitRzCopy(src, t, stk, lenv, ln);
    L("*", cntp, " = ", lenv, ";");
}

// The globals a thread program can name (CheckThreadGlobals admits flat
// ones only), in declaration order: read-only static data, spelled out or
// shared, is not among them, since every instance reads it in place.
GOOSE_IMPL vector<VarDef *> &CodeGen::ThreadGlobals(FnSpec *entry) {
    auto it = threadglobals.find(entry);
    if (it != threadglobals.end()) return it->second;
    set<FnSpec *> seen;
    set<VarDef *> named;
    set<TypeExpr *> namedtypes;
    function<void(FnSpec *)> rec = [&](FnSpec *sp) {
        if (!sp || !sp->body || !seen.insert(sp).second) return;
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            NodeNamedArrays(n, namedtypes, [&](VarDef *a, bool) { named.insert(a); });
            if (auto id = Is<Ident>(n))
                if (auto v = id->vdef; v && v->isglobal) named.insert(v);
            if (auto c = Is<Call>(n)) {
                rec(c->spec);
                for (auto d : c->dispatch) rec(d);
                for (auto &fs : c->fmtspecs) rec(fs.second);
            }
            RunChildren(n, walk);
        };
        walk(sp->body);
    };
    rec(entry);
    auto &out = threadglobals[entry];
    for (auto g : ast.globals)
        for (auto d : g->defs)
            if (named.count(d) && !gstatic.count(d) && !gshared.count(d)) out.push_back(d);
    return out;
}

// thread_spawn(worker, args...) and thread_spawn_contained: the arguments
// constructed contiguously, then the worker program's globals as copies of
// this instance's, each as [int64 size][image] (§11.2); the thunk unpacks
// them into the worker's fresh instance.
GOOSE_IMPL vector<string> CodeGen::EmitThreadSpawn(Call *c, vector<Node *> &an) {
    BailIfWorker();
    usesthreads = true;
    auto sp = c->spec;
    auto thunk = EnsureThreadThunk(sp);
    string stk;
    auto base = BytesTemp(stk);
    for (size_t i = 0; i < sp->argtypes.size(); i++) {
        auto pt = sp->argtypes[i];
        if (!IsResz(pt)) {
            GenConstruct(an[1 + i], stk, pt);
            continue;
        }
        // Resizable values have an out-of-line header. Transfer a flat
        // image with its count, never a pointer into the spawning instance.
        Reserve(stk, "8");
        auto szp = T();
        L("gs_i64 *", szp, " = (gs_i64 *)", Top(stk), ";");
        Bump(stk, "8");
        if (IsColsArr(pt) || (IsFrameObj(pt) && IsColsArr(FoTailArr(pt)))) {
            auto src = GenLoc(an[1 + i]);
            if (src.t->kind == TY_REF) DerefLoc(src);
            EmitRzImage(src, pt, stk, c->line);
            L("*", szp, " = ", Top(stk), " - (uint8_t *)(", szp, " + 1);");
            continue;
        }
        auto cntp = T();
        L("gs_i64 *", cntp, " = (gs_i64 *)", Top(stk), ";");
        EmitValStore(stk, ast.inttypes[IS_I64], "0");
        if (IsFrameObj(pt)) {
            // Reserve the packed prefix, construct directly into the
            // packet, then save only the header's count and fixed fields.
            auto pre = FoPrefixSize(pt), pp = T(), h = T();
            Reserve(stk, pre);
            L("uint8_t *", pp, " = ", Top(stk), ";");
            Bump(stk, pre);
            L(CT(pt), " ", h, ";");
            GenConstruct(an[1 + i], stk, pt, h);
            L("*", cntp, " = ", FoTailHdr(pt, h), ".len;");
            L("GS_MEMCPY(", pp, ", &", h, ", ", pre, ");");
        } else {
            GenConstruct(an[1 + i], stk, pt, cat("(*", cntp, ")"));
        }
        L("*", szp, " = ", Top(stk), " - (uint8_t *)(", szp, " + 1);");
    }
    for (auto d : ThreadGlobals(sp)) {
        Reserve(stk, "8");
        auto szp = T();
        L("gs_i64 *", szp, " = (gs_i64 *)", Top(stk), ";");
        Bump(stk, "8");
        auto lv = VarLoc(d);
        if (IsResz(d->type)) {
            EmitRzImage(lv, d->type, stk, c->line);
            if (d->reusable) {
                // The pool's freelist follows: its count, then its entries.
                auto &p = gpools[d];
                auto flsz = FlEntrySize(d);
                EmitValStore(stk, ast.inttypes[IS_I64], cat(p.first, ".len"));
                ReserveMul(stk, cat(p.first, ".len"), flsz);
                L("GS_MEMCPY(", Top(stk), ", ", p.first, ".base, (size_t)(", p.first,
                  ".len * ", flsz, "));");
                Bump(stk, cat(p.first, ".len * ", flsz));
            }
        } else if (IsBytesT(d->type)) {
            auto n = T();
            L("int64_t ", n, " = ", SizeX(d->type, lv.s), ";");
            Reserve(stk, n);
            L("GS_MEMCPY(", Top(stk), ", ", lv.s, ", (size_t)", n, ");");
            Bump(stk, n);
        } else {
            Reserve(stk, cat(FixedSize(d->type)));
            L("GS_MEMCPY(", Top(stk), ", &", lv.s, ", ", FixedSize(d->type), ");");
            Bump(stk, cat(FixedSize(d->type)));
        }
        L("*", szp, " = ", Top(stk), " - (uint8_t *)(", szp, " + 1);");
    }
    // Emitted here, not returned as text: a discarded result would drop the spawn.
    auto id = T();
    L("int64_t ", id, " = gs_thread_spawn(", thunk, ", ", base, ", ", Top(stk), " - ", base,
      c->builtin == B_THREAD_SPAWN_CONTAINED ? ", 1);" : ", 0);");
    return { id };
}

// The worker's entry thunk, by name; its body follows once every thread
// program's stack count is known (EmitThreadThunk, from EmitProgramInit).
GOOSE_IMPL string CodeGen::EnsureThreadThunk(FnSpec *sp) {
    auto it = thunks.find(sp);
    if (it != thunks.end()) return it->second;
    auto name = Unique(cat("gs_tmain_", Sanitize(sp->sf->ns, sp->sf->name)));
    thunks[sp] = name;
    Append(protos, FnLinkage(), "void ", name, "(uint8_t *p);\n");
    return name;
}

// The worker's entry: opens the thread program's block of `stacks` data
// stacks, unpacks the arguments, then gives the thread a fresh instance of
// the globals filled from the spawn image, and runs the body. The runtime
// frees the instance (gs_thread_release), and releases its stacks with the
// thread's others.
GOOSE_IMPL void CodeGen::EmitThreadThunk(FnSpec *sp, int64_t stacks) {
    auto name = thunks[sp];
    auto &ki = sinfo[sp];
    string b;
    Append(b, FnLinkage(), "void ", name, "(uint8_t *p) {\n    gs_stack_block(", stacks, ");\n",
           "    gs_entry_state = 2;\n");
    vector<string> args;
    int regions = 0;    // The dedicated stacks the thunk reserves (thunkregions).
    for (size_t i = 0; i < sp->argtypes.size(); i++) {
        auto pt = sp->argtypes[i];
        if (IsResz(pt)) {
            EmitCoreTypes();
            auto a = cat("a", i), stk = cat(a, "_stk");
            regions++;
            Append(b, "    gs_stack ", stk, "; gs_stack_init(&", stk, ");\n",
                   "    ", RzCT(pt), " ", a, ";\n",
                   "    {\n        int64_t sz = *(gs_i64 *)p; p += 8;\n");
            auto pre = IsFrameObj(pt) ? FoPrefixSize(pt) : string("0");
            auto hdr = IsFrameObj(pt) ? FoTailHdr(pt, a) : a;
            if (IsFrameObj(pt))
                Append(b, "        GS_MEMCPY(&", a, ", p + 8, ", pre, ");\n");
            TypeExpr *ca = IsColsArr(pt) ? pt : (IsFrameObj(pt) && IsColsArr(FoTailArr(pt))) ? FoTailArr(pt) : nullptr;
            if (ca) {
                EmitColsUnpack(b, "        ", ca, hdr, cat(hdr, ".len"), cat(stk, ".top"),
                               cat("p + 8 + ", pre), "*(gs_i64 *)p");
                Append(b, "        p += sz;\n    }\n");
            } else {
                AppendAlignTop(b, cat("&", stk), cat(stk, ".top"), ReszElemAlign(pt));
                Append(b, "        GS_RESERVE(&", stk, ", ", stk, ".top, sz - 8 - ", pre, ");\n",
                       "        ", hdr, ".base = ", stk, ".top;\n",
                       "        ", hdr, ".len = *(gs_i64 *)p;\n",
                       "        GS_MEMCPY(", stk, ".top, p + 8 + ", pre,
                       ", (size_t)(sz - 8 - ", pre, "));\n",
                       "        ", stk, ".top += sz - 8 - ", pre, "; p += sz;\n    }\n");
            }
            args.push_back(a);
            args.push_back(cat("&", stk));
        } else if (IsBytesT(pt)) {
            Append(b, "    uint8_t *a", i, " = p;\n");
            // Advance past the value; a size fn may be emitted on demand.
            Append(b, "    p += ", SizeX(pt, cat("a", i)).c_str(), ";\n");
            args.push_back(cat("a", i));
        } else if (PtrAbi(pt)) {
            // The spawn packet belongs exclusively to this worker, so its
            // fixed argument bytes are already the callee's private copy;
            // explicit #align(N) types copy into an aligned local first.
            if (ExplicitTypeAlign(pt) > 1) {
                Append(b, "    ", CT(pt), " a", i, "; GS_MEMCPY(&a", i, ", p, ",
                       FixedSize(pt), "); p += ", FixedSize(pt), ";\n");
                args.push_back(cat("&a", i));
            } else {
                Append(b, "    ", CT(pt), " *a", i, " = (", CT(pt), " *)p; p += ",
                       FixedSize(pt), ";\n");
                args.push_back(cat("a", i));
            }
        } else if (!FixedSize(pt)) {
            // A value of no bytes (§3.4): the image holds none to fill the
            // object C gives it.
            Append(b, "    ", CT(pt), " a", i, " = {0};\n");
            args.push_back(cat("a", i));
        } else if (ExplicitTypeAlign(pt) > 1) {
            Append(b, "    ", CT(pt), " a", i, "; GS_MEMCPY(&a", i, ", p, ",
                   FixedSize(pt), "); p += ", FixedSize(pt), ";\n");
            PushArg(args, pt, IsPoolParam(sp, i), cat("a", i));
        } else {
            Append(b, "    ", CT(pt), " a", i, " = *(", CT(pt), " *)p; p += ",
                   FixedSize(pt), ";\n");
            PushArg(args, pt, IsPoolParam(sp, i), cat("a", i));
        }
    }
    assert(ki.freevars.empty() && !ki.hasrf && sp->rets.empty());
    if (ki.needssp) args.push_back("0");
    // A worker has no caller: its function's failures report its declaration.
    if (ki.located) args.push_back(CallerLoc(sp->sf->line));
    Append(b, "    gs_gl = gs_aligned_calloc_n(sizeof(gs_globals_t), GS_ALIGNOF(gs_globals_t));\n"
              "    if (!gs_gl) gs_panic(\"out of memory copying globals\");\n");
    for (auto d : ThreadGlobals(sp)) {
        auto gn = gnames[d];
        Append(b, "    {\n        int64_t sz = *(gs_i64 *)p; p += 8; uint8_t *img = p; p += sz;\n");
        if (IsResz(d->type)) {
            auto stk = gstks[d];
            regions++;
            Append(b, "        gs_stack_init(", stk, ");\n");
            if (IsFrameObj(d->type)) {
                auto th = FoTailHdr(d->type, gn);
                auto pre = FoPrefixSize(d->type);
                Append(b, "        GS_MEMCPY(&", gn, ", img + 8, ", pre, ");\n");
                if (IsColsArr(FoTailArr(d->type))) {
                    EmitColsUnpack(b, "        ", FoTailArr(d->type), th, cat(th, ".len"),
                                   cat(stk, "->top"), cat("img + 8 + ", pre), "*(gs_i64 *)img");
                } else {
                    AppendAlignTop(b, stk, cat(stk, "->top"), ReszElemAlign(d->type));
                    Append(b, "        GS_RESERVE(", stk, ", ", stk, "->top, sz - 8 - ", pre, ");\n",
                           "        ", th, ".base = ", stk, "->top;\n",
                           "        ", th, ".len = *(gs_i64 *)img;\n",
                           "        GS_MEMCPY(", stk, "->top, img + 8 + ", pre, ", (size_t)(sz - 8 - ",
                           pre, "));\n",
                           "        ", stk, "->top += sz - 8 - ", pre, ";\n");
                }
            } else if (IsColsArr(d->type) || d->reusable) {
                int64_t esz = 0;
                if (IsColsArr(d->type)) {
                    EmitColsUnpack(b, "        ", d->type, gn, cat(gn, ".len"), cat(stk, "->top"),
                                   "img + 8", "*(gs_i64 *)img");
                    for (auto s : Cols(d->type->arr->sub).sz) esz += s;
                } else {
                    // [count][elements][freelist count][entries]: fixed-size
                    // elements, so the element bytes are the count's.
                    esz = FixedSize(d->type->arr->sub);
                    AppendAlignTop(b, stk, cat(stk, "->top"), ReszElemAlign(d->type));
                    Append(b, "        ", gn, ".base = ", stk, "->top;\n",
                           "        ", gn, ".len = *(gs_i64 *)img;\n",
                           "        GS_RESERVE_MUL(", stk, ", ", stk, "->top, ", gn, ".len, ", esz, ");\n",
                           "        GS_MEMCPY(", stk, "->top, img + 8, (size_t)(", gn, ".len * ",
                           esz, "));\n",
                           "        ", stk, "->top += ", gn, ".len * ", esz, ";\n");
                }
                if (d->reusable) {
                    auto &p = gpools[d];
                    auto flsz = FlEntrySize(d);
                    regions++;
                    Append(b, "        int64_t ebytes = ", gn, ".len * ", esz, ";\n",
                           "        gs_stack_init(", p.second, ");\n",
                           "        ", p.first, ".base = ", p.second, "->top;\n",
                           "        ", p.first, ".len = *(gs_i64 *)(img + 8 + ebytes);\n",
                           "        GS_RESERVE_MUL(", p.second, ", ", p.second, "->top, ", p.first, ".len, ", flsz, ");\n",
                           "        GS_MEMCPY(", p.second, "->top, img + 16 + ebytes, (size_t)(",
                           p.first, ".len * ", flsz, "));\n",
                           "        ", p.second, "->top += ", p.first, ".len * ", flsz, ";\n");
                }
            } else {
                AppendAlignTop(b, stk, cat(stk, "->top"), ReszElemAlign(d->type));
                Append(b, "        GS_RESERVE(", stk, ", ", stk, "->top, sz - 8);\n",
                       "        ", gn, ".base = ", stk, "->top;\n",
                       "        ", gn, ".len = *(gs_i64 *)img;\n",
                       "        GS_MEMCPY(", stk, "->top, img + 8, (size_t)(sz - 8));\n",
                       "        ", stk, "->top += sz - 8;\n");
            }
        } else if (IsBytesT(d->type)) {
            auto stk = gstks[d];
            regions++;
            Append(b, "        gs_stack_init(", stk, ");\n",
                   "        GS_RESERVE(", stk, ", ", stk, "->top, sz);\n",
                   "        ", gn, " = ", stk, "->top;\n",
                   "        GS_MEMCPY(", stk, "->top, img, (size_t)sz);\n",
                   "        ", stk, "->top += sz;\n");
        } else {
            Append(b, "        GS_MEMCPY(&", gn, ", img, (size_t)sz);\n");
        }
        Append(b, "    }\n");
    }
    string argstr;
    for (size_t i = 0; i < args.size(); i++) Append(argstr, i ? ", " : "", args[i]);
    Append(b, "    ", ki.cname, "(", argstr, ");\n}\n\n");
    code += b;
    thunkregions[sp] = regions;
}

// ------------------------------------------------------------------
// Serialization (docs/implementation.md §6.9): to_bytes and bytes_of write
// an array's element region out, from_bytes verifies one back in.

// An image is little-endian by definition (docs/implementation.md §6.9), which every
// target this compiles for is; the test folds away, and exists so that a
// big-endian host fails loudly rather than writing bytes only it can read.
GOOSE_IMPL void CodeGen::EmitLeCheck(Line ln) {
    EmitCoreTypes();
    L("if (!gs_is_le()) ", AbortCall("GS_E_ENDIAN", ln, nullptr), ";");
}

// The element region of a to_bytes/bytes_of receiver: a byte pointer, and
// the byte count -- which for variable elements is a walk, since an element
// count says nothing about the span.
GOOSE_IMPL void CodeGen::PayloadOf(Node *n, string &src, string &sz) {
    auto nt = n->exprtype;
    auto rt = nt->kind == TY_REF ? nt->ref->sub : nt;
    auto elem = rt->kind == TY_SLICE ? rt->sub : rt->arr->sub;
    SrcElems se;
    if (rt->kind == TY_ARRAY || nt->kind == TY_REF) {
        // The receiver as a location, through a reference where it is one;
        // GenSrcElems is for the value forms it does not reach.
        auto v = ArrayView(RecvLoc(n));
        auto cnt = T();
        L("int64_t ", cnt, " = ", v.len, ";");
        se.elems = v.elems;
        se.n = cnt;
        se.bytes = v.bytes;
    } else {
        se = GenSrcElems(n);
    }
    src = T();
    L("const uint8_t *", src, " = (const uint8_t *)(", se.elems, ");");
    sz = T();
    if (!se.bytes.empty()) {
        L("int64_t ", sz, " = ", se.bytes, ";");
    } else if (IsFix(elem)) {
        L("int64_t ", sz, " = (", se.n, ") * ", FixedSize(elem), ";");
    } else {
        auto i = T();
        L("int64_t ", sz, " = 0;");
        L("for (int64_t ", i, " = 0; ", i, " < (", se.n, "); ", i, "++) ", sz, " += ",
          SizeFn(elem), "(", src, " + ", sz, ");");
    }
}

// `n` bytes at `src` appended to a growable u8 array, in the two shapes
// format appends text to: a resizable writes at its stack top, a limited
// array copies under a capacity check.
GOOSE_IMPL void CodeGen::AppendBytes(const Loc &lv, const string &src, const string &n, Line ln) {
    auto v = ArrayView(lv);
    if (lv.t->arr->akind == A_LIMITED) {
        auto ol = T();
        L("int64_t ", ol, " = ", v.len, ";");
        L("if (", ol, " + ", n, " > ", LimitedCap(lv), ") ", AbortCall("GS_E_CAPACITY", ln, AB_CAPACITY), ";");
        L(CopyFn(), "(", ElemAddr(v, ol), ", ", src, ", (size_t)", n, ");");
        L(v.lenlv, " = (", LenCast(lv), ")(", ol, " + ", n, ");");
        return;
    }
    Reserve(lv.stk, n);
    L(CopyFn(), "(", Top(lv.stk), ", ", src, ", (size_t)", n, ");");
    Bump(lv.stk, n);
    L(v.lenlv, " += ", n, ";");
}

// The destination a resizable or variable builtin result is built at, in the
// shapes §7.3 admits: the caller's header, a value slot that takes a length
// prefix in front of the elements, or a fresh temporary when the result has
// no destination of its own. `elems` is where the elements start.
GOOSE_IMPL CodeGen::RzDest CodeGen::OpenRzDest(TypeExpr *t, Dst d0, Line ln, const char *what) {
    EmitCoreTypes();
    RzDest rd;
    auto resz = IsResz(t);
    rd.stk = d0.s;
    rd.lenlv = d0.lenlv;
    if (d0.k != DK_STACK) {
        if (resz) {
            rd.hdr = RzTemp(t, rd.stk);
            rd.lenlv = RzLenLv(t, rd.hdr);
        } else {
            rd.hdr = BytesTemp(rd.stk);   // a bytes value: its base pointer
        }
    }
    if (rd.lenlv.empty()) {
        // A value slot: the count goes into a length prefix reserved in front
        // of the elements, in the slot's own length storage where the
        // destination has one and the result's otherwise.
        auto at = d0.t && d0.t->kind == TY_ARRAY && d0.t->arr->akind == A_VAR ? d0.t
                  : resz ? nullptr : t;
        if (!at) Fail(ln, cat(what, "() needs a resizable or variable-array destination"));
        rd.at = at->arr;
        Reserve(rd.stk, cat(PrefixBytes(rd.at)));
        rd.pref = T();
        L("uint8_t *", rd.pref, " = ", Top(rd.stk), ";");
        Bump(rd.stk, cat(PrefixBytes(rd.at)));
    }
    rd.elems = T();
    L("uint8_t *", rd.elems, " = ", Top(rd.stk), ";");
    return rd;
}

GOOSE_IMPL void CodeGen::CloseRzDest(RzDest &rd, const string &count) {
    if (!rd.pref.empty()) EmitPrefixPatch(rd.pref, rd.at, rd.stk, count, rd.elems);
    else L(rd.lenlv, " = ", count, ";");
}

// bytes_of(a): the element region as a u8[:], no copy. The view is never
// writable at the language level (§9.5), so the const the payload pointer
// carries is dropped here rather than expressed in the slice type.
GOOSE_IMPL vector<string> CodeGen::EmitBytesOf(Call *c, vector<Node *> &an, Line ln) {
    EmitLeCheck(ln);
    string src, sz;
    PayloadOf(an[0], src, sz);
    auto s = T();
    L(CT(c->rettypes[0]), " ", s, " = { (uint8_t *)", src, ", ", sz, " };");
    return { s };
}

// to_bytes(a): the image -- a varint byte count, then the element region --
// as a fresh u8[>..], or appended to a builder the caller owns so that its
// own header can go in front. Copying rather than viewing keeps the image
// independent of the array's later growth.
GOOSE_IMPL vector<string> CodeGen::EmitToBytes(vector<Node *> &an, Dst d0, Line ln) {
    EmitLeCheck(ln);
    string src, sz;
    PayloadOf(an[0], src, sz);
    auto pfx = T(), pn = T();
    L("uint8_t ", pfx, "[10];");
    L("int64_t ", pn, " = gs_uleb_write(", pfx, ", (uint64_t)", sz, ");");
    if (an.size() > 1) {
        auto out = RecvLoc(an[1]);
        AppendBytes(out, pfx, pn, ln);
        AppendBytes(out, src, sz, ln);
        return {};
    }
    auto rd = OpenRzDest(GrowU8(), d0, ln, "to_bytes");
    Reserve(rd.stk, pn);
    L("GS_MEMCPY(", Top(rd.stk), ", ", pfx, ", (size_t)", pn, ");");
    Bump(rd.stk, pn);
    Reserve(rd.stk, sz);
    L(CopyFn(), "(", Top(rd.stk), ", ", src, ", (size_t)", sz, ");");
    Bump(rd.stk, sz);
    auto tot = T();
    L("int64_t ", tot, " = ", pn, " + ", sz, ";");
    CloseRzDest(rd, tot);
    return rd.hdr.empty() ? vector<string> {} : vector<string> { rd.hdr };
}

// from_bytes<T[...]>(bytes): the framing prefix, then the verifier over the
// payload, then a copy of it into the result's element region. A rejected
// image leaves the array empty, and the bool says which happened.
GOOSE_IMPL vector<string> CodeGen::EmitFromBytes(Call *c, vector<Node *> &an, Dst d0, Line ln) {
    EmitLeCheck(ln);
    auto t = c->rettypes[0];
    auto elem = t->arr->sub;
    auto sl = GenPure(an[0]);
    auto vf = VerifyFn(elem);
    // The prefix has to account for exactly the rest of the slice: it is what
    // a stream reader sizes its read from, and the first thing here that can
    // say these bytes are not an image at all.
    auto pay = T(), pn = T(), ok = T(), uv = T(), kv = T();
    L("const uint8_t *", pay, " = ", sl, ".data;");
    L("int64_t ", pn, " = 0;");
    L("uint8_t ", ok, " = 0;");
    L("uint64_t ", uv, " = 0;");
    L("int64_t ", kv, " = gs_uleb_check(", sl, ".data, ", sl, ".data + ", sl, ".len, &",
      uv, ");");
    L("if (", kv, " && ", uv, " <= (uint64_t)INT64_MAX && (int64_t)", uv, " == ", sl,
      ".len - ", kv, ") {");
    ind++;
    L(pay, " += ", kv, "; ", pn, " = (int64_t)", uv, "; ", ok, " = 1;");
    ind--;
    L("}");
    string bm = "NULL";
    if (!IsFix(elem) && HasRelRefAny(elem)) {
        // One bit per payload byte: where a variable element starts, which is
        // what the framing pass hands the link pass. Its own stack, so the
        // scratch is gone at the end of the statement -- and an image needing
        // more of that stack than it reserves is one this cannot verify,
        // which is a false rather than a guard-page abort.
        string bstk;
        bm = BytesTemp(bstk);
        auto bn = T();
        L("int64_t ", bn, " = (", pn, " + 7) / 8;");
        L("if (", bn, " > GS_BM_MAX) { ", bn, " = 0; ", ok, " = 0; }");
        Reserve(bstk, bn);
        L("GS_MEMZERO(", bm, ", (size_t)", bn, ");");
        Bump(bstk, bn);
    }
    auto cnt = T();
    // The verifier reads index types' array lengths through global headers.
    // Those counts may still be held in this function's stack caches, and it
    // only reads them, so the caches stay in force past it (MarkStore).
    set<TypeExpr *> seen;
    string reach;
    NamedArraysIn(elem, seen, [&](VarDef *a, bool) { reach += cat(gstks[a], "\x01"); });
    if (!reach.empty()) MarkStore(reftops || topdst || topcap ? "*" : reach);
    L("int64_t ", cnt, " = ", ok, " ? ", vf, "(", pay, ", ", pn, ", ", bm, ") : -1;");
    L(ok, " = ", cnt, " >= 0;");
    auto rd = OpenRzDest(t, d0, ln, "from_bytes");
    L("if (", ok, ") {");
    ind++;
    Reserve(rd.stk, pn);
    L("GS_MEMCPY(", Top(rd.stk), ", ", pay, ", (size_t)", pn, ");");
    Bump(rd.stk, pn);
    ind--;
    L("}");
    CloseRzDest(rd, cat("(", ok, " ? ", cnt, " : 0)"));
    return { rd.hdr, ok };
}

}  // namespace goose
