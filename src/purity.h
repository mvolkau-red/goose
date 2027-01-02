// Goose compiler — purity & transitive effect algebra (Axiom A3: effects<F>()).
//
// A function is pure when its result depends on its arguments alone and running it changes
// nothing a caller can see. In addition to binary purity (`IsPure`), Stage 36B computes a
// full transitive effect bitmask (`EffectBit`: Alloc, Blocking, OsTime, Fs, Net, Thread,
// Extern, Trusted, Abort, AsNarrow, Impure, Suspend) across the call graph, refreshed with
// post-BCE/Z3 surviving traps (`RefreshTrapEffects`) to unify `effects<F>()`, `--audit-policy`,
// `goose query effects`, `stdlib/checks.goose`, `--verdict`, and `VerifyGpuAbortFree`.
#pragma once

namespace goose {

// Unified surviving-trap scanner (shared by Purity::RefreshTrapEffects, --verdict, and VerifyGpuAbortFree).
// Calls `on_trap(kind_id, kind_name, line)` where kind_id is:
//   0 = bounds, 1 = div, 2 = overflow, 3 = assert, 4 = abort
// and `on_narrow(line)` for explicit `as!` narrowing casts.
template<typename OnTrap, typename OnNarrow>
inline void ScanBodyTraps(Node *root, OnTrap &&on_trap, OnNarrow &&on_narrow) {
    if (!root) return;
    auto check_arith = [&](TypeExpr *t, bool is_div_mod, bool nonneg, Node *rhs, bool nochk, const Line &ln) {
        if (!t || t->kind != TY_INT) return;
        bool is_u = IsUnsigned(t->intstorage);
        if (is_div_mod && !nonneg && !nochk) {
            auto ri = Is<IntLit>(rhs);
            bool safe_lit = ri && ri->val != 0 && (is_u || ri->val != -1);
            if (!safe_lit) on_trap(1, "div", ln);
        } else if (!is_div_mod && !is_u && t->intstorage != IS_VARINT && !nochk) {
            on_trap(2, "overflow", ln);
        }
    };
    function<void(Node *)> walk = [&](Node *n) {
        if (!n) return;
        // Skip dead branches of constant-folded `if` (incl. Z3-proved `requires`/`ensures` checks).
        if (auto ie = Is<IfExpr>(n)) {
            if (ie->lowered) { walk(ie->lowered); return; }
            if (ie->contract && ie->nobc) return;
            if (auto bl = Is<BoolLit>(ie->cond)) {
                if (bl->val) walk(ie->thenb);
                else if (ie->elseb) walk(ie->elseb);
                return;
            }
        }
        if (auto ac = Is<AsCast>(n)) {
            if (ac->unchecked && !ac->implicit) on_narrow(ac->line);
            if (ac->totype && ac->totype->ix && !ac->nobc) on_trap(0, "bounds", ac->line);
            if (!ac->unchecked && !ac->nochk && ac->totype && ac->totype->kind == TY_INT &&
                ac->totype->intstorage != IS_VARINT && ac->child && ac->child->exprtype) {
                auto st = ac->child->exprtype;
                auto is = ac->totype->intstorage;
                if (st->kind == TY_FLT) {
                    on_trap(2, "overflow", ac->line);
                } else if (st->kind == TY_INT && st->intstorage != IS_VARINT && st->intstorage != is) {
                    bool traps = st->intstorage == IS_U64;
                    if (!traps) {
                        auto [slo, shi] = IntRange(st->intstorage);
                        auto [lo, hi] = IntRange(is);
                        traps = (slo < lo || shi > hi);
                    }
                    if (traps) on_trap(2, "overflow", ac->line);
                }
            }
        } else if (auto ix = Is<Index>(n)) {
            if (!ix->nobc) on_trap(0, "bounds", ix->line);
        } else if (auto se = Is<SliceExpr>(n)) {
            if (!se->nobc) on_trap(0, "bounds", se->line);
        } else if (auto cl = Is<Call>(n)) {
            if ((cl->builtin == B_POP || cl->builtin == B_POP_N) && !cl->nobc)
                on_trap(0, "bounds", cl->line);
            else if (cl->builtin == B_CHECK_LENGTH || cl->builtin == B_MOVE_FROM ||
                     cl->builtin == B_CHUNK || cl->builtin == B_CHUNK_AT ||
                     cl->builtin == B_RESIZE || cl->builtin == B_FREE)
                on_trap(0, "bounds", cl->line);
            else if (cl->builtin == B_PUSH || cl->builtin == B_APPEND) {
                auto an = cl->ArgNodes();
                auto rt = (!an.empty() && an[0]) ? an[0]->exprtype : nullptr;
                if (rt && rt->kind == TY_REF && rt->ref) rt = rt->ref->sub;
                if (rt && rt->kind == TY_ARRAY && rt->arr && rt->arr->akind == A_LIMITED)
                    on_trap(0, "bounds", cl->line);
            } else if ((cl->builtin == B_INDEX_OF || cl->builtin == B_RANGE_INDEX ||
                      cl->builtin == B_FREE_SLICE || cl->builtin == B_REALLOC_SLICE) && cl->poolcheck)
                on_trap(0, "bounds", cl->line);
            else if (cl->builtin < 0 && cl->spec && Ast::IsGpuAtomic(cl->spec->sf) && !cl->nobc)
                on_trap(0, "bounds", cl->line);
            else if (cl->builtin == B_ASSERT && !cl->nobc)
                on_trap(3, "assert", cl->line);
            else if (cl->builtin == B_ABORT || cl->builtin == B_EXIT)
                on_trap(4, "abort", cl->line);
        } else if (auto u = Is<Unary>(n)) {
            if (u->op == T_MINUS && u->exprtype && u->exprtype->kind == TY_INT &&
                !IsUnsigned(u->exprtype->intstorage) && u->exprtype->intstorage != IS_VARINT) {
                auto il = Is<IntLit>(u->child);
                auto lo = IntRange(u->exprtype->intstorage).first;
                if (!il || il->val == lo) on_trap(2, "overflow", u->line);
            }
        } else if (auto b = Is<Binary>(n)) {
            if (b->op == T_DIV || b->op == T_MOD)
                check_arith(b->exprtype, true, b->nonneg, b->right, b->nochk, b->line);
            else if (b->op == T_PLUS || b->op == T_MINUS || b->op == T_MUL)
                check_arith(b->exprtype, false, false, nullptr, b->nochk, b->line);
        } else if (auto a = Is<Assign>(n)) {
            auto t = a->lval ? a->lval->exprtype : nullptr;
            if (t && t->kind == TY_REF && t->ref) t = t->ref->sub;
            if (a->op == T_DIVEQ || a->op == T_MODEQ)
                check_arith(t, true, false, a->rhs, a->nochk, a->line);
            else if (a->op == T_PLUSEQ || a->op == T_MINUSEQ || a->op == T_MULEQ)
                check_arith(t, false, false, nullptr, a->nochk, a->line);
        } else if (auto id = Is<IncDec>(n)) {
            auto t = id->lval ? id->lval->exprtype : nullptr;
            if (t && t->kind == TY_REF && t->ref) t = t->ref->sub;
            check_arith(t, false, false, nullptr, id->nochk, id->line);
        }
        RunChildren(n, walk);
    };
    walk(root);
}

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
    // Transitive effect bitmask per specialization + per-bit blame origin (callee or direct).
    unordered_map<FnSpec *, uint32_t> effmask;
    unordered_map<FnSpec *, array<FnSpec *, EF_BIT_COUNT>> effvia;
    unordered_map<FnSpec *, array<Line, EF_BIT_COUNT>> effline;
    unordered_map<FnSpec *, string> eff_trap_why;
    // Direct effect bitmask captured for inline FunVal bodies (`effects<F>()` on closures).
    unordered_map<const Node *, uint32_t> fv_effmask;
    unordered_map<const Node *, bool> fv_impure;
    struct DeclassifySite { FnSpec *caller = nullptr; SFunction *callee = nullptr; Line line; };
    vector<DeclassifySite> declassify_sites;

    int npure = 0, ndeclared = 0, nbodies = 0;
    bool done = false;
    bool traps_refreshed = false;
    bool has_any_secret = false;
    bool post_z3_secret_checked = false;
    unordered_set<FnSpec *> secret_trap_specs; // specs with secret-dependent contracts/asserts needing Z3 discharge
    // A `#run` program may call the compiler's own table and output hooks (comptime.h).
    bool comptimeok = false;

    // Only specializations this pass judged: one the optimizer made later is not known pure.
    unordered_set<FnSpec *> pures;
    bool IsPure(FnSpec *sp) const { return pures.count(sp) > 0; }

    uint32_t EffectsOf(FnSpec *sp) const {
        auto it = effmask.find(sp);
        return it == effmask.end() ? 0u : it->second;
    }

    uint32_t EffectsOfFn(const SFunction *sf) const {
        if (!sf) return 0u;
        uint32_t m = 0u;
        for (auto sp : sf->specs) {
            if (!sp || sp->isfunval) continue;
            m |= EffectsOf(sp);
        }
        if (sf->specs.empty()) {
            if (sf->isextern) m |= ClassifyExternEffects(ast, sf);
            if (sf->trusted) m |= EF_TRUSTED;
            if (sf->isthread) m |= EF_THREAD;
            if (sf->iscoro) m |= EF_SUSPEND;
        }
        return m;
    }

    bool IsPureFn(const SFunction *sf) const {
        if (!sf) return false;
        if (sf->specs.empty()) return sf->ispure;
        bool any = false;
        for (auto sp : sf->specs) {
            if (!sp || sp->isfunval) continue;
            any = true;
            if (!IsPure(sp)) return false;
        }
        return any;
    }

    // Classifies an `extern fn` into transitive Axiom A3 effect bits (fail-closed for unknown externs).
    static bool IsSimSafePureIntrinsic(string_view cn) {
        if (cn == "gs_mul_wide" || cn == "gs_add_carry" || cn == "gs_sub_borrow" ||
            cn == "gs_find_any" || cn == "gs_byte_mask64" || cn == "gs_byte_set_pair" ||
            cn == "frexp" || cn == "ldexp" || cn == "gs_f64_digits" || cn == "gs_lut16")
            return true;
        if (cn.rfind("gs_slice_pool_", 0) == 0 || cn.rfind("gs_ct_", 0) == 0 ||
            cn.rfind("gs_v16_", 0) == 0 || cn.rfind("gs_v32_", 0) == 0) return true;
        return false;
    }

    static uint32_t ClassifyExternEffects(const Ast &ast, const SFunction *sf) {
        if (!sf || !sf->isextern) return EF_NONE;
        if (ast.StdlibFile(sf->line.fileidx) && sf->dylib.empty() && IsSimSafePureIntrinsic(sf->cname))
            return EF_NONE;
        // Compiler-owned pure runtime intrinsics in `stdlib/` (`gs_*`, excluding impure OS/thread/atomic
        // runtime symbols) carry no FFI assumption. All other `pure extern fn`s preserve `EF_EXTERN`
        // (`CP-024a`) AND classify known impure OS/clock/FS/NET/blocking/thread C symbols so
        // `pure extern fn` cannot silently drop `EF_OS_TIME`/`EF_FS`/`EF_NET`/`EF_THREAD` (`54A-VX-P0-SOUNDNESS-CT`).
        const bool is_known_impure_rt = sf->cname.rfind("gs_os_", 0) == 0 ||
                                        sf->cname == "gs_rdtscp" ||
                                        sf->cname.rfind("gs_pmu_", 0) == 0 ||
                                        sf->cname == "gs_worker_id" ||
                                        sf->cname == "gs_mail_fd" ||
                                        sf->cname.rfind("gs_atomic_", 0) == 0;
        if (sf->ispure && !is_known_impure_rt && sf->dylib.empty() &&
            ((ast.StdlibFile(sf->line.fileidx) && sf->cname.rfind("gs_", 0) == 0) ||
             (sf->line.fileidx >= 0 && sf->line.fileidx < (int)ast.sources.size() &&
              ast.sources[sf->line.fileidx].first == "<shadow-rt>" &&
              (sf->cname == "gs_shadow_probe" || sf->cname == "gs_shadow_trip"))))
            return EF_NONE;
        uint32_t m = EF_EXTERN;
        string s = sf->ispure ? string(sf->cname) : cat(sf->cname, " ", sf->qname);
        for (auto &ch : s) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        auto has = [&](const char *sub) { return s.find(sub) != string::npos; };
        if (has("time") || has("clock") || has("random") || has("rand_") || s == "rand" || s == "srand" ||
            has("getenv") || has("pid") || has("rdtscp") || has("pmu_"))
            m |= EF_OS_TIME;
        if (has("file") || has("dir") || has("stat") || has("mmap") || has("unlink") ||
            has("remove") || has("rename") || has("mkdir") || has("chdir") || has("getcwd") ||
            has("fopen") || has("sqlite") || has("fsync") || has("direct_io") ||
            has("ior_read") || has("ior_write") || has("ior_open") || has("ior_fsync"))
            m |= EF_FS;
        if (has("tcp") || has("udp") || has("sock") || has("http") || has("tls") || has("ssl") ||
            has("dns") || has("connect") || has("listen") || has("accept") || has("recv") ||
            has("send") || has("net_") || has("ior_accept") || has("ior_recv") || has("ior_send"))
            m |= EF_NET;
        if (has("sleep") || has("exec") || has("spawn") || has("wait") || has("system") || has("popen") ||
            has("read_file") || has("write_file") || has("append_file") || has("remove_file") ||
            has("rename_file") || has("file_exists") || has("is_dir") || has("make_dir") ||
            has("remove_dir") || has("list_dir") || has("read_dir") || has("dir_open") ||
            has("dir_openat") || has("stat") || has("fsync") || has("direct_io") || has("mmap_open") ||
            has("cap_mmap") || has("read_line") || has("read_stdin") || has("file_open") ||
            has("file_read") || has("file_write") || has("file_flush") || has("sqlite") ||
            has("tcp_accept") || has("tcp_recv") || has("tcp_connect") || has("tcp_send") ||
            has("hio_accept") || has("hio_recv") || has("hio_send_all") ||
            has("udp_") || has("tls_") || has("http_") || has("dns_"))
            m |= EF_BLOCKING;
        if (has("thread") || has("pin_thread") || has("mail") || has("worker_id") || has("atomic"))
            m |= EF_THREAD | (has("atomic") ? EF_IMPURE : 0u);
        if ((has("huge") || has("alloc") || has("mmap")) && !has("alloc_prof_"))
            m |= EF_ALLOC;
        // Fail-closed: any unclassified non-pure extern (or known impure `gs_os_*` runtime symbol)
        // is assumed potentially blocking / OS-effectful.
        if ((!sf->ispure || is_known_impure_rt) &&
            (m & (EF_OS_TIME | EF_FS | EF_NET | EF_BLOCKING | EF_THREAD)) == 0) {
            // Pure stdout/stderr/CLI-arg/alloc_prof & non-OS stdlib memory/SIMD intrinsics are impure, not blocking/OS I/O.
            const bool is_std_mem_intrinsic = ast.StdlibFile(sf->line.fileidx) && sf->dylib.empty() &&
                (sf->cname.rfind("gs_store_", 0) == 0 || sf->cname.rfind("gs_avx2_", 0) == 0 ||
                 sf->cname.rfind("gs_secure_", 0) == 0 || sf->cname.rfind("gs_byte_", 0) == 0 ||
                 sf->cname == "gs_trim_memory" || sf->cname == "gs_copy_nt");
            if (has("stdout") || has("stderr") || has("os_arg") || has("alloc_prof_") || is_std_mem_intrinsic)
                m |= EF_IMPURE;
            else m |= EF_BLOCKING | EF_FS | EF_NET | EF_OS_TIME;
        }
        return m;
    }

    static bool BuiltinAllocates(int b) {
        switch (b) {
            case B_STR: case B_FORMAT: case B_PUSH: case B_APPEND: case B_RESIZE:
            case B_ALLOC_INDEX: case B_ALLOC_REF: case B_ALLOC_SLICE: case B_REALLOC_SLICE:
            case B_TO_BYTES:
                return true;
            default:
                return false;
        }
    }

    static bool BuiltinBlocking(int b) {
        return b == B_THREAD_WAIT || b == B_QGET || b == B_MGET;
    }

    static bool BuiltinThread(int b) {
        switch (b) {
            case B_HARDWARE_THREADS: case B_THREAD_SPAWN: case B_THREAD_SPAWN_CONTAINED:
            case B_THREAD_WAIT: case B_QPUT: case B_QGET: case B_QPOLL: case B_QLIMIT:
            case B_MPUT: case B_MPUT_ALL: case B_MGET: case B_MPOLL:
                return true;
            default:
                return false;
        }
    }

    void AddDirectEffect(FnSpec *sp, uint32_t bits, Line at) {
        if (!sp || !bits) return;
        uint32_t prev = effmask[sp];
        uint32_t added = bits & ~prev;
        if (!added) return;
        effmask[sp] = prev | added;
        auto &via = effvia[sp];
        auto &ln = effline[sp];
        for (int i = 0; i < EF_BIT_COUNT; i++) {
            if (added & (1u << i)) {
                via[i] = nullptr;
                ln[i] = at;
            }
        }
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
        if (l.fileidx < 0 || l.fileidx >= (int)ast.sources.size()) return "<unknown>";
        auto &path = ast.sources[l.fileidx].first;
        auto slash = path.find_last_of("/\\");
        return cat(slash == string::npos ? path : path.substr(slash + 1), ":", l.line);
    }

    // What a store to the place `lv` in `fn` is, when it is not to a variable of its own;
    // `rebind`: `r .= x`, which moves the reference variable r and writes nothing through it.
    string StoreWhy(FnSpec *fn, Node *lv, bool rebind = false) {
        for (auto cur = lv; cur; ) {
            if (auto u = Is<Unary>(cur); u && u->op == T_BITAND) { cur = u->child; continue; }
            if (!rebind && cur->exprtype && (cur->exprtype->kind == TY_REF || cur->exprtype->kind == TY_SLICE))
                return "writes through a reference or slice";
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
            break;
        }
        auto v = RootOf(lv);
        if (!v) return "stores to a place it cannot show is its own";
        if (v->isglobal) return cat("writes the global ", v->name);
        if (!VarInFn(fn, v)) return cat("writes ", v->name, ", a variable of the enclosing function");
        auto k = v->type ? v->type->kind : TY_INT;
        if (!rebind && (k == TY_REF || k == TY_SLICE)) return cat("writes through ", v->name, ", a reference or slice");
        return "";
    }

    // The builtins that do I/O, start threads or ask the machine; the writing ones are stores
    // to their receiver (CallWhy), and the rest read nothing outside their arguments.
    static bool BuiltinOk(int b) {
        switch (b) {
            case B_PRINT: case B_EPRINT: case B_EXIT: case B_HARDWARE_THREADS: case B_THREAD_SPAWN:
            case B_THREAD_SPAWN_CONTAINED: case B_THREAD_WAIT: case B_QPUT: case B_QGET:
            case B_QPOLL: case B_QLIMIT: case B_MPUT: case B_MPUT_ALL: case B_MGET:
            case B_MPOLL: case B_CT_BAKE:
                return false;
            default:
                return true;
        }
    }

    // Scans the entire body (never short-circuiting) so `effmask` and `callers` are 100% complete.
    void Scan(FnSpec *fn, Node *n, Why &w, uint32_t *extra_mask = nullptr, bool *extra_impure = nullptr) {
        if (!n) return;
        // A contract check is an assumption about the body, not part of what it does.
        if (auto i = Is<IfExpr>(n); i && i->contract) return;
        if (auto c = Is<Call>(n); c && c->req) return;
        auto add_eff = [&](uint32_t bits, Line at) {
            AddDirectEffect(fn, bits, at);
            if (extra_mask) *extra_mask |= bits;
        };
        auto bad = [&](const string &what) {
            if (w.what.empty()) w = { n->line, what, nullptr };
            if (extra_impure) *extra_impure = true;
            add_eff(EF_IMPURE, n->line);
        };
        if (auto as = Is<Assign>(n)) {
            if (auto s = StoreWhy(fn, as->lval, as->op == T_DOTASSIGN); !s.empty()) bad(s);
        } else if (auto inc = Is<IncDec>(n)) {
            if (auto s = StoreWhy(fn, inc->lval); !s.empty()) bad(s);
        } else if (auto id = Is<Ident>(n)) {
            if (id->vdef && id->vdef->isglobal && id->vdef->isvar)
                bad(cat("reads the global var ", id->vdef->name));
        } else if (auto ac = Is<AsCast>(n)) {
            if (ac->unchecked && !ac->implicit) add_eff(EF_AS_NARROW, ac->line);
        } else if (Is<Yield>(n)) {
            add_eff(EF_SUSPEND, n->line);
        } else if (auto c = Is<Call>(n)) {
            if (auto s = CallWhy(fn, c, extra_mask, extra_impure); !s.empty()) bad(s);
            if (c->fvbody) {
                auto fvk = c->fvbody->Origin();
                uint32_t fvm = 0u;
                bool fvimp = false;
                Why fvw;
                Scan(fn, c->fvbody, fvw, &fvm, &fvimp);
                if (!fvw.what.empty() && w.what.empty()) w = fvw;
                fv_effmask[fvk] |= fvm;
                if (fvimp) fv_impure[fvk] = true;
                if (extra_mask) *extra_mask |= fvm;
                if (extra_impure && fvimp) *extra_impure = true;
                // Don't re-walk c->fvbody via RunChildren; walk call args/callee/defaultinit.
                if (c->callee) Scan(fn, c->callee, w, extra_mask, extra_impure);
                for (auto a : c->args) Scan(fn, a, w, extra_mask, extra_impure);
                if (c->defaultinit) Scan(fn, c->defaultinit, w, extra_mask, extra_impure);
                return;
            }
        }
        RunChildren(n, [&](Node *ch) { Scan(fn, ch, w, extra_mask, extra_impure); });
    }

    // Records the call's callees as edges and says what makes the call itself impure.
    string CallWhy(FnSpec *fn, Call *c, uint32_t *extra_mask = nullptr, bool *extra_impure = nullptr) {
        auto add_eff = [&](uint32_t bits) {
            AddDirectEffect(fn, bits, c->line);
            if (extra_mask) *extra_mask |= bits;
        };
        auto edge = [&](FnSpec *s) {
            callers[s].push_back({ fn, c->line });
            if (extra_mask) {
                if (auto it = effmask.find(s); it != effmask.end()) *extra_mask |= it->second;
            }
            if (extra_impure && impure.count(s)) *extra_impure = true;
        };
        if (c->builtin >= 0) {
            auto &d = BuiltinByKind(c->builtin);
            if (BuiltinAllocates(c->builtin)) add_eff(EF_ALLOC);
            if (BuiltinBlocking(c->builtin)) add_eff(EF_BLOCKING);
            if (BuiltinThread(c->builtin)) add_eff(EF_THREAD);
            if (c->builtin == B_RESUME) add_eff(EF_SUSPEND);
            if (c->builtin == B_ABORT || c->builtin == B_EXIT || (c->builtin == B_ASSERT && !c->nobc)) add_eff(EF_ABORT);
            if (c->builtin == B_EPRINT && fn && fn->sf && ast.StdlibFile(fn->sf->line.fileidx)) {
                for (auto &nt : fn->sf->notes)
                    if (nt.name == "debug_trace") {
                        add_eff(EF_DEBUG);
                        for (auto &fs : c->fmtspecs) edge(fs.second);
                        return "";
                    }
            }
            if (!BuiltinOk(c->builtin)) return cat("calls ", d.name, ", which does I/O or asks the machine");
            // The receiver of a.f(b) is the callee's object; of f(a, b), the first argument.
            auto dot = Is<Dot>(c->callee);
            auto first = dot ? dot->obj : c->args.empty() ? nullptr : c->args[0];
            if (first && ((d.flags & BF_WRITE) || c->builtin == B_TAKE || c->builtin == B_REPLACE ||
                          c->builtin == B_RESUME))
                if (auto s = StoreWhy(fn, first); !s.empty()) return s;
            if (c->builtin == B_CT_CSWAP && c->args.size() >= 3) {
                if (auto s = StoreWhy(fn, c->args[1]); !s.empty()) return s;
                if (auto s = StoreWhy(fn, c->args[2]); !s.empty()) return s;
            }
            if (d.flags & BF_OUTARG) {
                auto k = dot ? 0 : 1;
                if ((int)c->args.size() > k)
                    if (auto s = StoreWhy(fn, c->args[k]); !s.empty()) return s;
            }
            if ((c->builtin == B_RESUME || c->builtin == B_THREAD_SPAWN ||
                 c->builtin == B_THREAD_SPAWN_CONTAINED) && c->spec)
                edge(c->spec);
            for (auto &fs : c->fmtspecs) edge(fs.second);
            return "";
        }
        auto n = 0;
        if (c->spec) {
            // CP-174: stdlib pure SIMD out-param intrinsics (`gs_v32_*`) write ONLY to their non-const `&` param;
            // verify the caller passes a local writable place so wrappers remain provably pure.
            if (c->spec->sf->isextern && ast.StdlibFile(c->spec->sf->line.fileidx) &&
                c->spec->sf->dylib.empty() &&
                (c->spec->sf->cname.rfind("gs_v32_", 0) == 0 || c->spec->sf->cname.rfind("gs_v16_", 0) == 0 ||
                 c->spec->sf->cname == "gs_add_carry" || c->spec->sf->cname == "gs_sub_borrow" ||
                 c->spec->sf->cname == "gs_mul_wide") &&
                IsSimSafePureIntrinsic(c->spec->sf->cname)) {
                for (size_t ai = 0; ai < c->args.size() && ai < c->spec->params.size(); ai++) {
                    auto pt = c->spec->params[ai]->type;
                    if (pt && pt->kind == TY_REF && pt->ref && !pt->cq && !(pt->ref->sub && pt->ref->sub->cq)) {
                        if (auto s = StoreWhy(fn, c->args[ai]); !s.empty()) return s;
                    }
                }
            }
            edge(c->spec);
            n++;
        }
        for (auto s : c->dispatch) { edge(s); n++; }
        // A call of a function value runs the body checked at the call (handled in Scan).
        if (!n && !c->fvbody) return "calls a function it cannot see";
        return "";
    }

    string Describe(FnSpec *sp) const {
        auto &w = impure.at(sp);
        if (!w.via) return cat(w.what, " (", Where(w.at), ")");
        return cat("calls ", w.via->sf->name, " (", Where(w.at), "), which ", Describe(w.via));
    }

    string DescribeEffect(FnSpec *sp, uint32_t bit, int depth = 0) const {
        if (!sp || depth > 16) return "";
        int bi = -1;
        for (int i = 0; i < EF_BIT_COUNT; i++) if (bit == (1u << i)) { bi = i; break; }
        if (bi < 0) return "";
        auto vit = effvia.find(sp);
        auto lit = effline.find(sp);
        FnSpec *via = (vit != effvia.end()) ? vit->second[bi] : nullptr;
        Line at = (lit != effline.end()) ? lit->second[bi] : sp->sf->line;
        if (!via) {
            if (bit == EF_ABORT) {
                auto tit = eff_trap_why.find(sp);
                if (tit != eff_trap_why.end()) return cat(tit->second, " (", Where(at), ")");
            }
            if (sp->sf->isextern) return cat("extern fn ", sp->sf->qname, " = \"", sp->sf->cname, "\" (", Where(at), ")");
            return cat(EffectBitName(bi), " at ", Where(at));
        }
        return cat("calls ", via->sf->qname, " (", Where(at), ") -> ", DescribeEffect(via, bit, depth + 1));
    }

    void PropagateEffects() {
        vector<FnSpec *> ework;
        for (auto &[sp, m] : effmask) if (m) ework.push_back(sp);
        while (!ework.empty()) {
            auto callee = ework.back();
            ework.pop_back();
            uint32_t cm = effmask[callee];
            auto cit = callers.find(callee);
            if (cit == callers.end()) continue;
            for (auto &[caller, at] : cit->second) {
                uint32_t pm = effmask[caller];
                uint32_t added = cm & ~pm;
                if (!added) continue;
                effmask[caller] = pm | added;
                auto &via = effvia[caller];
                auto &ln = effline[caller];
                for (int i = 0; i < EF_BIT_COUNT; i++) {
                    if (added & (1u << i)) {
                        via[i] = callee;
                        ln[i] = at;
                    }
                }
                ework.push_back(caller);
            }
        }
    }

    // The verdicts, to a fixpoint; then the errors: a `pure fn` that is not, and a contract
    // clause that calls what is not.
    void Run() {
        if (done) return;
        done = true;
        vector<FnSpec *> work;
        for (auto sp : ast.fnspecs) {
            if (skip_specs.count(sp)) continue;
            if (sp->isfunval) continue;
            if (sp->sf->trusted) AddDirectEffect(sp, EF_TRUSTED, sp->sf->line);
            if (sp->sf->isthread) AddDirectEffect(sp, EF_THREAD, sp->sf->line);
            if (sp->sf->iscoro) AddDirectEffect(sp, EF_SUSPEND, sp->sf->line);
            if (!sp->body) {
                // An extern's body is C's: pure only where its declaration says so (or a comptime hook).
                auto cn = sp->sf->cname;
                auto ct_hook = comptimeok && (cn == "gs_ct_emit" || cn == "gs_ct_decls" ||
                                              cn == "gs_ct_table" || cn == "gs_ct_fail" ||
                                              cn == "gs_ct_progress");
                auto simd_pure = ast.StdlibFile(sp->sf->line.fileidx) && sp->sf->dylib.empty() &&
                                 (cn.rfind("gs_v32_", 0) == 0 || cn.rfind("gs_v16_", 0) == 0 ||
                                  cn == "gs_add_carry" || cn == "gs_sub_borrow" || cn == "gs_mul_wide") &&
                                 IsSimSafePureIntrinsic(cn);
                if (sp->sf->isextern) AddDirectEffect(sp, ClassifyExternEffects(ast, sp->sf), sp->sf->line);
                if (!sp->sf->isextern || (!sp->sf->ispure && !ct_hook && !simd_pure)) {
                    impure[sp] = { sp->sf->line, sp->sf->isextern ? cat("is the extern fn ", sp->sf->name,
                                   ", not declared pure") : "has no body", nullptr };
                    AddDirectEffect(sp, EF_IMPURE, sp->sf->line);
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
        PropagateEffects();
        // Propagate callee effects into captured inline FunVal closures as well.
        for (auto sp : ast.fnspecs) {
            if (!sp->body || sp->isfunval) continue;
            function<void(Node *)> sync_fv = [&](Node *n) {
                if (!n) return;
                if (auto c = Is<Call>(n); c && c->fvbody) {
                    auto fvk = c->fvbody->Origin();
                    uint32_t m = fv_effmask[fvk];
                    bool imp = fv_impure[fvk];
                    function<void(Node *)> walk_fv = [&](Node *x) {
                        if (!x) return;
                        if (auto ic = Is<Call>(x)) {
                            if (ic->spec) { m |= EffectsOf(ic->spec); if (impure.count(ic->spec)) imp = true; }
                            for (auto ds : ic->dispatch) { m |= EffectsOf(ds); if (impure.count(ds)) imp = true; }
                        }
                        RunChildren(x, walk_fv);
                    };
                    walk_fv(c->fvbody);
                    fv_effmask[fvk] = m;
                    fv_impure[fvk] = imp;
                }
                RunChildren(n, sync_fv);
            };
            sync_fv(sp->body);
        }
        for (auto sp : ast.fnspecs)
            if (!sp->isfunval && !impure.count(sp)) {
                if (sp->body) npure++;
                pures.insert(sp);
                ndeclared += sp->body && sp->sf->ispure;
            }
        if (!quiet) {
            Judge();
            RunSecretTaint();
        }
    }

    // True if any spec in `roots` transitively calls any spec in `targets` (using `callers` reverse graph).
    bool ReachesAnySpec(const vector<FnSpec *> &roots, const unordered_set<FnSpec *> &targets) const {
        if (roots.empty() || targets.empty()) return false;
        unordered_set<FnSpec *> reach_target(targets.begin(), targets.end());
        vector<FnSpec *> q(targets.begin(), targets.end());
        while (!q.empty()) {
            auto cur = q.back();
            q.pop_back();
            auto it = callers.find(cur);
            if (it == callers.end()) continue;
            for (auto &[caller, _] : it->second)
                if (reach_target.insert(caller).second) q.push_back(caller);
        }
        for (auto r : roots) if (r && reach_target.count(r)) return true;
        return false;
    }
    inline void RunSecretTaint();
    inline void CheckPostZ3SecretTraps();

    // Single-spec purity check for incremental `ResidentDevSession` (`53B-COMP-PERF`):
    // reuses `Scan` / `StoreWhy` / `CallWhy` verbatim against the captured `known_pure` set.
    static bool CheckSingleSpecStillPure(Ast &ast, FnSpec *sp, const unordered_set<FnSpec *> &known_pure) {
        if (!sp || !sp->body) return false;
        Purity pu(ast);
        Why w;
        pu.Scan(sp, sp->body, w);
        if (!w.what.empty()) return false;
        for (auto &[callee, _] : pu.callers) {
            if (callee && callee != sp && !known_pure.count(callee)) return false;
        }
        return true;
    }

    // Recomputes `EF_ABORT` (and `EF_AS_NARROW`) from post-Optimizer + post-BCE + post-Z3
    // surviving traps and propagates transitively through `callers`.
    void RefreshTrapEffects() {
        traps_refreshed = true;
        constexpr int kAbortIdx = 8;
        for (auto &[sp, m] : effmask) {
            m &= ~EF_ABORT;
            effvia[sp][kAbortIdx] = nullptr;
        }
        eff_trap_why.clear();
        // Map any non-live (optimizer-inlined) specialization to its live post-BCE/Z3 `InlineBlock`
        // copies so `#assert !effects<F>().has(Abort)` sees the actual post-BCE/Z3 trap state.
        unordered_map<FnSpec *, vector<Block *>> inlined_bodies;
        function<void(Node *)> collect_inlined = [&](Node *n) {
            if (!n) return;
            if (auto ib = Is<InlineBlock>(n); ib && ib->spec && ib->body)
                inlined_bodies[ib->spec].push_back(ib->body);
            RunChildren(n, collect_inlined);
        };
        for (auto sp : ast.fnspecs)
            if (sp && sp->live && !sp->isfunval && sp->body) collect_inlined(sp->body);
        for (auto sp : ast.fnspecs) {
            if (!sp || sp->isfunval || !sp->body) continue;
            bool has_trap = false;
            Line trap_ln = sp->sf->line;
            string why;
            auto on_trap = [&](int /*kid*/, const char *kname, const Line &ln) {
                if (!has_trap) {
                    has_trap = true;
                    trap_ln = ln;
                    why = cat("surviving ", kname, " trap");
                }
            };
            auto on_narrow = [&](const Line &ln) { AddDirectEffect(sp, EF_AS_NARROW, ln); };
            if (sp->live) {
                ScanBodyTraps(sp->body, on_trap, on_narrow);
            } else if (auto iit = inlined_bodies.find(sp); iit != inlined_bodies.end()) {
                for (auto b : iit->second) ScanBodyTraps(b, on_trap, on_narrow);
            } else {
                // Dead/uncalled spec never visited by BCE/Z3: stay fail-closed on raw body.
                ScanBodyTraps(sp->body, on_trap, on_narrow);
            }
            if (has_trap) {
                AddDirectEffect(sp, EF_ABORT, trap_ln);
                eff_trap_why[sp] = std::move(why);
            }
        }
        PropagateEffects();
        // Refresh inline FunVal closure trap bits too (clear once before loop so multi-callsite
        // closures accumulate union instead of clobbering earlier sites).
        for (auto &[fvk, m] : fv_effmask) m &= ~EF_ABORT;
        for (auto sp : ast.fnspecs) {
            if (!sp || sp->isfunval || !sp->body) continue;
            function<void(Node *)> walk_c = [&](Node *n) {
                if (!n) return;
                if (auto c = Is<Call>(n); c && c->fvbody) {
                    auto fvk = c->fvbody->Origin();
                    bool ft = false;
                    ScanBodyTraps(c->fvbody,
                        [&](int, const char *, const Line &) { ft = true; },
                        [&](const Line &) { fv_effmask[fvk] |= EF_AS_NARROW; });
                    function<void(Node *)> walk_sub = [&](Node *x) {
                        if (!x) return;
                        if (auto ic = Is<Call>(x)) {
                            if (ic->spec && (EffectsOf(ic->spec) & EF_ABORT)) ft = true;
                            for (auto ds : ic->dispatch) if (EffectsOf(ds) & EF_ABORT) ft = true;
                        }
                        RunChildren(x, walk_sub);
                    };
                    walk_sub(c->fvbody);
                    if (ft) fv_effmask[fvk] |= EF_ABORT;
                }
                RunChildren(n, walk_c);
            };
            walk_c(sp->body);
        }
        if (has_any_secret && !post_z3_secret_checked) CheckPostZ3SecretTraps();
    }

    // Helper to match explicit generic args `effects<helper<T>>()` (`CP-028`) to concrete `FnSpec`s.
    vector<FnSpec *> MatchEffectSpecs(ConstQuery *q) {
        vector<FnSpec *> out;
        if (!q || !q->resolved_sf || q->types.empty()) return out;
        auto sf = q->resolved_sf;
        for (auto sp : sf->specs) {
            if (!sp || sp->isfunval) continue;
            bool ok = true;
            for (size_t i = 0; i < q->types.size() && ok; i++) {
                if (i >= sf->generics.size()) { ok = false; break; }
                auto gname = sf->generics[i].name;
                auto qa = q->types[i];
                bool matched = false;
                if (qa && qa->kind == TY_UNRESOLVED && qa->named) {
                    auto want = qa->named->name;
                    for (auto &[fn_g, bind] : sp->fnvals) {
                        if (fn_g == gname && bind.named &&
                            (bind.named->qname == want || bind.named->name == want)) {
                            matched = true;
                            break;
                        }
                    }
                }
                if (!matched && qa) {
                    for (auto &[ty_g, bt] : sp->bindings) {
                        if (ty_g == gname && bt) {
                            string bd, qd;
                            bt->Dump(bd);
                            qa->Dump(qd);
                            if (bd == qd || (qa->kind == TY_UNRESOLVED && qa->named && bd == qa->named->name)) {
                                matched = true;
                                break;
                            }
                        }
                    }
                }
                if (!matched) ok = false;
            }
            if (ok) out.push_back(sp);
        }
        if (out.size() == 1) q->resolved_spec = out[0];
        return out;
    }

    pair<bool, uint32_t> EvalEffectQueryMask(ConstQuery *q, bool &is_pure_out, FnSpec *&blame_sp, string &err_out) {
        blame_sp = nullptr;
        if (q->resolved_fv_body) {
            auto it = fv_effmask.find(q->resolved_fv_body);
            if (it == fv_effmask.end()) {
                err_out = cat("effects<", q->name, ">(): closure body was never called/analyzed (fail-closed)");
                return { false, 0u };
            }
            is_pure_out = fv_impure.find(q->resolved_fv_body) == fv_impure.end() || !fv_impure.at(q->resolved_fv_body);
            return { true, it->second };
        }
        if (!q->resolved_spec && q->resolved_sf && !q->types.empty()) {
            auto matched = MatchEffectSpecs(q);
            if (matched.empty()) {
                err_out = cat("effects<", q->resolved_sf->qname, "<...>>(): no checked specialization matches generic arguments (fail-closed)");
                return { false, 0u };
            }
            if (!q->resolved_spec) {
                uint32_t m = 0u;
                bool all_pure = true;
                for (auto sp : matched) {
                    m |= EffectsOf(sp);
                    if (!IsPure(sp)) { all_pure = false; if (!blame_sp) blame_sp = sp; }
                }
                if (!blame_sp) blame_sp = matched[0];
                is_pure_out = all_pure;
                return { true, m };
            }
        }
        if (q->resolved_spec) {
            blame_sp = q->resolved_spec;
            is_pure_out = IsPure(q->resolved_spec);
            return { true, EffectsOf(q->resolved_spec) };
        }
        if (q->resolved_sf) {
            if (!q->resolved_sf->isextern && q->resolved_sf->specs.empty()) {
                err_out = cat("effects<", q->resolved_sf->qname, ">(): function has no checked specializations (fail-closed)");
                return { false, 0u };
            }
            is_pure_out = IsPureFn(q->resolved_sf);
            for (auto sp : q->resolved_sf->specs)
                if (sp && !sp->isfunval) { blame_sp = sp; break; }
            return { true, EffectsOfFn(q->resolved_sf) };
        }
        err_out = cat("effects<", q->name, ">(): unresolved function target");
        return { false, 0u };
    }

    // Evaluates deferred `#requires`/`#assert`/`const assert` conditions containing `effects<F>()`.
    void EvalDeferredEffectAsserts(bool trap_phase) {
        auto eval_q_mask = [&](ConstQuery *q, bool &is_pure_out, FnSpec *&blame_sp, string &err_out) -> pair<bool, uint32_t> {
            return EvalEffectQueryMask(q, is_pure_out, blame_sp, err_out);
        };

        auto eval_int = [&](Node *n, string &err_out, auto &&self) -> pair<bool, int64_t> {
            if (!n) return { false, 0 };
            if (auto il = Is<IntLit>(n)) return { true, il->val };
            if (auto id = Is<Ident>(n)) {
                uint32_t bit = ParseEffectBit(id->name);
                if (bit == EF_PURE_SENTINEL) return { true, 0 };
                if (bit != 0) return { true, (int64_t)bit };
                return { false, 0 };
            }
            if (auto u = Is<Unary>(n); u && u->op == T_BITNOT) {
                auto [ok, v] = self(u->child, err_out, self);
                if (!ok) return { false, 0 };
                return { true, (~v) & ((1LL << EF_BIT_COUNT) - 1) };
            }
            if (auto q = Is<ConstQuery>(n); q && q->query == Q_EFFECTS_MASK) {
                bool p = false; FnSpec *bsp = nullptr;
                auto [ok, m] = eval_q_mask(q, p, bsp, err_out);
                return { ok, (int64_t)m };
            }
            if (auto b = Is<Binary>(n)) {
                auto [lok, lv] = self(b->left, err_out, self);
                auto [rok, rv] = self(b->right, err_out, self);
                if (!lok || !rok) return { false, 0 };
                if (b->op == T_BITAND) return { true, lv & rv };
                if (b->op == T_BITOR) return { true, lv | rv };
                if (b->op == T_XOR) return { true, lv ^ rv };
            }
            return { false, 0 };
        };

        auto eval_bool = [&](Node *n, string &blame, string &err_out, auto &&self) -> pair<bool, bool> {
            if (!n) { err_out = "invalid expression in effects<F>() constraint"; return { false, false }; }
            if (auto bl = Is<BoolLit>(n)) return { true, bl->val };
            if (auto u = Is<Unary>(n); u && u->op == T_NOT) {
                auto [ok, v] = self(u->child, blame, err_out, self);
                return { ok, !v };
            }
            if (auto b = Is<Binary>(n)) {
                if (b->op == T_ANDAND) {
                    auto [lok, lv] = self(b->left, blame, err_out, self);
                    if (!lok) return { false, false };
                    if (!lv) return { true, false };
                    return self(b->right, blame, err_out, self);
                }
                if (b->op == T_OROR) {
                    auto [lok, lv] = self(b->left, blame, err_out, self);
                    if (!lok) return { false, false };
                    if (lv) return { true, true };
                    return self(b->right, blame, err_out, self);
                }
                if (b->op == T_EQ || b->op == T_NEQ) {
                    auto [lok, lv] = eval_int(b->left, err_out, eval_int);
                    auto [rok, rv] = eval_int(b->right, err_out, eval_int);
                    if (lok && rok) return { true, (lv == rv) == (b->op == T_EQ) };
                    if (err_out.empty()) err_out = "unsupported comparison inside effects<F>() constraint";
                    return { false, false };
                }
            }
            if (auto q = Is<ConstQuery>(n); q && q->query == Q_EFFECTS_HAS) {
                bool isp = false;
                FnSpec *bsp = nullptr;
                auto [ok, m] = eval_q_mask(q, isp, bsp, err_out);
                if (!ok) return { false, false };
                uint32_t bit = ParseEffectBit(q->arg);
                if (bit == EF_PURE_SENTINEL) {
                    if (!isp && bsp && impure.count(bsp)) blame = Describe(bsp);
                    return { true, isp };
                }
                bool present = (m & bit) != 0;
                if (present && bsp) blame = DescribeEffect(bsp, bit);
                return { true, present };
            }
            if (auto q = Is<ConstQuery>(n); q && q->query == Q_EFFECTS_SUBSET) {
                bool isp = false;
                FnSpec *bsp = nullptr;
                auto [ok, m] = eval_q_mask(q, isp, bsp, err_out);
                if (!ok) return { false, false };
                auto [rok, rm] = eval_int(q->resolved, err_out, eval_int);
                if (!rok) {
                    if (err_out.empty()) err_out = "unsupported mask expression in effects<F>().subset_of(...)";
                    return { false, false };
                }
                uint32_t extra = m & ~((uint32_t)rm);
                if (extra && bsp) {
                    uint32_t first_bit = extra & (0u - extra);
                    blame = DescribeEffect(bsp, first_bit);
                }
                return { true, extra == 0 };
            }
            err_out = "unsupported sub-expression inside effects<F>() constraint (only effects<F>(), .has(), .subset_of(), ~, !, &&, ||, &, |, ^, ==, != supported)";
            return { false, false };
        };

        for (auto &da : ast.deferred_effect_asserts) {
            if (!da.ca || da.has_abort != trap_phase) continue;
            string blame, err_out;
            auto [ok, val] = eval_bool(da.ca->cond, blame, err_out, eval_bool);
            if (!ok) {
                Error(da.ca->line, err_out);
            } else if (!val) {
                string msg = da.ca->msg ? string(da.ca->msg->val) : string("effect constraint not satisfied");
                if (!blame.empty()) Append(msg, " (", blame, ")");
                Error(da.ca->line, msg);
            }
        }
    }

    bool quiet = false;
    unordered_set<FnSpec *> skip_specs;

    void Error(Line at, const string &msg) {
        if (quiet) return;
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
                    c->builtin == B_REPLACE || c->builtin == B_RESUME || c->builtin == B_CT_CSWAP) {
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

#include "secret_taint.h"

namespace goose {

inline void Purity::RunSecretTaint() {
    SecretTaintChecker { ast, *this }.Run(false);
}

inline void Purity::CheckPostZ3SecretTraps() {
    if (!has_any_secret || post_z3_secret_checked || secret_trap_specs.empty()) return;
    post_z3_secret_checked = true;
    SecretTaintChecker { ast, *this }.Run(true);
}

}  // namespace goose
