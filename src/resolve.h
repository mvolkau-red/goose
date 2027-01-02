// Goose compiler — post-parse type name resolution, possible only once every
// file is in (top-level declarations are order-independent). Every parse-time
// TY_UNRESOLVED is rewritten in place: struct and enum names become TY_STRUCT /
// TY_ENUM, alias uses are substituted with the aliased type, and anything else
// becomes TY_GENERIC — a generic type parameter, or an unknown name, which
// typecheck decides since it knows scopes. A qualified name (`ns::Name`) can
// only be a declaration, so an unknown one is an error here, as is a name in
// a struct's, an enum's or an alias's declaration that is not one of its type
// parameters. After this pass no TY_UNRESOLVED remains and aliases do not
// exist as types.
//
// An error here is reported (Ast::Report) and the pass goes on: the name is
// given a type that keeps the analysis going. An unknown one, or one this
// pass cannot make a type of, stands for a struct with no fields that names
// nothing (SStruct::unknown, Ast::unknowntypes), which the checker takes for
// a consequence of the error wherever it meets a value of it.
#pragma once
#include "expansion_bind.h"

namespace goose {

inline int TypeNameEditDist(string_view a, string_view b) {
    if (a.size() > 64 || b.size() > 64) return 99;
    int dp[65];
    for (size_t j = 0; j <= b.size(); j++) dp[j] = (int)j;
    for (size_t i = 1; i <= a.size(); i++) {
        int prev = dp[0];
        dp[0] = (int)i;
        for (size_t j = 1; j <= b.size(); j++) {
            int tmp = dp[j];
            int cost = (tolower((unsigned char)a[i - 1]) == tolower((unsigned char)b[j - 1])) ? 0 : 1;
            int m = std::min({ dp[j] + 1, dp[j - 1] + 1, prev + cost });
            dp[j] = m;
            prev = tmp;
        }
    }
    return dp[b.size()];
}

GOOSE_IMPL string SuggestTypeName(const Ast &ast, const TypeName *nm,
                                  const vector<GenericParam> *generics) {
    if (!nm) return {};
    auto sp = SplitName(nm->name, nm->ns);
    if (!sp.qualified) {
        static const pair<string_view, string_view> kAliases[] = {
            { "string", "str" }, { "String", "str" }, { "str_view", "str" },
            { "int", "i64" }, { "isize", "i64" }, { "int64", "i64" }, { "int64_t", "i64" },
            { "uint", "u64" }, { "usize", "u64" }, { "uint64", "u64" }, { "uint64_t", "u64" },
            { "int32", "i32" }, { "int32_t", "i32" }, { "uint32", "u32" }, { "uint32_t", "u32" },
            { "int16", "i16" }, { "int16_t", "i16" }, { "uint16", "u16" }, { "uint16_t", "u16" },
            { "int8", "i8" }, { "int8_t", "i8" }, { "uint8", "u8" }, { "uint8_t", "u8" },
            { "byte", "u8" }, { "char", "u8" }, { "float", "f32" }, { "double", "f64" },
            { "boolean", "bool" },
        };
        for (auto &[from, to] : kAliases)
            if (nm->name == from) return string(to);
    }
    string_view leaf = sp.leaf;
    int best_d = 3;
    string best;
    bool tie = false;
    auto consider = [&](string_view cand_leaf, string_view full_repl) {
        if (cand_leaf.empty() || cand_leaf == leaf) return;
        int d = TypeNameEditDist(leaf, cand_leaf);
        if (d > 2 || d >= (int)leaf.size()) return;
        if (d < best_d) { best_d = d; best = string(full_repl); tie = false; }
        else if (d == best_d && full_repl != best) tie = true;
    };
    if (!sp.qualified) {
        if (generics) for (auto &g : *generics) consider(g.name, g.name);
        static const string_view kBuiltins[] = {
            "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
            "f32", "f64", "bool", "str", "buf"
        };
        for (auto b : kBuiltins) consider(b, b);
    }
    auto match_ns = [&](string_view decl_ns) -> bool {
        if (sp.qualified) return decl_ns == sp.ns;
        return decl_ns == nm->ns || decl_ns.empty();
    };
    string_view written_prefix;
    if (sp.qualified) {
        string_view w = nm->written.empty() ? nm->name : nm->written;
        auto pos = w.rfind("::");
        if (pos != string_view::npos) written_prefix = w.substr(0, pos + 2);
    }
    auto fmt_repl = [&](string_view decl_ns, string_view decl_name) -> string {
        if (sp.qualified) {
            if (!written_prefix.empty()) return cat(written_prefix, decl_name);
            if (!decl_ns.empty()) return cat(decl_ns, "::", decl_name);
        }
        return string(decl_name);
    };
    for (auto s : ast.structs)
        if (!s->isanon && !s->unknown && match_ns(s->ns))
            consider(s->name, fmt_repl(s->ns, s->name));
    for (auto e : ast.enums)
        if (match_ns(e->ns))
            consider(e->name, fmt_repl(e->ns, e->name));
    for (auto a : ast.aliases)
        if (match_ns(a->ns))
            consider(a->name, fmt_repl(a->ns, a->name));
    return (!tie && !best.empty()) ? best : string();
}

GOOSE_IMPL void ResolveTypeNames(Ast &ast, size_t start_type) {
    if (start_type == 0) BindExpansionNames(ast);
    // Once per name as written, however many nodes share its detail (a
    // `const` copy, an alias's uses): `detail` is that detail. Reported in
    // the order of the source at the end, rather than of the steps below.
    set<const void *> reported;
    vector<Diagnostic> errors;
    auto SuggestTypeFix = [&](const TypeName *nm, const vector<GenericParam> *generics) -> string {
        return SuggestTypeName(ast, nm, generics);
    };
    auto ErrorAt = [&](const TypeExpr *t, const void *detail, const string &msg,
                       string_view written = {}, const string &fix_repl = {}) {
        if (!reported.insert(detail).second) return;
        Diagnostic d;
        d.where = LocOf(t->line);
        if (!written.empty() && t->line.col > 0) {
            d.where.endline = t->line.line;
            d.where.endcol = t->line.col;
            for (auto c : written) {
                if (c == '\n') {
                    d.where.endline++;
                    d.where.endcol = 1;
                } else {
                    d.where.endcol++;
                }
            }
        }
        d.message = msg;
        if (!fix_repl.empty() && d.where.fileidx >= 0 && d.where.line > 0 &&
            d.where.col > 0 && d.where.endcol > 0) {
            d.fixes.push_back({ "compiles", cat("replace with `", fix_repl, "`"), d.where, fix_repl });
        }
        errors.push_back(std::move(d));
    };
    // Makes t the struct standing for a name that names nothing, one per
    // detail, so that every copy of the use is the same type.
    map<const void *, SStruct *> unknowns;
    auto MakeUnknown = [&](TypeExpr *t, const void *detail, string_view name) {
        auto &st = unknowns[detail];
        if (!st) {
            st = new SStruct();
            st->name = st->qname = ast.Intern(string(name));
            st->line = st->end = t->line;
            st->broken = st->unknown = true;
            ast.unknowntypes.push_back(st);
        }
        auto d = ast.NewDetail<TypeStruct>();
        d->st = st;
        t->kind = TY_STRUCT;
        t->struc = d;
    };

    // Classify every parsed name that is not an alias use. A name's detail
    // may be shared with a `const` copy of its node (Ast::ConstOf), which is
    // classified on its own, so the arguments are copied out of it.
    for (size_t ti = start_type; ti < ast.alltypes.size(); ti++) {
        auto t = ast.alltypes[ti];
        if (t->kind == TY_GENERIC && t->named->integerparam && !t->named->expansionbinding) {
            auto nm = t->named;
            ErrorAt(t, nm, cat("integer generic parameter ", nm->name, " is a value, not a type"), nm->name);
            MakeUnknown(t, nm, nm->name);
            continue;
        }
        if (t->kind != TY_UNRESOLVED) continue;
        auto nm = t->named;
        if (nm->barevariant) continue; // `.Variant { ... }` resolves strictly as expected-enum variant.
        if (auto s = ast.LookupStruct(nm->name, nm->ns)) {
            if (nm->varmode)
                ErrorAt(t, nm, cat("struct ", nm->name,
                                   " has no variable mode (.. applies to enums)"));
            auto d = ast.NewDetail<TypeStruct>();
            d->st = s;
            d->args = nm->args;
            t->kind = TY_STRUCT;
            t->struc = d;
        } else if (auto e = ast.LookupEnum(nm->name, nm->ns)) {
            auto d = ast.NewDetail<TypeEnum>();
            d->en = e;
            d->args = nm->args;
            d->varmode = nm->varmode;
            t->kind = TY_ENUM;
            t->enu = d;
        } else if (!ast.LookupAlias(nm->name, nm->ns)) {
            auto sp = SplitName(nm->name, nm->ns);
            if (!sp.qualified && (nm->name == "str" || nm->name == "buf")) {
                // Gfork v2 prelude type aliases (`str` = `const u8[:]`, `buf` = `u8[>..]`),
                // strictly resolved AFTER user/stdlib structs, enums, aliases, and generic params.
                if (!nm->args.empty()) {
                    ErrorAt(t, nm, cat("prelude type ", nm->name, " takes no type arguments"),
                            nm->written.empty() ? nm->name : nm->written);
                    MakeUnknown(t, nm, nm->name);
                } else if (nm->varmode) {
                    ErrorAt(t, nm, "variable mode (..) requires an ADT type",
                            nm->written.empty() ? nm->name : nm->written);
                    MakeUnknown(t, nm, nm->name);
                } else if (nm->name == "str") {
                    t->kind = TY_SLICE;
                    t->sub = ast.inttypes[IS_U8];
                    t->cq = true;
                } else {
                    auto d = ast.NewDetail<TypeArray>();
                    d->sub = ast.inttypes[IS_U8];
                    d->akind = A_GROW;
                    t->kind = TY_ARRAY;
                    t->arr = d;
                }
            } else if (sp.qualified && !ast.LookupGlobal(nm->name, nm->ns)) {
                ErrorAt(t, nm, cat("unknown type: ", nm->name),
                        nm->written.empty() ? nm->name : nm->written, SuggestTypeFix(nm, nullptr));
                MakeUnknown(t, nm, nm->name);
            } else {
                t->kind = TY_GENERIC;  // Keeps its TypeName detail, varmode included.
            }
        }
        // Alias uses stay TY_UNRESOLVED for the substitution loop below.
    }

    // A declaration's types can name no generic but its own type
    // parameters (Parser::BindGenericNames), and an alias's none: any
    // other name is unknown, which the declaration's validation would only
    // find at the checker's start, ending the analysis there. A generic of
    // a const for expansion is bound by name only in a body.
    function<void(TypeExpr *, const vector<GenericParam> *)> unknownin =
        [&](TypeExpr *t, const vector<GenericParam> *generics) {
            if (!t) return;
            auto each = [&](const vector<TypeExpr *> &ts) {
                for (auto child : ts) unknownin(child, generics);
            };
            switch (t->kind) {
                case TY_GENERIC: {
                    auto nm = t->named;
                    each(nm->args);
                    if (nm->expansionbinding) break;
                    if (generics)
                        for (auto &g : *generics)
                            if (g.name == nm->name) return;
                    ErrorAt(t, nm, cat("unknown type: ", nm->name),
                            nm->written.empty() ? nm->name : nm->written, SuggestTypeFix(nm, generics));
                    MakeUnknown(t, nm, nm->name);
                    break;
                }
                case TY_ARRAY: unknownin(t->arr->sub, generics); break;
                case TY_REF: unknownin(t->ref->sub, generics); break;
                case TY_SLICE: unknownin(t->sub, generics); break;
                case TY_VARIANT: unknownin(t->var->adt, generics); break;
                case TY_STRUCT: {
                    auto &gs = t->struc->st->generics;
                    for (size_t i = 0; i < t->struc->args.size(); i++)
                        if (i >= gs.size() || !gs[i].isconst) unknownin(t->struc->args[i], generics);
                    if (t->struc->st->isanon)
                        for (auto &f : t->struc->st->fields) unknownin(f.type, generics);
                    break;
                }
                case TY_ENUM: {
                    auto &gs = t->enu->en->generics;
                    for (size_t i = 0; i < t->enu->args.size(); i++)
                        if (i >= gs.size() || !gs[i].isconst) unknownin(t->enu->args[i], generics);
                    break;
                }
                case TY_UNRESOLVED: each(t->named->args); break;
                case TY_FN: each(t->fn->args); each(t->fn->rets); break;
                default: break;
            }
        };
    for (auto st : ast.structs)
        if (!st->isanon)
            for (auto &f : st->fields) unknownin(f.type, &st->generics);
    for (auto en : ast.enums)
        for (auto &v : en->variants)
            for (auto &f : v.fields) unknownin(f.type, &en->generics);
    for (auto a : ast.aliases) unknownin(a->type, nullptr);

    // Aliases expand structurally, so a cycle is invalid even when it passes
    // through a reference, array, function signature or generic argument.
    // Check before substitution can turn such a cycle into a recursive
    // TypeExpr graph that later tree walks cannot traverse. Nominal struct
    // and enum declarations are boundaries: their fields may refer back to
    // the declaration legally, and are checked by the layout/lifetime passes.
    unordered_map<SAlias *, int> aliasstate;  // 1 visiting, 2 complete.
    vector<TypeExpr *> targets;
    function<void(TypeExpr *)> checkaliases = [&](TypeExpr *t) {
        auto each = [&](const vector<TypeExpr *> &ts) {
            for (auto child : ts) checkaliases(child);
        };
        switch (t->kind) {
            case TY_UNRESOLVED: {
                auto a = ast.LookupAlias(t->named->name, t->named->ns);
                if (aliasstate[a] == 1) {
                    // The use closing the cycle stands for nothing, which
                    // ends the cycle there.
                    ErrorAt(t, t->named, cat("type alias cycle involving: ", t->named->name));
                    MakeUnknown(t, t->named, t->named->name);
                    break;
                }
                if (aliasstate[a] == 2) break;
                aliasstate[a] = 1;
                checkaliases(a->type);
                aliasstate[a] = 2;
                if (a->type->kind == TY_UNRESOLVED) targets.push_back(a->type);
                break;
            }
            case TY_ARRAY: checkaliases(t->arr->sub); break;
            case TY_REF: checkaliases(t->ref->sub); break;
            case TY_SLICE: checkaliases(t->sub); break;
            case TY_VARIANT: checkaliases(t->var->adt); break;
            case TY_STRUCT:
                each(t->struc->args);
                if (t->struc->st->isanon)
                    for (auto &f : t->struc->st->fields) if (f.type) checkaliases(f.type);
                break;
            case TY_ENUM: each(t->enu->args); break;
            case TY_FN: each(t->fn->args); each(t->fn->rets); break;
            default: break;
        }
    };
    if (start_type == 0) for (auto a : ast.aliases) checkaliases(a->type);

    // Substitute alias uses: the use-site node becomes a copy of the target
    // type (sharing its detail), keeping its own source line for diagnostics.
    // A `..` on the use gets a fresh detail with the flag set instead. Either
    // way the node is marked as an alias use (TypeExpr::aliasuse).
    auto substitute = [&](TypeExpr *t) {
        if (t->kind != TY_UNRESOLVED || t->named->barevariant) return;
        auto use = t->named;
        // The use names the alias, whatever else it says wrongly.
        if (!use->args.empty())
            ErrorAt(t, use, cat("type alias ", use->name, " takes no type arguments"));
        auto firstalias = ast.LookupAlias(use->name, use->ns);
        auto target = firstalias->type;
        assert(target->kind != TY_UNRESOLVED);
        auto cq = t->cq || target->cq;
        auto lq = t->lq || target->lq;
        auto varmode = use->varmode;
        if (varmode && target->kind == TY_ENUM && target->enu->varmode) {
            ErrorAt(t, use, "type is already variable-mode");
            varmode = false;
        } else if (varmode && target->kind != TY_ENUM) {
            // An alias's type names no generic (unknownin): a name in it
            // that names nothing is the struct standing for it, whose `..`
            // is a consequence of the error reported for the name.
            if (!(target->kind == TY_STRUCT && target->struc->st->unknown))
                ErrorAt(t, use, "variable mode (..) requires an ADT type");
            varmode = false;
        }
        if (varmode) {
            auto d = ast.NewDetail<TypeEnum>();
            d->en = target->enu->en;
            d->args = target->enu->args;
            d->varmode = true;
            t->kind = TY_ENUM;
            t->enu = d;
            t->cq = cq;
            t->lq = lq;
        } else {
            auto line = t->line;
            *t = *target;
            t->line = line;
            t->cq = cq;   // `const` on the use or any alias in the chain stays.
            t->lq = lq;   // And so does `linear`.
        }
        t->aliasuse = firstalias;
    };
    // Resolve alias chains in the cycle check's postorder. Each use then
    // reaches its fully resolved target in one step, even for forward names.
    for (auto t : targets) substitute(t);
    for (auto a : ast.aliases) if (a->type->kind == TY_UNRESOLVED) substitute(a->type);
    for (size_t ti = start_type; ti < ast.alltypes.size(); ti++) {
        auto t = ast.alltypes[ti];
        if (t->kind == TY_UNRESOLVED) substitute(t);
    }

    // Variant lookup runs last, when every ADT name is resolved.
    for (size_t ti = start_type; ti < ast.alltypes.size(); ti++) {
        auto t = ast.alltypes[ti];
        if (t->kind != TY_VARIANT) continue;
        auto adt = t->var->adt;
        if (adt->kind == TY_STRUCT && adt->struc->st->unknown) {
            MakeUnknown(t, t->var, cat(adt->struc->st->name, ".", t->var->name));
            continue;
        }
        if (adt->kind != TY_ENUM) continue;  // E.g. a generic param; typecheck decides.
        auto name = t->var->name;
        auto en = adt->enu->en;
        auto found = en->FindVariant(name);
        if (!found) {
            // The variant a broken enum lacks is a consequence of its error.
            if (!en->broken)
                ErrorAt(t, t->var, cat("enum ", en->name, " has no variant named ", name));
            MakeUnknown(t, t->var, cat(en->qname, ".", name));
            continue;
        }
        t->var->variant = found;  // Alias/const copies may share this detail.
    }

    std::stable_sort(errors.begin(), errors.end(), [](const Diagnostic &a, const Diagnostic &b) {
        return tie(a.where.fileidx, a.where.line, a.where.col) <
               tie(b.where.fileidx, b.where.line, b.where.col);
    });
    for (auto &d : errors) ast.Report(std::move(d));
}

}  // namespace goose
