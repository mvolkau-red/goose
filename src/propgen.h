// Goose compiler — contracts as property tests (docs/design/contracts_smt_comptime.md 1.7).
//
// `--contracts-prop` makes a test program out of the contracts of a file: for each function
// with `requires`, `ensures` or loop `invariant` clauses it generates arguments, keeps those
// the `requires` accept, runs the body, and lets the lowered `ensures` and `invariant` checks
// judge the result (in this mode they call `__contract_fail`, which reports the arguments of
// the case, instead of `abort`). The generated text is the file's own followed by the
// harness, so lines in diagnostics are the file's and nothing is imported.
//
// Names and options follow `goose test` of upstream PR 455 (stdlib/testing.goose): a case is
// `prop_<function>`, its attempts are seeded one after the other (`--seed`, `--repeat`), a
// failure prints the seed that replays it (`--replay SEED --filter ID`), and a case's ID is
// `<file>::prop_<function>`. The generator is the same text a `prop_` case there would call
// with `testing::seed(ctx)`.
//
// Generated: integers of every width (edge values, small values, any bits), bools, floats,
// and arrays of them (growable, fixed size), by value, `&` or as a slice argument. Not
// generated, and listed as skipped: generic functions, functions in a namespace, structs,
// enums, optionals, `own` types.
#pragma once

namespace goose {

struct PropOptions {
    uint64_t seed = 1;     // The first attempt's seed; attempt k uses seed + k.
    int repeat = 10;       // Attempts per function.
    int cases = 100;       // Cases per attempt.
    bool replay = false;   // One attempt, with exactly `seed`.
    vector<string> filters;
};

struct PropHarness {
    string text;           // What is appended to the file.
    string stem;
    vector<string> tested, skipped;

    // Renames the user's `main` to `__user_main` in `text` and appends this harness.
    string SpliceMain(Ast &tmp, string text_copy) const {
        if (auto mf = tmp.MainFunction(); mf && mf->line.fileidx == 0 && mf->line.line > 0) {
            size_t lpos = 0;
            for (int ln = 1; ln < mf->line.line && lpos < text_copy.size(); ln++) {
                auto nl = text_copy.find('\n', lpos);
                lpos = nl == string::npos ? text_copy.size() : nl + 1;
            }
            auto col_off = mf->line.col > 1 ? (size_t)(mf->line.col - 1) : 0;
            auto start = min(lpos + col_off, text_copy.size());
            auto at = text_copy.find("main", start);
            if (at == string::npos) at = text_copy.find("main", lpos);
            if (at != string::npos) text_copy.replace(at, 4, "__user_main");
        } else if (auto at = text_copy.find("fn main("); at != string::npos) {
            text_copy.replace(at, 8, "fn __user_main(");
        }
        return text_copy + text;
    }

    enum ShrinkKind { SK_NONE, SK_INT, SK_ARR };

    // The statements that declare variable `name` of type t with a generated value, or "" and
    // a reason when the type is not generated.
    string Declare(const string &name, TypeExpr *t, bool byref, string &why, set<string> &gens,
                   string &arg, ShrinkKind &sk) {
        arg = name;
        sk = SK_NONE;
        if (t->lq) { why = "linear"; return ""; }
        if (t->kind == TY_REF && !t->ref->optional && t->ref->lenstorage < 0 && t->ref->poolname.empty() &&
            t->ref->sub->kind != TY_REF)
            return Declare(name, t->ref->sub, true, why, gens, arg, sk);
        // The generator call for a scalar type (and the name of its type, ignoring const where asked).
        auto elem = [&](TypeExpr *e, bool constok = false) -> string {
            if ((e->cq && !constok) || e->lq) return "";
            if (e->kind == TY_INT && e->intstorage != IS_VARINT && !e->ix) {
                gens.insert(IntStorageName(e->intstorage));
                return cat("__gen_", IntStorageName(e->intstorage), "()");
            }
            if (e->kind == TY_FLT) {
                gens.insert(FltStorageName(e->fltstorage));
                return cat("__gen_", FltStorageName(e->fltstorage), "()");
            }
            if (e->kind == TY_BOOL) { gens.insert("bool"); return "__gen_bool()"; }
            return "";
        };
        string ty;
        t->Dump(ty);
        if (auto g = elem(t); !g.empty()) {
            if (t->kind == TY_INT) sk = SK_INT;
            return cat("var ", name, ": ", ty, " = ", g, ";\n");
        }
        if (t->kind == TY_SLICE) {
            // A growable array made here, passed where the slice goes.
            auto e = t->sub;
            auto g = elem(e, true);
            if (g.empty()) { why = "slice of a type that is not generated"; return ""; }
            string et;
            if (e->kind == TY_INT) et = IntStorageName(e->intstorage);
            else if (e->kind == TY_FLT) et = FltStorageName(e->fltstorage);
            else et = "bool";
            sk = SK_ARR;
            return cat("var ", name, ": ", et, "[>..] = [];\nfor __i in (__next() % 8) as i64 { ", name, ".push(", g, "); }\n");
        }
        if (t->kind == TY_ARRAY) {
            auto g = elem(t->arr->sub);
            if (g.empty()) { why = "array of a type that is not generated"; return ""; }
            switch (t->arr->akind) {
                case A_GROW:
                    if (!byref) arg = cat("copy(", name, ")");   // a by-value array is not copied implicitly (4.1)
                    return cat("var ", name, ": ", ty, " = [];\nfor __i in (__next() % 8) as i64 { ", name, ".push(", g, "); }\n");
                case A_GROWSHRINK:
                    if (!byref) arg = cat("copy(", name, ")");
                    sk = SK_ARR;
                    return cat("var ", name, ": ", ty, " = [];\nfor __i in (__next() % 8) as i64 { ", name, ".push(", g, "); }\n");
                case A_FIXED:
                    return cat("var ", name, ": ", ty, " = default<", ty, ">();\nfor __i in ", name, ".len { ", name,
                               "[__i] = ", g, "; }\n");
                default: why = "array of this kind"; return "";
            }
        }
        why = "its type";
        return "";
    }

    static string Edges(IntStorage s) {
        auto bits = IntBits(s);
        string max;
        if (IsUnsigned(s)) {
            max = bits == 64 ? "18446744073709551615" : to_string((1ull << bits) - 1);
            return cat("[0, 1, 2, 3, ", max, ", ", max, " - 1, ", to_string(1ull << (bits - 1)), ", ",
                       to_string((1ull << (bits - 1)) - 1), "]");
        }
        max = to_string((1ull << (bits - 1)) - 1);
        return cat("[0, 1, -1, 2, ", max, ", -", max, " - 1, ", max, " - 1, -", max, "]");
    }

    PropHarness(Ast &tmp, const string &filename, const PropOptions &o) {
        stem = PathStem(filename);
        set<string> gens;
        string cases;
        function<bool(Node *)> has_inv = [&](Node *n) -> bool {
            if (!n) return false;
            if (auto i = Is<IfExpr>(n); i && i->contract == 3) return true;
            auto found = false;
            n->Children([&](Node *c) { found = found || has_inv(c); });
            return found;
        };
        for (auto sf : tmp.functions) {
            if (sf->isnested || sf->isextern || sf->line.fileidx != 0 || !sf->body) continue;
            if (sf->requires_.empty() && sf->ensures_.empty() && !has_inv(sf->body)) continue;
            auto id = cat(stem, ".goose::prop_", sf->name);
            if (!o.filters.empty()) {
                auto hit = false;
                for (auto &f : o.filters) hit = hit || id.find(f) != string::npos;
                if (!hit) continue;
            }
            auto skip = [&](const string &why) { skipped.push_back(cat(sf->name, ": ", why)); };
            if (!sf->ns.empty()) { skip("in a namespace"); continue; }
            if (sf->IsGeneric()) { skip("generic"); continue; }
            if (sf->isthread || sf->isexport) { skip("thread_fn or export"); continue; }
            string decls, call, show, why, save_best, restore_best, shrink_steps;
            struct PInfo { string name; ShrinkKind sk; };
            vector<PInfo> pinfos;
            bool can_shrink = true;
            for (auto &p : sf->params) {
                string arg;
                ShrinkKind sk = SK_NONE;
                auto d = Declare(string(p.name), p.type, false, why, gens, arg, sk);
                if (d.empty()) { skip(cat("parameter ", p.name, ": ", why)); break; }
                decls += d;
                pinfos.push_back({ string(p.name), sk });
                Append(call, call.empty() ? "" : ", ", arg);
                Append(show, "format(__case, \"", show.empty() ? "" : ", ", p.name, " = \", ", p.name, ");\n");
                auto pt = p.type && p.type->kind == TY_REF ? p.type->ref->sub : p.type;
                if (pt && pt->kind == TY_ARRAY && pt->arr->akind == A_GROW) {
                    // Grow-only arrays (`T[..]`) cannot be reassigned; skip shrinking for this fn.
                    can_shrink = false;
                } else if (sk == SK_ARR) {
                    Append(save_best, "var __best_", p.name, " = copy(", p.name, ");\n");
                    Append(restore_best, p.name, " = copy(__best_", p.name, ");\n");
                } else {
                    Append(save_best, "var __best_", p.name, " = ", p.name, ";\n");
                    Append(restore_best, p.name, " = __best_", p.name, ";\n");
                }
            }
            if (!why.empty()) continue;
            string req;
            for (auto s : sf->requires_src) Append(req, req.empty() ? "" : " && ", "(", s, ")");
            auto reqexpr = req.empty() ? string("true") : req;
            if (can_shrink) {
                for (auto &pi : pinfos) {
                    if (pi.sk == SK_INT) {
                        Append(shrink_steps,
                               "if __best_", pi.name, " != 0 {\n",
                               "    var __tried = false;\n",
                               "    for __pass in 3 {\n",
                               "        if __tried { break; }\n",
                               "        let __cand = if __pass == 0 { 0 } else if __pass == 1 { __best_", pi.name,
                               " / 2 } else if __best_", pi.name, " > 0 { __best_", pi.name, " - 1 } else { __best_", pi.name, " + 1 };\n",
                               "        if __cand != __best_", pi.name, " {\n",
                               "            ", restore_best,
                               "            ", pi.name, " = __cand;\n",
                               "            if (", reqexpr, ") {\n",
                               "                __failed = false;\n",
                               "                ", sf->name, "(", call, ");\n",
                               "                if __failed {\n",
                               "                    __best_", pi.name, " = __cand;\n",
                               "                    __best_msg = copy(__message);\n",
                               "                    __shrunk += 1; __progress = true; __tried = true;\n",
                               "                }\n",
                               "            }\n",
                               "        }\n",
                               "    }\n",
                               "}\n");
                    } else if (pi.sk == SK_ARR) {
                        Append(shrink_steps,
                               "if __best_", pi.name, ".len > 0 {\n",
                               "    var __tried = false;\n",
                               "    for __pass in 2 {\n",
                               "        if __tried { break; }\n",
                               "        let __nlen = if __pass == 0 { __best_", pi.name, ".len / 2 } else { __best_", pi.name, ".len - 1 };\n",
                               "        if __nlen < __best_", pi.name, ".len {\n",
                               "            ", restore_best,
                               "            ", pi.name, ".resize(__nlen);\n",
                               "            if (", reqexpr, ") {\n",
                               "                __failed = false;\n",
                               "                ", sf->name, "(", call, ");\n",
                               "                if __failed {\n",
                               "                    __best_", pi.name, ".resize(__nlen);\n",
                               "                    __best_msg = copy(__message);\n",
                               "                    __shrunk += 1; __progress = true; __tried = true;\n",
                               "                }\n",
                               "            }\n",
                               "        }\n",
                               "    }\n",
                               "}\n");
                    }
                }
            }
            tested.push_back(string(sf->name));
            if (shrink_steps.empty()) {
                Append(cases, "fn prop_", sf->name, "(seed: u64) -> bool {\n",
                       "    __seed(seed, \"", sf->name, "\");\n",
                       "    var accepted = 0;\n",
                       "    for __c in ", o.cases, " {\n",
                       "        __case.clear();\n", Indent(decls), Indent(show),
                       "        if !(", reqexpr, ") { continue; }\n",
                       "        accepted += 1;\n",
                       "        ", sf->name, "(", call, ");\n",
                       "        if __failed { return false; }\n",
                       "    }\n    __accepted += accepted;\n    return true;\n}\n");
            } else {
                Append(cases, "fn prop_", sf->name, "(seed: u64) -> bool {\n",
                       "    __seed(seed, \"", sf->name, "\");\n",
                       "    var accepted = 0;\n",
                       "    for __c in ", o.cases, " {\n",
                       "        __case.clear();\n", Indent(decls), Indent(save_best), Indent(show),
                       "        if !(", reqexpr, ") { continue; }\n",
                       "        accepted += 1;\n",
                       "        ", sf->name, "(", call, ");\n",
                       "        if __failed {\n",
                       "            var __best_msg = copy(__message);\n",
                       "            var __shrunk = 0;\n",
                       "            var __progress = true;\n",
                       "            while __progress && __shrunk < 96 {\n",
                       "                __progress = false;\n",
                       Indent(Indent(shrink_steps)),
                       "            }\n",
                       "            ", restore_best,
                       "            __case.clear();\n", Indent(show),
                       "            if __shrunk > 0 { format(__case, \" [shrunk in \", __shrunk, \" steps]\"); }\n",
                       "            __message = copy(__best_msg);\n",
                       "            __failed = true;\n",
                       "            return false;\n",
                       "        }\n",
                       "    }\n    __accepted += accepted;\n    return true;\n}\n");
            }
        }
        text = Prelude(gens);
        text += cases;
        text += "fn main() {\n    var bad = 0;\n";
        auto reps = o.replay ? 1 : (o.repeat > 0 ? o.repeat : 1);
        for (auto &f : tested) {
            auto id = cat(stem, ".goose::prop_", f);
            Append(text, "    __accepted = 0; __failed = false; __cases = 0;\n",
                   "    for __k in ", reps, " {\n",
                   "        let s: u64 = ", o.seed, " + __k as! u64;\n",
                   "        __cases += ", o.cases, ";\n",
                   "        if !prop_", f, "(s) {\n",
                   "            print(\"FAIL ", id, " seed=\", s, \": \", __message, \" with (\", __case, \")\\n  replay: --replay \", s, \" --filter ", f, "\");\n",
                   "            bad += 1;\n            break;\n        }\n    }\n",
                   "    if !__failed { print(\"ok   ", id, ": \", __cases, \" cases, \", __accepted, \" met requires, seeds ", o.seed,
                   " to ", o.seed + reps - 1, "\"); }\n");
        }
        for (auto &s : skipped) Append(text, "    print(\"skip ", stem, ".goose: ", s, "\");\n");
        Append(text, "    if bad != 0 { exit(1); }\n}\n");
    }

    static string Indent(const string &s) {
        string r = "        ";
        for (size_t i = 0; i < s.size(); i++) {
            r += s[i];
            if (s[i] == '\n' && i + 1 < s.size()) r += "        ";
        }
        return r;
    }

    static string Prelude(const set<string> &gens) {
        string t = R"(
// ---- the contract property harness (src/propgen.h)
var __s: u64 = 1;
var __case: u8[>..] = [];
var __message: u8[>..] = [];
var __failed = false;
var __accepted: i64 = 0;
var __cases: i64 = 0;
fn __next() -> u64 {
    __s ^= __s << 13;
    __s ^= __s >> 7;
    __s ^= __s << 17;
    return __s;
}
fn __seed(seed: u64, name: const u8[:]) {
    var h: u64 = 14695981039346656037;
    for c in name { h = (h ^ c) * 1099511628211; }
    __s = (seed + 1) * 11400714819323198485 ^ h;
    if __s == 0 { __s = 1; }
}
fn __contract_fail(msg: const u8[:]) {
    if !__failed {
        __failed = true;
        __message.clear();
        format(__message, msg);
    }
}
fn __gen_bool() -> bool { return __next() % 2 == 0; }
)";
        for (auto &g : gens) {
            if (g == "bool") continue;
            if (g == "f32" || g == "f64") {
                t += cat("fn __gen_", g, "() -> ", g, " {\n    let k = __next() % 8;\n",
                         "    if k < 2 { let e: ", g, "[6] = [0.0, 1.0, -1.0, 0.5, 1000000.0, -0.25]; return e[__next() % 6]; }\n",
                         "    return (((__next() % 2001) as f64 - 1000.0) / 8.0)", g == "f32" ? " as f32" : "", ";\n}\n");
                continue;
            }
            auto s = IS_I8;
            for (auto k : { IS_I8, IS_I16, IS_I32, IS_I64, IS_U8, IS_U16, IS_U32, IS_U64 })
                if (g == IntStorageName(k)) s = k;
            auto uns = IsUnsigned(s);
            t += cat("fn __gen_", g, "() -> ", g, " {\n    let k = __next() % 8;\n",
                     "    if k < 2 { let e: ", g, "[8] = ", Edges(s), "; return e[__next() % 8]; }\n",
                     "    if k < 5 { return ", uns ? (g == "u64" ? string("__next() % 33") : cat("(__next() % 33) as! ", g))
                         : (g == "i64" ? string("(__next() % 33) as! i64 - 16") : cat("((__next() % 33) as! i64 - 16) as! ", g)),
                     "; }\n    return ", g == "u64" ? "__next()" : cat("__next() as! ", g), ";\n}\n");
        }
        return t;
    }
};

}  // namespace goose
