// Goose compiler — Stage 36A Frontier Cold Comptime Slimming.
// 1. Cached comment & whitespace stripping for runtime headers.
// 2. Pre-filtered TinyCC JIT `runtime.h` (drops dead SIMD/U128/debug/thread blocks,
//    handling backslash line continuations accurately).
// 3. `cg.usedexterns`-gated `runtime_ext.h` filter with multi-block symbol index
//    and transitive closure passed directly into `CodeGen` (zero implicit-`int` risk).
#pragma once

namespace goose {

inline string StripCCommentsAndBlankLines(string_view s) {
    string out;
    out.reserve(s.size());
    size_t i = 0, n = s.size();
    bool line_has_code = false;
    bool line_is_pp = false;
    bool at_line_start = true;
    bool prev_ended_bs = false;
    while (i < n) {
        char c = s[i];
        if (at_line_start && (c == ' ' || c == '\t')) {
            i++;
            continue;
        }
        if (at_line_start && c == '#') line_is_pp = true;
        if (c == '"' || c == '\'') {
            at_line_start = false;
            line_has_code = true;
            char q = c;
            out.push_back(s[i++]);
            while (i < n && s[i] != q) {
                if (s[i] == '\\' && i + 1 < n) out.push_back(s[i++]);
                out.push_back(s[i++]);
            }
            if (i < n) out.push_back(s[i++]);
        } else if (c == '/' && i + 1 < n && s[i + 1] == '/') {
            while (i < n && s[i] != '\n') i++;
        } else if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            bool saw_nl = false;
            i += 2;
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) {
                if (s[i] == '\n') saw_nl = true;
                i++;
            }
            i = (i + 1 < n) ? i + 2 : n;
            if (saw_nl && (line_has_code || line_is_pp)) {
                while (!out.empty() && out.back() == ' ') out.pop_back();
                out.push_back('\n');
                at_line_start = true;
                line_has_code = false;
                line_is_pp = false;
                prev_ended_bs = false;
            } else if (!at_line_start && (out.empty() || out.back() != ' ')) {
                out.push_back(' ');
            }
        } else if (c == '\r') {
            i++;
        } else if (c == '\n') {
            i++;
            if (line_has_code || line_is_pp) {
                while (!out.empty() && out.back() == ' ') out.pop_back();
                prev_ended_bs = !out.empty() && out.back() == '\\';
                out.push_back('\n');
            } else if (prev_ended_bs) {
                // Keep empty continuation terminator line intact so next code line isn't spliced.
                out.push_back('\n');
                prev_ended_bs = false;
            }
            at_line_start = true;
            line_has_code = false;
            line_is_pp = false;
        } else {
            at_line_start = false;
            line_has_code = true;
            out.push_back(s[i++]);
        }
    }
    if (!out.empty() && out.back() != '\n') out.push_back('\n');
    return out;
}

// Pre-evaluates known-false top-level `#if` guards in `runtime.h` for TinyCC JIT
// (`__TINYC__` is always defined, `GS_SIMD == 0`, `GS_VEC == 0`, `GS_HAVE_U128 == 0`,
// `GS_DEBUG == debug`, `GS_NEED_THREADS == need_threads`) so TinyCC never even lexes
// dead blocks. Unrecognized `#if` directives and backslash continuations are handled accurately.
inline string SlimRuntimeForJit(string_view raw_runtime_h, bool need_threads, bool debug) {
    string stripped = StripCCommentsAndBlankLines(raw_runtime_h);
    string out;
    out.reserve(stripped.size() / 2);

    // State per nested `#if`: 0 = unknown/keep-all, 1 = active branch (keep), 2 = dead branch (drop),
    // 3 = already took a true branch (drop remaining #elif/#else).
    vector<int> stack;
    auto is_live = [&]() -> bool {
        for (int st : stack) if (st == 2 || st == 3) return false;
        return true;
    };
    auto eval_known_cond = [&](string_view dir) -> int {
        while (!dir.empty() && (dir.back() == ' ' || dir.back() == '\t')) dir.remove_suffix(1);
        if (dir == "#if GS_SIMD >= 1" || dir == "#if GS_VEC" || dir == "#if GS_HAVE_U128") return 0;
        if (dir == "#if GS_DEBUG") return debug ? 1 : 0;
        if (dir == "#if GS_NEED_THREADS && !defined(__wasi__) && !defined(__wasm__)")
            return need_threads ? 1 : 0;
        return -1;
    };

    bool in_cont = false;
    size_t pos = 0;
    while (pos < stripped.size()) {
        auto nl = stripped.find('\n', pos);
        size_t end = nl == string_view::npos ? stripped.size() : nl + 1;
        string_view line = string_view(stripped).substr(pos, (nl == string_view::npos ? stripped.size() : nl) - pos);
        bool cont = !line.empty() && line.back() == '\\';
        if (!in_cont && !line.empty() && line[0] == '#') {
            if (line.rfind("#if", 0) == 0) {
                int ev = (!cont && is_live()) ? eval_known_cond(line) : -1;
                if (ev == 1) { stack.push_back(1); pos = end; in_cont = cont; continue; }
                if (ev == 0) { stack.push_back(2); pos = end; in_cont = cont; continue; }
                stack.push_back(0);
                if (is_live()) out.append(stripped.data() + pos, end - pos);
                pos = end;
                in_cont = cont;
                continue;
            }
            if (line.rfind("#elif", 0) == 0 && !stack.empty()) {
                int top = stack.back();
                if (top != 0) {
                    if (top == 1 || top == 3) { stack.back() = 3; pos = end; in_cont = cont; continue; }
                    // top == 2: cannot statically evaluate arbitrary #elif, emit as #if!
                    stack.back() = 0;
                    if (is_live()) {
                        out.append("#if");
                        out.append(line.data() + 5, line.size() - 5);
                        out.push_back('\n');
                    }
                    pos = end;
                    in_cont = cont;
                    continue;
                }
            }
            if (line.rfind("#else", 0) == 0 && !stack.empty()) {
                int top = stack.back();
                if (top != 0) {
                    stack.back() = (top == 2) ? 1 : 3;
                    pos = end;
                    in_cont = cont;
                    continue;
                }
            }
            if (line.rfind("#endif", 0) == 0 && !stack.empty()) {
                int top = stack.back();
                stack.pop_back();
                if (top != 0) { pos = end; in_cont = cont; continue; }
            }
        }
        if (is_live()) out.append(stripped.data() + pos, end - pos);
        pos = end;
        in_cont = cont;
    }
    return out;
}

// Pre-parsed, dependency-closed chunks of `runtime_ext.h` for O(usedexterns) filtering.
// Uses multi-block symbol mapping (`sym_to_blocks`) + BFS transitive closure over intra-file
// `gs_*` references so no helper definition is ever overwritten or dropped.
struct RuntimeExtIndex {
    struct Block {
        string text;
        vector<string> syms;   // `gs_*` symbols defined/declared/called in this block
    };
    vector<Block> blocks;
    unordered_map<string, vector<size_t>> sym_to_blocks;

    static void CollectGsSyms(string_view chunk, vector<string> &out) {
        size_t i = 0, n = chunk.size();
        while (i + 3 < n) {
            if (chunk[i] == 'g' && chunk[i + 1] == 's' && chunk[i + 2] == '_' &&
                (i == 0 || !(isalnum((unsigned char)chunk[i - 1]) || chunk[i - 1] == '_'))) {
                size_t st = i;
                while (i < n && (isalnum((unsigned char)chunk[i]) || chunk[i] == '_')) i++;
                size_t j = i;
                while (j < n && (chunk[j] == ' ' || chunk[j] == '\t')) j++;
                if (j < n && chunk[j] == '(')
                    out.emplace_back(chunk.substr(st, i - st));
            } else {
                i++;
            }
        }
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
    }

    explicit RuntimeExtIndex(string_view raw_ext) {
        string stripped = StripCCommentsAndBlankLines(raw_ext);
        struct RawUnit { string text; vector<string> syms; };
        vector<RawUnit> units;
        int pp_depth = 0, brace_depth = 0;
        string cur;
        size_t pos = 0;
        auto flush_unit = [&]() {
            if (cur.empty()) return;
            RawUnit u;
            u.text = std::move(cur);
            cur.clear();
            CollectGsSyms(u.text, u.syms);
            units.push_back(std::move(u));
        };
        while (pos < stripped.size()) {
            auto nl = stripped.find('\n', pos);
            size_t end = nl == string_view::npos ? stripped.size() : nl + 1;
            string_view line = string_view(stripped).substr(pos, (nl == string_view::npos ? stripped.size() : nl) - pos);
            bool is_pp = !line.empty() && line[0] == '#';
            if (is_pp && brace_depth == 0) {
                if (line.rfind("#if", 0) == 0) {
                    if (pp_depth == 0 && !cur.empty()) flush_unit();
                    pp_depth++;
                } else if (line.rfind("#endif", 0) == 0 && pp_depth > 0) {
                    cur.append(stripped.data() + pos, end - pos);
                    pp_depth--;
                    if (pp_depth == 0) flush_unit();
                    pos = end;
                    continue;
                }
            }
            cur.append(stripped.data() + pos, end - pos);
            if (!is_pp) {
                bool in_str = false;
                char q = 0;
                for (size_t k = 0; k < line.size(); k++) {
                    char ch = line[k];
                    if (in_str) {
                        if (ch == '\\' && k + 1 < line.size()) { k++; continue; }
                        if (ch == q) in_str = false;
                    } else if (ch == '"' || ch == '\'') {
                        in_str = true; q = ch;
                    } else if (ch == '{') brace_depth++;
                    else if (ch == '}' && brace_depth > 0) brace_depth--;
                }
                if (pp_depth == 0 && brace_depth == 0 && !line.empty() &&
                    (line.back() == ';' || line.back() == '}' ||
                     (line.rfind("GS_LIBM ", 0) == 0 && line.back() == ')'))) {
                    flush_unit();
                }
            }
            pos = end;
        }
        flush_unit();

        auto is_libm = [](const RawUnit &u) { return u.text.find("GS_LIBM") != string::npos; };
        auto is_mul_add = [](const RawUnit &u) {
            return u.text.find("gs_mul_add") != string::npos || u.text.find("GS_MUL_ADD") != string::npos;
        };
        auto is_tierb = [](const RawUnit &u) {
            return u.text.find("GS_SIMD_") != string::npos || u.text.find("GS_HAS_X86_TIERB") != string::npos ||
                   u.text.find("gs_v16_") != string::npos || u.text.find("gs_v32_") != string::npos ||
                   u.text.find("gs_clmul64") != string::npos || u.text.find("gs_pext_u64") != string::npos ||
                   u.text.find("gs_pdep_u64") != string::npos || u.text.find("gs_sfence") != string::npos;
        };
        auto is_match16 = [](const RawUnit &u) {
            return u.text.find("gs_match_byte16") != string::npos ||
                   u.text.find("gs_match_high_bit16") != string::npos ||
                   u.text.find("gs_jit_match_") != string::npos;
        };
        auto is_ffi = [](const RawUnit &u) {
            return u.text.find("gs_bld_append") != string::npos ||
                   u.text.find("gs_ffi_cstr") != string::npos ||
                   u.text.find("gs_ffi_bytes") != string::npos;
        };
        auto is_mulhi = [](const RawUnit &u) {
            return u.text.find("gs_mul_hi") != string::npos || u.text.find("gs_mul_wide") != string::npos ||
                   u.text.find("gs_rt_mul_hi") != string::npos || u.text.find("gs_rt_mul_wide") != string::npos ||
                   u.text.find("gs_rt_add_carry") != string::npos || u.text.find("gs_rt_sub_borrow") != string::npos ||
                   u.text.find("GS_ADDC_") != string::npos || u.text.find("gs_add_carry") != string::npos ||
                   u.text.find("gs_sub_borrow") != string::npos;
        };
        auto is_bswap = [](const RawUnit &u) { return u.text.find("gs_byte_swap") != string::npos; };
        auto is_sqrt = [](const RawUnit &u) {
            return u.text.find("GS_SQRT_NO_ERRNO") != string::npos || u.text.find("gs_sqrt") != string::npos;
        };

        auto cluster_of = [&](const RawUnit &u) -> int {
            if (u.text.rfind("#ifdef GS_RUNTIME_OBJECT", 0) == 0 ||
                u.text.rfind("#if defined(GS_RUNTIME_OBJECT)", 0) == 0) return -2;
            if (is_ffi(u)) return 1;
            if (is_sqrt(u)) return 2;
            if (is_mul_add(u)) return 3;
            if (is_libm(u)) return 4;
            if (is_mulhi(u)) return 5;
            if (is_match16(u)) return 6;
            if (is_bswap(u)) return 8;
            if (is_tierb(u)) return 9;
            return 0;
        };

        unordered_map<int, size_t> cluster_idx;
        for (auto &u : units) {
            int cl = cluster_of(u);
            if (cl == -2) continue;
            if (cl > 0) {
                auto it = cluster_idx.find(cl);
                if (it == cluster_idx.end()) {
                    cluster_idx[cl] = blocks.size();
                    blocks.push_back({ u.text, u.syms });
                } else {
                    auto &b = blocks[it->second];
                    b.text += u.text;
                    b.syms.insert(b.syms.end(), u.syms.begin(), u.syms.end());
                }
            } else {
                blocks.push_back({ u.text, u.syms });
            }
        }
        for (size_t bi = 0; bi < blocks.size(); bi++) {
            auto &b = blocks[bi];
            std::sort(b.syms.begin(), b.syms.end());
            b.syms.erase(std::unique(b.syms.begin(), b.syms.end()), b.syms.end());
            for (auto &sym : b.syms) sym_to_blocks[sym].push_back(bi);
        }
    }

    string Filter(const vector<FnSpec *> &usedexterns, bool cttick) const {
        vector<bool> keep(blocks.size(), false);
        vector<size_t> queue;
        auto mark = [&](string_view cname) {
            auto it = sym_to_blocks.find(string(cname));
            if (it == sym_to_blocks.end()) return;
            for (size_t bi : it->second) {
                if (!keep[bi]) {
                    keep[bi] = true;
                    queue.push_back(bi);
                }
            }
        };
        for (auto sp : usedexterns) {
            if (sp && sp->sf && sp->sf->dylib.empty()) mark(sp->sf->cname);
        }
        if (cttick) {
            mark("gs_ct_emit");
            mark("gs_ct_check");
            mark("gs_ct_depth_fail");
            mark("gs_ct_decls");
            mark("gs_ct_table");
            mark("gs_ct_progress");
            mark("gs_ct_fail");
        }
        // Transitive closure over intra-file `gs_*` helper references.
        for (size_t qi = 0; qi < queue.size(); qi++) {
            for (auto &sym : blocks[queue[qi]].syms) mark(sym);
        }
        string out;
        for (size_t bi = 0; bi < blocks.size(); bi++)
            if (keep[bi]) out += blocks[bi].text;
        return out;
    }
};

inline string FilterRuntimeExtForExterns(string_view raw_ext, const vector<FnSpec *> &usedexterns,
                                         bool cttick) {
    static const RuntimeExtIndex idx(raw_ext);
    return idx.Filter(usedexterns, cttick);
}

}  // namespace goose
