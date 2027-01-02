// Concrete type graphs that will no longer change during typechecking.
#pragma once

namespace goose {

// The checker owns this for one compilation. Construction/qualification of
// fresh nodes precedes queries. The later mutations of published types are
// pending-array inference, size evaluation, pool resolution and instance
// completion; all are excluded here. This walk never instantiates a type.
struct StableTypeGraph {
    unordered_set<TypeExpr *> known;

    bool Ready(TypeExpr *t) {
        if (!t) return false;
        if (known.count(t)) return true;
        small_vector<TypeExpr *, 16> seen;
        if (!Visit(t, seen)) return false;
        // Once the whole reachable subgraph succeeded, every type visited on
        // the way is ready too.
        for (auto s : seen) known.insert(s);
        return true;
    }

private:
    bool Visit(TypeExpr *t, small_vector<TypeExpr *, 16> &seen) {
        if (!t) return false;
        if (known.count(t) || find(seen.begin(), seen.end(), t) != seen.end()) return true;
        seen.push_back(t);
        auto all = [&](const vector<TypeExpr *> &ts) {
            for (auto x : ts) if (x && !Visit(x, seen)) return false;
            return true;
        };
        switch (t->kind) {
            case TY_INT: case TY_FLT: case TY_BOOL: case TY_VOID: case TY_CONSTVAL: return true;
            case TY_SLICE: return Visit(t->sub, seen);
            case TY_REF:
                return (t->ref->poolname.empty() || t->ref->pool) && Visit(t->ref->sub, seen);
            case TY_ARRAY:
                if (t->arr->akind == A_GROW && t->arr->sub->kind == TY_VOID) return false;
                if (t->arr->akind == A_FIXED && t->arr->size < 0) return false;
                if (t->arr->sizeexpr && t->arr->size < 0) return false;
                return Visit(t->arr->sub, seen);
            case TY_STRUCT: {
                auto i = t->struc->inst;
                return i && i->validated && !i->pending && all(t->struc->args) && all(i->ftypes);
            }
            case TY_ENUM: {
                auto i = t->enu->inst;
                if (!i || !i->validated || i->pending || !all(t->enu->args)) return false;
                for (auto &fs : i->vftypes) if (!all(fs)) return false;
                return true;
            }
            case TY_VARIANT: return t->var->variant && Visit(t->var->adt, seen);
            default: return false;   // Unresolved, generic and function placeholders.
        }
    }
};

// Exact Goose packed layout queries shared by TypeCheck (`sizeof`/`alignof`/`offsetof`),
// Stage 1 `decl_layouts`, and diagnostics (matches CodeGen's `#pragma pack(1)` + `pad` ABI).
inline int64_t IntBytes(IntStorage s) {
    switch (s) {
        case IS_I8: case IS_U8:   return 1;
        case IS_I16: case IS_U16: return 2;
        case IS_I32: case IS_U32: return 4;
        default:                  return 8;
    }
}

inline int64_t PadAlignOf(const TypeExpr *t, int ptr_bytes = 8) {
    if (!t) return 1;
    switch (t->kind) {
        case TY_INT:   return t->intstorage == IS_VARINT ? 1 : IntBytes(t->intstorage);
        case TY_FLT:   return t->fltstorage == FS_F32 ? 4 : 8;
        case TY_REF:   return t->ref->lenstorage >= 0
                            ? (t->ref->lenstorage == IS_VARINT ? 1 : IntBytes((IntStorage)t->ref->lenstorage))
                            : ptr_bytes;
        case TY_SLICE: return 8;
        default:       return 1;
    }
}

inline int64_t ParseStructAlign(const vector<Note> &notes, bool *has_align = nullptr, bool *valid_out = nullptr) {
    if (has_align) *has_align = false;
    if (valid_out) *valid_out = true;
    int64_t found = 1;
    bool seen = false;
    for (auto &n : notes) {
        if (n.name != "align") continue;
        if (has_align) *has_align = true;
        if (seen) {
            if (valid_out) *valid_out = false;
            return 1;
        }
        seen = true;
        string_view s = n.args;
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
        int64_t v = 0;
        bool ok = !s.empty();
        for (char c : s) {
            if (c < '0' || c > '9' || v > 4096) { ok = false; break; }
            v = v * 10 + (c - '0');
        }
        if (!ok || v < 1 || v > 4096 || (v & (v - 1)) != 0) {
            if (valid_out) *valid_out = false;
            return 1;
        }
        found = v;
    }
    return found;
}

inline int64_t ExplicitTypeAlign(const TypeExpr *t, unordered_set<const void *> &seen);

inline int64_t ExplicitStructAlign(const StructInst *inst, unordered_set<const void *> &seen) {
    if (!inst || inst->st->isroot || inst->st->issoa || !seen.insert(inst).second) return 1;
    int64_t a = ParseStructAlign(inst->st->notes);
    for (size_t i = 0; i < inst->st->fields.size() && i < inst->ftypes.size(); i++) {
        if (inst->st->fields[i].ispad) continue;
        auto fa = ExplicitTypeAlign(inst->ftypes[i], seen);
        if (fa > a) a = fa;
    }
    return a;
}

inline int64_t ExplicitStructAlign(const StructInst *inst) {
    unordered_set<const void *> seen;
    return ExplicitStructAlign(inst, seen);
}

inline int64_t ExplicitTypeAlign(const TypeExpr *t, unordered_set<const void *> &seen) {
    if (!t) return 1;
    switch (t->kind) {
        case TY_ARRAY:
            return t->arr->akind == A_FIXED ? ExplicitTypeAlign(t->arr->sub, seen) : 1;
        case TY_STRUCT:
            return ExplicitStructAlign(t->struc->inst, seen);
        default: return 1;
    }
}

inline int64_t ExplicitTypeAlign(const TypeExpr *t) {
    unordered_set<const void *> seen;
    return ExplicitTypeAlign(t, seen);
}

inline bool ContainsExplicitAlign(const TypeExpr *t, unordered_set<const void *> &seen) {
    if (!t) return false;
    switch (t->kind) {
        case TY_ARRAY:
            return ContainsExplicitAlign(t->arr->sub, seen);
        case TY_STRUCT: {
            auto inst = t->struc->inst;
            if (!inst || inst->st->isroot || !seen.insert(inst).second) return false;
            if (!inst->st->issoa && ParseStructAlign(inst->st->notes) > 1) return true;
            for (size_t i = 0; i < inst->st->fields.size() && i < inst->ftypes.size(); i++) {
                if (!inst->st->fields[i].ispad && ContainsExplicitAlign(inst->ftypes[i], seen))
                    return true;
            }
            return false;
        }
        case TY_ENUM: {
            auto inst = t->enu->inst;
            if (!inst || !seen.insert(inst).second) return false;
            for (size_t vi = 0; vi < inst->en->variants.size() && vi < inst->vftypes.size(); vi++) {
                auto &fs = inst->en->variants[vi].fields;
                auto &fts = inst->vftypes[vi];
                for (size_t i = 0; i < fs.size() && i < fts.size(); i++) {
                    if (!fs[i].ispad && ContainsExplicitAlign(fts[i], seen)) return true;
                }
            }
            return false;
        }
        case TY_VARIANT: {
            auto adt = t->var->adt;
            auto inst = adt && adt->kind == TY_ENUM ? adt->enu->inst : nullptr;
            if (!inst || !t->var->variant) return false;
            auto vi = (size_t)inst->en->VariantIndex(t->var->variant);
            if (vi >= inst->vftypes.size() || !seen.insert(&inst->vftypes[vi]).second) return false;
            auto &fs = t->var->variant->fields;
            auto &fts = inst->vftypes[vi];
            for (size_t i = 0; i < fs.size() && i < fts.size(); i++) {
                if (!fs[i].ispad && ContainsExplicitAlign(fts[i], seen)) return true;
            }
            return false;
        }
        default: return false;
    }
}

inline bool ContainsExplicitAlign(const TypeExpr *t) {
    unordered_set<const void *> seen;
    return ContainsExplicitAlign(t, seen);
}

inline bool TypeHoldsNote(const TypeExpr *t, string_view note, unordered_set<const void *> &seen) {
    if (!t) return false;
    switch (t->kind) {
        case TY_SLICE:
            return TypeHoldsNote(t->sub, note, seen);
        case TY_REF:
            return TypeHoldsNote(t->ref->sub, note, seen);
        case TY_ARRAY:
            return TypeHoldsNote(t->arr->sub, note, seen);
        case TY_STRUCT: {
            auto st = t->struc->st;
            if (st && HasNote(st->notes, note)) return true;
            auto inst = t->struc->inst;
            if (!inst || !seen.insert(inst).second) return false;
            for (size_t i = 0; i < inst->st->fields.size(); i++) {
                if (inst->st->fields[i].ispad) continue;
                if (HasNote(inst->st->fields[i].notes, note)) return true;
                if (i < inst->ftypes.size() && TypeHoldsNote(inst->ftypes[i], note, seen)) return true;
            }
            return false;
        }
        case TY_ENUM: {
            auto en = t->enu->en;
            if (en && HasNote(en->notes, note)) return true;
            auto inst = t->enu->inst;
            if (!inst || !seen.insert(inst).second) return false;
            for (size_t vi = 0; vi < en->variants.size() && vi < inst->vftypes.size(); vi++) {
                auto &fs = en->variants[vi].fields;
                auto &fts = inst->vftypes[vi];
                for (size_t i = 0; i < fs.size(); i++) {
                    if (fs[i].ispad) continue;
                    if (HasNote(fs[i].notes, note)) return true;
                    if (i < fts.size() && TypeHoldsNote(fts[i], note, seen)) return true;
                }
            }
            return false;
        }
        case TY_VARIANT: {
            auto adt = t->var->adt;
            auto inst = adt && adt->kind == TY_ENUM ? adt->enu->inst : nullptr;
            if (!inst || !t->var->variant) return false;
            if (HasNote(inst->en->notes, note)) return true;
            auto vi = (size_t)inst->en->VariantIndex(t->var->variant);
            if (vi >= inst->vftypes.size() || !seen.insert(&inst->vftypes[vi]).second) return false;
            auto &fs = t->var->variant->fields;
            auto &fts = inst->vftypes[vi];
            for (size_t i = 0; i < fs.size(); i++) {
                if (fs[i].ispad) continue;
                if (HasNote(fs[i].notes, note)) return true;
                if (i < fts.size() && TypeHoldsNote(fts[i], note, seen)) return true;
            }
            return false;
        }
        default: return false;
    }
}

inline int64_t TypeByteSize(const TypeExpr *t, unordered_set<const void *> &seen, int ptr_bytes = 8);

inline vector<int64_t> FieldByteOffsets(const vector<Field> &fields, const vector<TypeExpr *> &ftypes,
                                        int64_t &total_out, unordered_set<const void *> &seen,
                                        int ptr_bytes = 8) {
    vector<int64_t> offs;
    offs.reserve(fields.size());
    int64_t off = 0;
    bool var_or_cyclic = false;
    for (size_t i = 0; i < fields.size(); i++) {
        auto &f = fields[i];
        offs.push_back(var_or_cyclic ? -1 : off);
        if (var_or_cyclic) continue;
        if (f.ispad) {
            if (f.padsize >= 0) {
                off += f.padsize;
            } else {
                const TypeExpr *nt = nullptr;
                for (size_t j = i + 1; j < fields.size(); j++)
                    if (!fields[j].ispad && j < ftypes.size()) { nt = ftypes[j]; break; }
                auto a = nt ? PadAlignOf(nt, ptr_bytes) : 1;
                off = (off + a - 1) / a * a;
            }
            continue;
        }
        if (i < ftypes.size() && ftypes[i]) {
            auto ea = ExplicitTypeAlign(ftypes[i]);
            if (ea > 1) {
                off = (off + ea - 1) / ea * ea;
                offs.back() = off;
            }
            int64_t sz = TypeByteSize(ftypes[i], seen, ptr_bytes);
            if (sz < 0) { var_or_cyclic = true; continue; }
            if (sz > 0) off += sz;
        }
    }
    total_out = var_or_cyclic ? -1 : off;
    return offs;
}

inline vector<int64_t> FieldByteOffsets(const vector<Field> &fields, const vector<TypeExpr *> &ftypes,
                                        int64_t &total_out, int ptr_bytes = 8) {
    unordered_set<const void *> seen;
    return FieldByteOffsets(fields, ftypes, total_out, seen, ptr_bytes);
}

inline int64_t LimitedLenBytes(int64_t cap) {
    if (cap <= 255) return 1;
    if (cap <= 65535) return 2;
    if (cap <= (int64_t)UINT32_MAX) return 4;
    return 8;
}

inline int64_t TypeByteSize(const TypeExpr *t, unordered_set<const void *> &seen, int ptr_bytes) {
    if (!t) return 0;
    switch (t->kind) {
        case TY_INT:   return t->intstorage == IS_VARINT ? 8 : IntBytes(t->intstorage);
        case TY_FLT:   return t->fltstorage == FS_F32 ? 4 : 8;
        case TY_BOOL:  return 1;
        case TY_REF:
            if (t->ref->lenstorage >= 0)
                return t->ref->lenstorage == IS_VARINT ? 8 : IntBytes((IntStorage)t->ref->lenstorage);
            if (t->ref->sub && t->ref->sub->kind == TY_ARRAY &&
                (t->ref->sub->arr->akind == A_GROW || t->ref->sub->arr->akind == A_GROWSHRINK))
                return ptr_bytes * 2;
            return ptr_bytes;
        case TY_SLICE: return ptr_bytes + 8;
        case TY_ARRAY: {
            auto &a = *t->arr;
            if (a.akind == A_FIXED) {
                if (a.size < 0) return -1;
                auto esz = TypeByteSize(a.sub, seen, ptr_bytes);
                return esz < 0 ? -1 : a.size * esz;
            }
            if (a.akind == A_LIMITED) {
                if (a.size < 0) return -1;
                auto esz = TypeByteSize(a.sub, seen, ptr_bytes);
                return esz < 0 ? -1 : LimitedLenBytes(a.size) + a.size * esz;
            }
            if (a.akind == A_VAR) return -1;
            // Resizable array header (`gs_rhdr`: `{ uint8_t *base; int64_t len; }` = ptr_bytes + 8).
            return ptr_bytes + 8;
        }
        case TY_STRUCT: {
            auto inst = t->struc->inst;
            if (!inst || !seen.insert(inst).second) return -1;
            int64_t sz = 0;
            FieldByteOffsets(inst->st->fields, inst->ftypes, sz, seen, ptr_bytes);
            seen.erase(inst);
            if (sz < 0) return -1;
            auto ea = ExplicitTypeAlign(t);
            if (ea > 1) {
                sz = sz == 0 ? ea : ((sz + ea - 1) / ea * ea);
            }
            return sz;
        }
        case TY_ENUM: {
            if (t->enu->varmode) return -1;
            auto inst = t->enu->inst;
            if (!inst || !seen.insert(inst).second) return -1;
            auto nv = inst->en->variants.size();
            int64_t tagsz = nv <= 256 ? 1 : (nv <= 65536 ? 2 : 4);
            int64_t maxp = 0;
            bool fail = false;
            for (size_t vi = 0; vi < nv && vi < inst->vftypes.size(); vi++) {
                int64_t psz = 0;
                FieldByteOffsets(inst->en->variants[vi].fields, inst->vftypes[vi], psz, seen, ptr_bytes);
                if (psz < 0) { fail = true; break; }
                if (psz > maxp) maxp = psz;
            }
            seen.erase(inst);
            return fail ? -1 : tagsz + maxp;
        }
        case TY_VARIANT: {
            auto adt = t->var->adt;
            auto inst = adt && adt->kind == TY_ENUM ? adt->enu->inst : nullptr;
            if (!inst || !t->var->variant) return -1;
            auto vi = (size_t)inst->en->VariantIndex(t->var->variant);
            if (vi >= inst->vftypes.size() || !seen.insert(&inst->vftypes[vi]).second) return -1;
            int64_t psz = 0;
            FieldByteOffsets(t->var->variant->fields, inst->vftypes[vi], psz, seen, ptr_bytes);
            seen.erase(&inst->vftypes[vi]);
            return psz;
        }
        default: return 0;
    }
}

inline int64_t TypeByteSize(const TypeExpr *t, int ptr_bytes = 8) {
    unordered_set<const void *> seen;
    return TypeByteSize(t, seen, ptr_bytes);
}

inline int64_t TypeAlignOf(const TypeExpr *t, unordered_set<const void *> &seen, int ptr_bytes = 8) {
    if (!t) return 1;
    switch (t->kind) {
        case TY_INT: case TY_FLT: case TY_REF: case TY_SLICE:
            return PadAlignOf(t, ptr_bytes);
        case TY_ARRAY:
            if (t->arr->akind == A_FIXED) return TypeAlignOf(t->arr->sub, seen, ptr_bytes);
            if (t->arr->akind == A_LIMITED) {
                auto la = t->arr->size >= 0 ? LimitedLenBytes(t->arr->size) : 1;
                auto ea = TypeAlignOf(t->arr->sub, seen, ptr_bytes);
                return la > ea ? la : ea;
            }
            return 8;
        case TY_STRUCT: {
            auto inst = t->struc->inst;
            if (!inst || !seen.insert(inst).second) return 1;
            int64_t a = ParseStructAlign(inst->st->notes);
            for (size_t i = 0; i < inst->st->fields.size() && i < inst->ftypes.size(); i++) {
                if (inst->st->fields[i].ispad) continue;
                auto fa = TypeAlignOf(inst->ftypes[i], seen, ptr_bytes);
                if (fa > a) a = fa;
            }
            return a;
        }
        case TY_ENUM: {
            auto inst = t->enu->inst;
            if (!inst || !seen.insert(inst).second) return 1;
            auto nv = inst->en->variants.size();
            int64_t a = nv <= 256 ? 1 : (nv <= 65536 ? 2 : 4);
            for (size_t vi = 0; vi < nv && vi < inst->vftypes.size(); vi++) {
                auto &fs = inst->en->variants[vi].fields;
                auto &fts = inst->vftypes[vi];
                for (size_t i = 0; i < fs.size() && i < fts.size(); i++) {
                    if (fs[i].ispad) continue;
                    auto fa = TypeAlignOf(fts[i], seen, ptr_bytes);
                    if (fa > a) a = fa;
                }
            }
            return a;
        }
        case TY_VARIANT: {
            auto adt = t->var->adt;
            auto inst = adt && adt->kind == TY_ENUM ? adt->enu->inst : nullptr;
            if (!inst || !t->var->variant) return 1;
            auto vi = (size_t)inst->en->VariantIndex(t->var->variant);
            if (vi >= inst->vftypes.size() || !seen.insert(&inst->vftypes[vi]).second) return 1;
            int64_t a = 1;
            auto &fs = t->var->variant->fields;
            auto &fts = inst->vftypes[vi];
            for (size_t i = 0; i < fs.size() && i < fts.size(); i++) {
                if (fs[i].ispad) continue;
                auto fa = TypeAlignOf(fts[i], seen, ptr_bytes);
                if (fa > a) a = fa;
            }
            return a;
        }
        default: return 1;
    }
}

inline int64_t TypeAlignOf(const TypeExpr *t, int ptr_bytes = 8) {
    unordered_set<const void *> seen;
    return TypeAlignOf(t, seen, ptr_bytes);
}

}  // namespace goose
