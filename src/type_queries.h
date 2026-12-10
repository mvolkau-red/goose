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
                return i && i->validated && all(t->struc->args) && all(i->ftypes);
            }
            case TY_ENUM: {
                auto i = t->enu->inst;
                if (!i || !i->validated || !all(t->enu->args)) return false;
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
        case TY_SLICE: return ptr_bytes;
        default:       return 1;
    }
}

inline int64_t TypeByteSize(const TypeExpr *t, int ptr_bytes = 8);

inline vector<int64_t> FieldByteOffsets(const vector<Field> &fields, const vector<TypeExpr *> &ftypes,
                                        int64_t &total_out, int ptr_bytes = 8) {
    vector<int64_t> offs;
    offs.reserve(fields.size());
    int64_t off = 0;
    for (size_t i = 0; i < fields.size(); i++) {
        auto &f = fields[i];
        offs.push_back(off);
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
            int64_t sz = 0;
            if (ftypes[i]->kind == TY_STRUCT && ftypes[i]->struc && ftypes[i]->struc->inst) {
                auto inst = ftypes[i]->struc->inst;
                FieldByteOffsets(inst->st->fields, inst->ftypes, sz, ptr_bytes);
            } else {
                sz = TypeByteSize(ftypes[i], ptr_bytes);
            }
            if (sz > 0) off += sz;
        }
    }
    total_out = off;
    return offs;
}

inline int64_t LimitedLenBytes(int64_t cap) {
    if (cap <= 255) return 1;
    if (cap <= 65535) return 2;
    if (cap <= (int64_t)UINT32_MAX) return 4;
    return 8;
}

inline int64_t TypeByteSize(const TypeExpr *t, int ptr_bytes) {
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
        case TY_SLICE: return ptr_bytes * 2;
        case TY_ARRAY: {
            auto &a = *t->arr;
            if (a.akind == A_FIXED) {
                if (a.size < 0) return 0;
                return a.size * TypeByteSize(a.sub, ptr_bytes);
            }
            if (a.akind == A_LIMITED) {
                if (a.size < 0) return 0;
                return LimitedLenBytes(a.size) + a.size * TypeByteSize(a.sub, ptr_bytes);
            }
            // Resizable array header (`gs_rhdr`: base ptr + len + cap = 3 * ptr_bytes).
            if (a.akind == A_GROW || a.akind == A_GROWSHRINK) return ptr_bytes * 3;
            return ptr_bytes * 2;
        }
        case TY_STRUCT: {
            auto inst = t->struc->inst;
            if (!inst) return 0;
            int64_t sz = 0;
            FieldByteOffsets(inst->st->fields, inst->ftypes, sz, ptr_bytes);
            return sz ? sz : 1;
        }
        case TY_ENUM: {
            auto inst = t->enu->inst;
            if (!inst) return 0;
            auto nv = inst->en->variants.size();
            int64_t tagsz = nv <= 256 ? 1 : (nv <= 65536 ? 2 : 4);
            int64_t maxp = 0;
            for (size_t vi = 0; vi < nv && vi < inst->vftypes.size(); vi++) {
                int64_t psz = 0;
                FieldByteOffsets(inst->en->variants[vi].fields, inst->vftypes[vi], psz, ptr_bytes);
                if (psz > maxp) maxp = psz;
            }
            return tagsz + maxp;
        }
        case TY_VARIANT: {
            auto adt = t->var->adt;
            auto inst = adt && adt->kind == TY_ENUM ? adt->enu->inst : nullptr;
            if (!inst || !t->var->variant) return 0;
            auto vi = (size_t)inst->en->VariantIndex(t->var->variant);
            if (vi >= inst->vftypes.size()) return 0;
            int64_t psz = 0;
            FieldByteOffsets(t->var->variant->fields, inst->vftypes[vi], psz, ptr_bytes);
            return psz;
        }
        default: return 0;
    }
}

inline int64_t TypeAlignOf(const TypeExpr *t, int ptr_bytes = 8) {
    if (!t) return 1;
    switch (t->kind) {
        case TY_INT: case TY_FLT: case TY_REF: case TY_SLICE:
            return PadAlignOf(t, ptr_bytes);
        case TY_ARRAY:
            if (t->arr->akind == A_FIXED) return TypeAlignOf(t->arr->sub, ptr_bytes);
            if (t->arr->akind == A_LIMITED) {
                auto la = t->arr->size >= 0 ? LimitedLenBytes(t->arr->size) : 1;
                auto ea = TypeAlignOf(t->arr->sub, ptr_bytes);
                return la > ea ? la : ea;
            }
            return ptr_bytes;
        case TY_STRUCT: {
            auto inst = t->struc->inst;
            if (!inst) return 1;
            int64_t a = 1;
            for (size_t i = 0; i < inst->st->fields.size() && i < inst->ftypes.size(); i++) {
                if (inst->st->fields[i].ispad) continue;
                auto fa = TypeAlignOf(inst->ftypes[i], ptr_bytes);
                if (fa > a) a = fa;
            }
            return a;
        }
        case TY_ENUM: {
            auto inst = t->enu->inst;
            if (!inst) return 1;
            auto nv = inst->en->variants.size();
            int64_t a = nv <= 256 ? 1 : (nv <= 65536 ? 2 : 4);
            for (size_t vi = 0; vi < nv && vi < inst->vftypes.size(); vi++) {
                auto &fs = inst->en->variants[vi].fields;
                auto &fts = inst->vftypes[vi];
                for (size_t i = 0; i < fs.size() && i < fts.size(); i++) {
                    if (fs[i].ispad) continue;
                    auto fa = TypeAlignOf(fts[i], ptr_bytes);
                    if (fa > a) a = fa;
                }
            }
            return a;
        }
        default: return 1;
    }
}

}  // namespace goose
