// Stage 43E MEVE Core: Pure-Goose `DT_FIELD_ACCESS` `SplitSoA` + Stage-2 Sympathy Audit
//   - Composes `#cold` (`DT_NOTE`) into explicit `<Name>HotSlab` + `<Name>ColdSlab` columnar containers
//     (0 C++ layout rewriting; lifts 32-field `soa struct` cap for 40+ field `#record` schemas!).
//   - Stage-2 `#check #run` `check_split_soa` & `check_sympathy` audit `DT_FIELD_ACCESS`, `DT_LAYOUT`,
//     `DT_FIELD_LAYOUT`, and `DT_CLAUSE` for `>64 B` hot structs, padding waste, and entropy ratio!
namespace gfork_pack;

import std, comptime;

pure fn di_has_note_tag(di: const DeclIndex&, pool: const u8[:], notes: const DeclNote[:],
                        owner: const u8[:], tag: const u8[:]) -> bool {
    if di.note_head.len == 0 { return false; }
    var cur = di.note_head[(ptrhash_fnv1a(owner) & di.note_mask) as i64];
    while cur >= 0 {
        if decl_str(pool, notes[cur].owner) == owner &&
           ct_short_name(decl_str(pool, notes[cur].name)) == tag {
            return true;
        }
        cur = di.note_next[cur];
    }
    return false;
}

fn di_has_field_tag(di: const DeclIndex&, pool: const u8[:], notes: const DeclNote[:],
                    full_name: const u8[:], short_name: const u8[:], fname: const u8[:],
                    tag: const u8[:]) -> bool {
    if di_has_note_tag(di, pool, notes, str(full_name, ".", fname)[..], tag) { return true; }
    if short_name != full_name && di_has_note_tag(di, pool, notes, str(short_name, ".", fname)[..], tag) { return true; }
    return false;
}

pure fn di_has_decl_tag(di: const DeclIndex&, pool: const u8[:], notes: const DeclNote[:],
                        owner: const u8[:], tag: const u8[:]) -> bool {
    if di_has_note_tag(di, pool, notes, owner, tag) { return true; }
    let sh = ct_short_name(owner);
    return sh != owner && di_has_note_tag(di, pool, notes, sh, tag);
}

// Stage-1 `#insert #run gfork_pack::emit_split_soa("MyRec");`
// Emits `<Name>HotSlab`, `<Name>ColdSlab`, `<Name>SplitSoA`, `push`, `get`, `hot_bytes`, `cold_bytes`.
fn emit_split_soa(struct_name: const u8[:]) {
    let pool = decl_pool();
    let sts = decl_structs();
    let flds = decl_fields();
    let notes = decl_notes();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], sts[..], flds[..], [], [], [], notes[..]);

    var si = di_find_struct_exact(di, pool[..], sts[..], struct_name);
    if si < 0 && di.st_short_head.len > 0 {
        var cur = di.st_short_head[(ptrhash_fnv1a(struct_name) & di.st_mask) as i64];
        while cur >= 0 {
            if ct_short_name(decl_str(pool[..], sts[cur].name)) == struct_name { si = cur; break; }
            cur = di.st_short_next[cur];
        }
    }
    if si < 0 {
        fail(str("gfork_pack::emit_split_soa: unknown struct `", struct_name, "`"), "<gfork_pack>", 1);
    }
    let full_name = decl_str(pool[..], sts[si].name);
    let short = ct_short_name(full_name);

    var h_names: (const u8[:])[>..] = [];
    var h_tys: (const u8[:])[>..] = [];
    var c_names: (const u8[:])[>..] = [];
    var c_tys: (const u8[:])[>..] = [];
    let f0, f1 = di_struct_fields(di, si);
    for fk in f0..f1 {
        let f = flds[di.fld_idx[fk]];
        let fnm = decl_str(pool[..], f.name);
        let fty = decl_str(pool[..], f.ty);
        if di_has_field_tag(di, pool[..], notes[..], full_name, short, fnm, "cold") {
            c_names.push(fnm);
            c_tys.push(fty);
        } else {
            h_names.push(fnm);
            h_tys.push(fty);
        }
    }

    var code: u8[>..] = [];
    emit_line_dir(code, decl_str(pool[..], sts[si].file), sts[si].line);
    format(code, "root struct ", short, "HotSlab {\n    len: i64 = 0,\n");
    for i in 0..h_names.len {
        format(code, "    ", h_names[i], ": ", h_tys[i], "[>..] = [],\n");
    }
    code.append("}\n");

    format(code, "root struct ", short, "ColdSlab {\n    len: i64 = 0,\n");
    for i in 0..c_names.len {
        format(code, "    ", c_names[i], ": ", c_tys[i], "[>..] = [],\n");
    }
    code.append("}\n");

    format(code, "pure fn ", short, "SplitSoA_hot_field_count() -> i64 { return ", h_names.len, "; }\n");
    format(code, "pure fn ", short, "SplitSoA_cold_field_count() -> i64 { return ", c_names.len, "; }\n");

    format(code, "fn ", short, "SplitSoA_push(hot: ", short, "HotSlab&, cold: ", short, "ColdSlab&, r: const ", full_name, "&) {\n");
    for i in 0..h_names.len { format(code, "    hot.", h_names[i], ".push(r.", h_names[i], ");\n"); }
    for i in 0..c_names.len { format(code, "    cold.", c_names[i], ".push(r.", c_names[i], ");\n"); }
    code.append("    hot.len += 1;\n    cold.len += 1;\n}\n");

    format(code, "fn ", short, "SplitSoA_get(hot: const ", short, "HotSlab&, cold: const ", short, "ColdSlab&, i: i64) -> ", full_name, " {\n");
    format(code, "    return ", full_name, " {\n");
    for i in 0..h_names.len { format(code, "        ", h_names[i], ": hot.", h_names[i], "[i],\n"); }
    for i in 0..c_names.len { format(code, "        ", c_names[i], ": cold.", c_names[i], "[i],\n"); }
    code.append("    };\n}\n");

    format(code, "pure fn ", short, "SplitSoA_hot_bytes(hot: const ", short, "HotSlab&) -> i64 {\n    var b: i64 = 0;\n");
    for i in 0..h_names.len { format(code, "    b += hot.", h_names[i], ".len * sizeof<", h_tys[i], ">;\n"); }
    code.append("    return b;\n}\n");

    format(code, "pure fn ", short, "SplitSoA_cold_bytes(cold: const ", short, "ColdSlab&) -> i64 {\n    var b: i64 = 0;\n");
    for i in 0..c_names.len { format(code, "    b += cold.", c_names[i], ".len * sizeof<", c_tys[i], ">;\n"); }
    code.append("    return b;\n}\n");
    emit_line_reset(code);

    emit(code[..]);
}

// Stage-2 `#check #run gfork_pack::check_split_soa("hot_");`
// Uses `DT_FIELD_ACCESS` to fail compilation if any hot-prefixed or `#hot` function touches a `#cold` field!
fn check_split_soa(hot_fn_prefix: const u8[:] = "") {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let notes = decl_notes();
    let accesses = decl_field_accesses();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], [], [], fns[..], [], [], notes[..]);

    for acc in accesses {
        if acc.fn_ < 0 || acc.fn_ >= fns.len { continue; }
        if acc.fn_ < locs.len && (locs[acc.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        let fn_nm = decl_str(pool[..], fns[acc.fn_].name);
        let fn_short = ct_short_name(fn_nm);
        let is_hot = (hot_fn_prefix.len > 0 && starts_with(fn_short, hot_fn_prefix)) ||
                     di_has_decl_tag(di, pool[..], notes[..], fn_nm, "hot");
        if !is_hot { continue; }
        let own = decl_str(pool[..], acc.owner);
        let fld = decl_str(pool[..], acc.field);
        if di_has_field_tag(di, pool[..], notes[..], own, ct_short_name(own), fld, "cold") {
            let rfile = if acc.fn_ < locs.len { decl_str(pool[..], locs[acc.fn_].file) } else { "<sympathy>" };
            check_error(rfile, acc.line,
                        str("gfork_pack::check_split_soa: hot function `", fn_nm,
                            "` accesses `#cold` field `", own, ".", fld, "`"));
        }
    }
}

// Stage-2 `#check #run gfork_pack::check_sympathy(64, false);`
// Audits `DT_LAYOUT`, `DT_FIELD_LAYOUT`, `DT_CLAUSE`, and `DT_NOTE` for `>64 B` `#hot` structs,
// padding waste, and `allocated_bytes` vs `z3_entropy_bits` compression headroom.
fn check_sympathy(max_hot_bytes: i64 = 64, fail_on_warn: bool = false) {
    let pool = decl_pool();
    let sts = decl_structs();
    let flds = decl_fields();
    let clauses = decl_clauses();
    let notes = decl_notes();
    let layouts = decl_layouts();
    let flayouts = decl_field_layouts();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], sts[..], flds[..], [], [], [], notes[..]);

    for lay in layouts {
        if (lay.is_soa & LAYOUT_CORO) != 0 { continue; }
        let own = decl_str(pool[..], lay.owner);
        let si = di_find_struct_exact(di, pool[..], sts[..], own);
        if si < 0 { continue; }
        let sfile = decl_str(pool[..], sts[si].file);
        if find_bytes(sfile, "stdlib/") >= 0 || find_bytes(sfile, "stdlib\\") >= 0 { continue; }

        let is_hot = di_has_decl_tag(di, pool[..], notes[..], own, "hot");
        var sum_fbytes: i64 = 0;
        for fl in flayouts {
            if decl_str(pool[..], fl.owner) == own { sum_fbytes += fl.size; }
        }
        let pad_bytes = if lay.size > sum_fbytes { lay.size - sum_fbytes } else { 0 };

        var inv_text: u8[>..] = [];
        for cl in clauses {
            if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == -(si + 1) {
                if inv_text.len > 0 { inv_text.append(" && "); }
                inv_text.append(decl_str(pool[..], cl.text));
            }
        }
        var z3_bits: i64 = 0;
        let f0, f1 = di_struct_fields(di, si);
        for fk in f0..f1 {
            let f = flds[di.fld_idx[fk]];
            let _, bw, _ = resolve_field_pack_spec(inv_text[..], decl_str(pool[..], f.name), decl_str(pool[..], f.ty));
            z3_bits += bw;
        }
        let ent_bytes = (z3_bits + 7) >> 3;
        if is_hot && lay.size > max_hot_bytes {
            let msg = str("sympathy: #hot struct `", own, "` is ", lay.size, " B (> ", max_hot_bytes,
                          " B L1 cache line; pad=", pad_bytes, " B, z3_entropy=", z3_bits,
                          " bits / ", ent_bytes, " B) — split #cold fields or use gfork_pack::emit_bitpacked_soa");
            if fail_on_warn {
                check_error(sfile, sts[si].line, msg[..]);
            } else {
                eprint("warning: ", sfile, ":", sts[si].line, ": ", msg[..]);
            }
        }
        // `CP-210b` Comptime Inverse Metal Oracle R1: hard-fail 64B cache-line split-load on `#hot` structs!
        if is_hot && fail_on_warn {
            for fl in flayouts {
                if decl_str(pool[..], fl.owner) != own { continue; }
                if fl.size > 1 && fl.size <= 64 && ((fl.byte_offset % 64) + fl.size > 64) {
                    check_error(sfile, sts[si].line,
                                str("METAL-TOMB R1: #hot field `", own, ".", decl_str(pool[..], fl.name),
                                    "` crosses 64B cache-line boundary (off=", fl.byte_offset, " size=", fl.size, ")"));
                }
            }
        }
    }
}

// `CP-210b` Comptime Inverse Metal Oracle: hard-fails `!allow_pext` (`METAL-TOMB`) when any function calls `pext_u64`!
fn check_metal_tombstones(allow_pext: bool = false) {
    if allow_pext { return; }
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let edges = decl_call_edges();
    for e in edges {
        if e.callee < 0 || e.callee >= fns.len { continue; }
        let cn = decl_str(pool[..], fns[e.callee].name);
        if ct_short_name(cn) == "pext_u64" {
            let cf = if e.caller >= 0 && e.caller < locs.len { decl_str(pool[..], locs[e.caller].file) } else { "<metal>" };
            if find_bytes(cf, "stdlib/") >= 0 || find_bytes(cf, "stdlib\\") >= 0 { continue; }
            check_error(cf, e.line, "METAL-TOMB: pext_u64 forbidden when HOST_ALLOW_PEXT == false (Zen 1/2 106.7-cyc cliff; use COMPACT_LUT_8)");
        }
    }
}

// Stage 44D (`CP-150`): Emit machine-readable Stage-1 reflection TSV rows for `tools/sympathy.goose`.
fn dump_sympathy_tsv() {
    let pool = decl_pool();
    let sts = decl_structs();
    let flds = decl_fields();
    let clauses = decl_clauses();
    let notes = decl_notes();
    let layouts = decl_layouts();
    let flayouts = decl_field_layouts();
    let accs = decl_field_accesses();
    let fns = decl_fns();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], sts[..], flds[..], fns[..], [], [], notes[..]);

    for lay in layouts {
        if (lay.is_soa & LAYOUT_CORO) != 0 || lay.size <= 0 { continue; }
        let own = decl_str(pool[..], lay.owner);
        let si = di_find_struct_exact(di, pool[..], sts[..], own);
        if si < 0 { continue; }
        let sfile = decl_str(pool[..], sts[si].file);
        if find_bytes(sfile, "stdlib/") >= 0 || find_bytes(sfile, "stdlib\\") >= 0
           || find_bytes(sfile, "packages/gfork_pack") >= 0 || find_bytes(sfile, "packages\\gfork_pack") >= 0 { continue; }

        let is_hot = di_has_decl_tag(di, pool[..], notes[..], own, "hot");
        var sum_f: i64 = 0;
        for fl in flayouts {
            if decl_str(pool[..], fl.owner) == own { sum_f += fl.size; }
        }
        let pad_b = if lay.size > sum_f { lay.size - sum_f } else { 0 };

        var inv: u8[>..] = [];
        for cl in clauses {
            if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == -(si + 1) {
                if inv.len > 0 { inv.append(" && "); }
                inv.append(decl_str(pool[..], cl.text));
            }
        }
        let short_own = ct_short_name(own);
        var nf: i64 = 0; var nc: i64 = 0; var nm: i64 = 0; var zbits: i64 = 0; var hc: i64 = 0;
        let f0, f1 = di_struct_fields(di, si);
        for fk in f0..f1 {
            let f = flds[di.fld_idx[fk]];
            let fnm = decl_str(pool[..], f.name);
            nf += 1;
            if di_has_field_tag(di, pool[..], notes[..], own, short_own, fnm, "cold") {
                nc += 1;
                for a in accs {
                    if decl_str(pool[..], a.owner) == own && decl_str(pool[..], a.field) == fnm
                       && a.fn_ >= 0 && a.fn_ < fns.len
                       && di_has_decl_tag(di, pool[..], notes[..], decl_str(pool[..], fns[a.fn_].name), "hot") {
                        hc += 1;
                    }
                }
            }
            if di_has_field_tag(di, pool[..], notes[..], own, short_own, fnm, "mono") { nm += 1; }
            let _, bw, _ = resolve_field_pack_spec(inv[..], fnm, decl_str(pool[..], f.ty));
            zbits += bw;
        }
        print("SYM_S\t", own, "\t", if is_hot { 1 } else { 0 }, "\t", lay.size, "\t", pad_b, "\t",
              zbits, "\t", nf, "\t", nc, "\t", nm, "\t", hc);
    }
    for f in fns {
        let ffile = decl_str(pool[..], f.file);
        if find_bytes(ffile, "stdlib/") >= 0 || find_bytes(ffile, "stdlib\\") >= 0
           || find_bytes(ffile, "packages/gfork_pack") >= 0 || find_bytes(ffile, "packages\\gfork_pack") >= 0 { continue; }
        let fnm = decl_str(pool[..], f.name);
        if di_has_decl_tag(di, pool[..], notes[..], fnm, "hot") {
            print("SYM_F\t", fnm);
        }
    }
}
