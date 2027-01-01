// Stage 43E / 44D / 50A-1 (`CP-150`, `CP-213`, `CP-188a`, `CP-189a`): `goose query sympathy` CLI (`tools/sympathy.goose`)
// Usage:
//   goose run tools/sympathy.goose -- <file.goose> [--format=text|json] [--profile=<jsonl>] [--asm] [--dsb-max-bytes=4096]
//
// Powered 100% by `CP-184b` `goose query tables --format=slab` (`GFTBLv1\0`, `<0.2 ms`, ZERO temp-file probe!),
// `goose asm --mca --format=json` (`gfork.asm_mca.v1` 4-stage X-Ray), `.gfork/local/metal_profile.json`,
// and `gfork_pack::evaluate_branch_policy`!
// Metal Rules:
//   R1: 64 B `#pragma pack(1)` cache-line split-load (`(off % 64) + size > 64`) on `#hot` structs (`2.14x` cliff)
//   R2: STLF width-mismatch (narrow `u8`/`u16`/`u32` store -> overlapping `u64` load, `16.63x` cliff)
//   R3: 4-Stage MCA Bottleneck Classifier (`frontend` / `dep_chain` / `port_pressure` / `balanced`, `jcc_32b_cliffs`, `stack_ratio`)
//   R4: STLB / Page-Density Guidance (`os::alloc_huge` / `u32` slab coalescing when `stlb_cliff_cyc > 20`)

import std, os, proc, json, blake3, binary, comptime, cli, cas, dictionary, prof, trace_ir;
import gfork_pack from "../packages/gfork_pack";

const DT_STRUCT:       u8 = 1;
const DT_FIELD:        u8 = 2;
const DT_FN:           u8 = 7;
const DT_NOTE:         u8 = 11;
const DT_CALL_EDGE:    u8 = 12;
const DT_EFFECT:       u8 = 13;
const DT_LAYOUT:       u8 = 16;
const DT_FIELD_LAYOUT: u8 = 17;
const DT_FIELD_ACCESS: u8 = 20;

root struct SymCallGraph {
    fn_name_off:  i64[>..] = [],
    fn_name_len:  i64[>..] = [],
    fn_in_target: u8[>..]  = [],
    edge_from:    i64[>..] = [],
    edge_to:      i64[>..] = [],
}

struct SymStackEntry {
    name_off:   i64  = 0,
    name_len:   i64  = 0,
    bytes:      i64  = 0,
    is_dynamic: bool = false,
}

struct SymStackAudit {
    enabled:        bool = false,
    ok:             bool = true,
    max_stack_bytes: i64 = 65536,
    worst_bytes:    i64  = 0,
    cycles:         i64  = 0,
    dynamic_frames: i64  = 0,
    su_entries:     i64  = 0,
}

struct SymFnEff {
    name_off: i64 = 0,
    name_len: i64 = 0,
    line:     i64 = 0,
    eff_mask: i64 = 0,
}

struct SymStructInfo {
    name_off:        i64  = 0,
    name_len:        i64  = 0,
    is_hot:          bool = false,
    alloc_bytes:     i64  = 0,
    align_bytes:     i64  = 1,
    pad_bytes:       i64  = 0,
    z3_entropy_bits: i64  = 0,
    n_fields:        i64  = 0,
    n_cold:          i64  = 0,
    n_mono:          i64  = 0,
    hot_cold_hits:   i64  = 0,
    split64_hits:    i64  = 0,
}

struct SymAsmFn {
    name_off:            i64  = 0,
    name_len:            i64  = 0,
    code_bytes:          i64  = 0,
    dsb_safe:            bool = true,
    ipc:                 f64  = 0.0,
    rthroughput:         f64  = 0.0,
    dep_cycles_pct:      f64  = 0.0,
    res_pressure_pct:    f64  = 0.0,
    stack_ratio:         f64  = 0.0,
    cmov_ops:            i64  = 0,
    branch_ops:          i64  = 0,
    jcc_32b_cliffs:      i64  = 0,
    avx_sse_transitions: i64  = 0,
    false_dep_ops:       i64  = 0,
    stage_off:           i64  = 0,
    stage_len:           i64  = 0,
    mca_ok:              bool = false,
}

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear(); err.clear();
    return proc::run_args(av, out, err);
}

pure fn parse_json_i64(s: const u8[:], key: const u8[:]) -> i64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0, false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    var e = i;
    if e < s.len && s[e] == '-' { e += 1; }
    while e < s.len && s[e] >= '0' && s[e] <= '9' { e += 1; }
    if e <= i { return 0, false; }
    return parse_int(s[i..e]);
}

fn parse_json_f64(s: const u8[:], key: const u8[:]) -> f64, bool {
    let p = find_bytes(s, key);
    if p < 0 { return 0.0, false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    var e = i;
    if e < s.len && s[e] == '-' { e += 1; }
    while e < s.len && ((s[e] >= '0' && s[e] <= '9') || s[e] == '.' || s[e] == 'e' || s[e] == 'E' || s[e] == '+' || s[e] == '-') {
        if (s[e] == '+' || s[e] == '-') && e > i && s[e - 1] != 'e' && s[e - 1] != 'E' { break; }
        e += 1;
    }
    if e <= i { return 0.0, false; }
    return parse_flt(s[i..e]);
}

fn parse_json_str(s: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let p = find_bytes(s, key);
    if p < 0 { return false; }
    var i = p + key.len;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') { i += 1; }
    if i >= s.len || s[i] != '"' { return false; }
    i += 1;
    let q1 = find_byte(s[i..], '"');
    if q1 < 0 { return false; }
    out.append(s[i..i + q1]);
    return true;
}

pure fn bottleneck_advice(cls: const u8[:]) -> const u8[:] {
    if cls == "ALLOC" { return "Hoist scratch vectors / embed fixed POD workspaces (0 heap allocs/op)"; }
    if cls == "BRANCH" { return "Replace branch chains with SWAR/branchless CMOV or PtrHash table"; }
    if cls == "LLC_LAT" { return "Apply ilp::interleave_coro_fn<8> AMAC prefetching + BitPackedSoA"; }
    if cls == "MEM_BW" { return "Compress hot columns via gfork_pack::emit_bitpacked_soa or SplitSoA"; }
    if cls == "GPU_OVHD" { return "Raise gpu_min_morsels (>= 64) or batch kernels to amortize PCIe/WDDM"; }
    if cls == "WAIT" { return "Check USL beta retrograde scaling and cap workers via SafetyCtrl"; }
    if cls == "frontend" { return "Shrink loop below 4 KiB DSB or A/B test --jcc-align to clear 32B JCC cliffs"; }
    if cls == "dep_chain" { return "Split serial @monoid dependency chain into K=8 independent accumulators (7.67x)"; }
    if cls == "port_pressure" { return "Reduce execution port pressure / hoist loop-invariant loads & spills"; }
    return "Vectorize hot inner loops with vsimd / AVX2 FMA";
}

// 53C-CAUSAL-CEX-V2: Collision-free O(1) slice-to-index hash table over `GFTBLv1\0` string rows.
fn build_slab_str_index(pool: const u8[:], tab: const u8[:], stride_w: i64, col_w: i64,
                        heads: dictionary<u64, i64>&, nexts: i64[>..]&) {
    heads.clear();
    let n = tab.len / (stride_w * 8);
    nexts.clear();
    nexts.resize(n, -1);
    for i in 0..n {
        let s = gftbl_str(pool, tab, i * stride_w + col_w);
        if s.len == 0 { continue; }
        let h = fnv1a_64(s);
        nexts[i] = heads.get(h) ?? -1;
        let _ = heads.insert(h, i);
    }
}

fn slab_idx_lookup(pool: const u8[:], tab: const u8[:], stride_w: i64, col_w: i64,
                   heads: const dictionary<u64, i64>&, nexts: const i64[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return -1; }
    var cur = heads.get(fnv1a_64(needle)) ?? -1;
    while cur >= 0 {
        if gftbl_str(pool, tab, cur * stride_w + col_w) == needle { return cur; }
        cur = nexts[cur];
    }
    return -1;
}

// 53C-CAUSAL-CEX-V2: Declarative CHR-style root-cause collapse over `W1..W10` waste mask (`bit0=W1..bit9=W10`):
//   - W5 (kept-trap/BCE)         subsumes W4 (scalar SIMD fallback) & W1 (frontend/DSB bloat)
//   - W7 (split64/STLF/hot>64B)  subsumes W10 (low-IPC stall) & W6 (dTLB/LLC)
//   - W1 (DSB/JCC-32B)           subsumes W10 (low-IPC stall)
//   - W4 (SIMD fallback)         subsumes W3 (scalar dep-chain ILP)
// Returns `(root_cause_mask, collapsed_symptom_mask)` partitioning `raw_mask`.
pure fn collapse_root_causes(raw_mask: u32) -> u32, u32 {
    var subsumed: u32 = 0;
    if (raw_mask & 16) != 0 { subsumed |= 8 | 1; }    // W5 -> W4, W1
    if (raw_mask & 64) != 0 { subsumed |= 512 | 32; } // W7 -> W10, W6
    if (raw_mask & 1)  != 0 { subsumed |= 512; }      // W1 -> W10
    if (raw_mask & 8)  != 0 { subsumed |= 4; }        // W4 -> W3
    let collapsed = raw_mask & subsumed;
    let roots = raw_mask & ~collapsed;
    return roots, collapsed;
}

pure fn waste_code_name(bit: i64) -> const u8[:] {
    if bit == 0 { return "W1:frontend_dsb"; }
    if bit == 1 { return "W2:bad_speculation"; }
    if bit == 2 { return "W3:dep_chain_ilp"; }
    if bit == 3 { return "W4:simd_fallback"; }
    if bit == 4 { return "W5:kept_trap_bce"; }
    if bit == 5 { return "W6:dtlb_llc"; }
    if bit == 6 { return "W7:layout_split64_stlf"; }
    if bit == 7 { return "W8:alloc_stack_spill"; }
    if bit == 8 { return "W9:syscall_nofile"; }
    if bit == 9 { return "W10:low_ipc_stall"; }
    return "W?";
}

fn append_waste_mask_json(out: u8[>..]&, mask: u32) {
    out.push('[');
    var first = true;
    for b in 0..10 {
        if ((mask >> (b as! u32)) & 1) != 0 {
            if !first { out.push(','); }
            json::format_string(out, waste_code_name(b));
            first = false;
        }
    }
    out.push(']');
}

fn append_waste_mask_csv(out: u8[>..]&, mask: u32) {
    if mask == 0 { out.append("none"); return; }
    var first = true;
    for b in 0..10 {
        if ((mask >> (b as! u32)) & 1) != 0 {
            if !first { out.push(','); }
            out.append(waste_code_name(b));
            first = false;
        }
    }
}

// CP-188a + 53C-CAUSAL-CEX-V2 + 54A-REPLAY-DDMIN-FLAGGER + 54A-CAP-CONFINEMENT-STACK:
// Zero-temp-file O(N) Stage-1 reflection via `GFTBLv1\0` slab + `DT_EFFECT` + `DT_CALL_EDGE`!
fn run_slab_reflection(gbin: const u8[:], target: const u8[:],
                       names: u8[>..]&, structs_out: SymStructInfo[>..]&,
                       hot_fns_out: (const u8[:])[>..]&, hot_fn_names: u8[>..]&,
                       fn_effs_out: SymFnEff[>..]&, cg_out: SymCallGraph&) -> bool {
    var slab: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([gbin, "query", "tables", target,
                      "--table=structs,fields,layouts,field_layouts,field_accesses,notes,fns,effects,call_edges",
                      "--format=slab"], slab, err);
    if rc != 0 || slab.len < 48 { return false; }
    let dig = blake3::hash(slab[40..]);
    var gs = GftblSlab {};
    if !gftbl_load_slab(slab[..], dig, gs) { return false; }
    let pool = gftbl_pool(slab[..], gs);
    let t_lays,  ok_l  = gftbl_tab(slab[..], gs, DT_LAYOUT, GFTBL_W_LAYOUT);
    let t_flays, ok_fl = gftbl_tab(slab[..], gs, DT_FIELD_LAYOUT, GFTBL_W_FIELD_LAYOUT);
    let t_notes, ok_n  = gftbl_tab(slab[..], gs, DT_NOTE, GFTBL_W_NOTE);
    let t_flds,  ok_fd = gftbl_tab(slab[..], gs, DT_FIELD, GFTBL_W_FIELD);
    let t_facc,  ok_fa = gftbl_tab(slab[..], gs, DT_FIELD_ACCESS, GFTBL_W_FIELD_ACCESS);
    let t_fns,   ok_fn = gftbl_tab(slab[..], gs, DT_FN, GFTBL_W_FN);
    let t_effs,  ok_ef = gftbl_tab(slab[..], gs, DT_EFFECT, GFTBL_W_EFFECT);
    let t_cedg,  ok_ce = gftbl_tab(slab[..], gs, DT_CALL_EDGE, GFTBL_W_CALL_EDGE);
    if !ok_l || !ok_fl || !ok_n || !ok_fd || !ok_fa || !ok_fn || !ok_ce { return false; }

    let n_fns = t_fns.len / (GFTBL_W_FN * 8);
    cg_out.fn_name_off.clear(); cg_out.fn_name_off.resize(n_fns, 0);
    cg_out.fn_name_len.clear(); cg_out.fn_name_len.resize(n_fns, 0);
    cg_out.fn_in_target.clear(); cg_out.fn_in_target.resize(n_fns, 0);
    cg_out.edge_from.clear(); cg_out.edge_to.clear();
    var fn_masks: i64[>..] = [];
    fn_masks.resize(n_fns, 0);
    if ok_ef {
        let n_eff = t_effs.len / (GFTBL_W_EFFECT * 8);
        for ei in 0..n_eff {
            let ew = ei * GFTBL_W_EFFECT;
            let fidx = gftbl_i64(t_effs, ew);
            let kind = gftbl_i64(t_effs, ew + 1);
            if kind == 5 && fidx >= 0 && fidx < n_fns {
                fn_masks[fidx] |= (gftbl_i64(t_effs, ew + 6) & 0x7FFFFFFF);
            }
        }
    }
    for fi in 0..n_fns {
        let fw = fi * GFTBL_W_FN;
        let fname = gftbl_str(pool, t_fns, fw);
        if fname.len == 0 { continue; }
        let noff = names.len;
        names.append(fname);
        cg_out.fn_name_off[fi] = noff;
        cg_out.fn_name_len[fi] = fname.len;
        let ffile = gftbl_str(pool, t_fns, fw + 3);
        let in_tgt = ffile.len == 0 || trace_ir::path_matches_target(ffile, target);
        if in_tgt { cg_out.fn_in_target[fi] = 1; }
        if !in_tgt { continue; }
        fn_effs_out.push(SymFnEff {
            name_off: noff, name_len: fname.len,
            line: gftbl_i64(t_fns, fw + 5),
            eff_mask: fn_masks[fi],
        });
    }
    let n_ce = t_cedg.len / (GFTBL_W_CALL_EDGE * 8);
    for ci in 0..n_ce {
        let cw = ci * GFTBL_W_CALL_EDGE;
        let u = gftbl_i64(t_cedg, cw);
        let v = gftbl_i64(t_cedg, cw + 1);
        if u >= 0 && u < n_fns && v >= 0 && v < n_fns {
            cg_out.edge_from.push(u);
            cg_out.edge_to.push(v);
        } else if u == -1 && v >= 0 && v < n_fns {
            // Global initializer root (`caller == -1`): include callee in DFS reachability!
            cg_out.fn_in_target[v] = 1;
        }
    }

    // Build O(1) collision-free index over `DT_FN` and `DT_LAYOUT` once!
    var fn_heads = dictionary<u64, i64> {};
    var fn_nexts: i64[>..] = [];
    build_slab_str_index(pool, t_fns, 6, 0, fn_heads, fn_nexts);

    let n_lays = t_lays.len / (5 * 8);
    var lay_heads = dictionary<u64, i64> {};
    var lay_nexts: i64[>..] = [];
    build_slab_str_index(pool, t_lays, 5, 0, lay_heads, lay_nexts);

    var st_is_hot:  u8[>..]  = []; st_is_hot.resize(n_lays, 0);
    var st_ncold:   i64[>..] = []; st_ncold.resize(n_lays, 0);
    var st_nmono:   i64[>..] = []; st_nmono.resize(n_lays, 0);
    var st_nflds:   i64[>..] = []; st_nflds.resize(n_lays, 0);
    var st_dflds:   i64[>..] = []; st_dflds.resize(n_lays, 0);
    var st_sumfsz:  i64[>..] = []; st_sumfsz.resize(n_lays, 0);
    var st_split64: i64[>..] = []; st_split64.resize(n_lays, 0);
    var st_hchits:  i64[>..] = []; st_hchits.resize(n_lays, 0);

    // Single linear pass over `DT_NOTE`: collect `#hot` fns AND per-struct `#hot`/`#cold`/`#monotonic`.
    var h_offs: i64[>..] = [];
    var h_lens: i64[>..] = [];
    let n_notes = t_notes.len / (9 * 8);
    for ni in 0..n_notes {
        let w = ni * 9;
        let own = gftbl_str(pool, t_notes, w);
        let nm = gftbl_str(pool, t_notes, w + 2);
        if nm == "hot" {
            if slab_idx_lookup(pool, t_fns, 6, 0, fn_heads, fn_nexts[..], own) >= 0 {
                h_offs.push(hot_fn_names.len);
                h_lens.push(own.len);
                hot_fn_names.append(own);
            }
            let li = slab_idx_lookup(pool, t_lays, 5, 0, lay_heads, lay_nexts[..], own);
            if li >= 0 { st_is_hot[li] = 1; }
        } else if nm == "cold" || nm == "monotonic" {
            let dot = find_byte(own, '.');
            if dot > 0 {
                let li = slab_idx_lookup(pool, t_lays, 5, 0, lay_heads, lay_nexts[..], own[..dot]);
                if li >= 0 {
                    if nm == "cold" { st_ncold[li] += 1; } else { st_nmono[li] += 1; }
                }
            }
        }
    }
    for i in 0..h_offs.len {
        hot_fns_out.push(hot_fn_names[h_offs[i]..h_offs[i] + h_lens[i]]);
    }

    // Single linear pass over `DT_FIELD_LAYOUT` (R1 64 B split-load check).
    let n_flays = t_flays.len / (7 * 8);
    for fli in 0..n_flays {
        let fw = fli * 7;
        let li = slab_idx_lookup(pool, t_lays, 5, 0, lay_heads, lay_nexts[..], gftbl_str(pool, t_flays, fw));
        if li < 0 { continue; }
        let foff = gftbl_i64(t_flays, fw + 4);
        let fsz = gftbl_i64(t_flays, fw + 5);
        st_nflds[li] += 1;
        st_sumfsz[li] += fsz;
        if fsz > 1 && fsz <= 8 && ((foff % 64) + fsz) > 64 { st_split64[li] += 1; }
    }

    // Single linear pass over `DT_FIELD` & `DT_FIELD_ACCESS`.
    let n_flds = t_flds.len / (9 * 8);
    for fi in 0..n_flds {
        let li = slab_idx_lookup(pool, t_lays, 5, 0, lay_heads, lay_nexts[..], gftbl_str(pool, t_flds, fi * 9));
        if li >= 0 { st_dflds[li] += 1; }
    }
    let n_facc = t_facc.len / (7 * 8);
    for ai in 0..n_facc {
        let li = slab_idx_lookup(pool, t_lays, 5, 0, lay_heads, lay_nexts[..], gftbl_str(pool, t_facc, ai * 7 + 1));
        if li >= 0 { st_hchits[li] += 1; }
    }

    for li in 0..n_lays {
        let lw = li * 5;
        let sname = gftbl_str(pool, t_lays, lw);
        if sname.len == 0 { continue; }
        let ssz = gftbl_i64(t_lays, lw + 2);
        let sal = gftbl_i64(t_lays, lw + 3);
        let nf = if st_nflds[li] > 0 { st_nflds[li] } else { st_dflds[li] };
        let sum_fsz = st_sumfsz[li];
        let pad_b = if ssz > sum_fsz && sum_fsz > 0 { ssz - sum_fsz } else { 0 };
        let noff = names.len;
        names.append(sname);
        structs_out.push(SymStructInfo {
            name_off: noff, name_len: sname.len, is_hot: st_is_hot[li] != 0,
            alloc_bytes: ssz, align_bytes: sal, pad_bytes: pad_b,
            z3_entropy_bits: sum_fsz * 8, n_fields: nf,
            n_cold: st_ncold[li], n_mono: st_nmono[li],
            hot_cold_hits: if st_ncold[li] > 0 { st_hchits[li] } else { 0 },
            split64_hits: st_split64[li],
        });
    }
    return true;
}

// R2: STLF width-mismatch detector (flags narrow sub-word stores followed by overlapping wide u64 loads).
fn detect_stlf_mismatches(src: const u8[:]) -> i64 {
    var hits: i64 = 0;
    let has_narrow_w = find_bytes(src, "store_u16_le(") >= 0 || find_bytes(src, "store_le16(") >= 0 ||
                       find_bytes(src, "store_le32(") >= 0 || find_bytes(src, "put_u16le(") >= 0 ||
                       find_bytes(src, "store_u8(") >= 0 ||
                       (find_bytes(src, "u16") >= 0 && find_bytes(src, "bytes_of(") >= 0);
    let has_wide_r = find_bytes(src, "load_u64_le(") >= 0 || find_bytes(src, "load_le64(") >= 0 ||
                     find_bytes(src, "get_u64le(") >= 0;
    if has_narrow_w && has_wide_r { hits += 1; }
    // Also catch consecutive indexed byte/u16 writes into a buffer then `load_u64_le` on the same buffer.
    var narrow_idx_writes: i64 = 0;
    each_split(src, '\n') { ln =>
        if (find_bytes(ln, "[0]") >= 0 || find_bytes(ln, "[1]") >= 0 || find_bytes(ln, "[2]") >= 0) &&
           find_bytes(ln, "=") >= 0 && find_bytes(ln, "as! u8") >= 0 {
            narrow_idx_writes += 1;
        }
    };
    if narrow_idx_writes >= 2 && has_wide_r { hits += 1; }
    return hits;
}

fn inspect_asm_mca(gbin: const u8[:], target: const u8[:], fn_name: const u8[:],
                   dsb_max: i64, names: u8[>..]&, out_list: SymAsmFn[>..]&) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd([gbin, "asm", "--mca", "--format=json", target, fn_name], out, err);
    if rc != 0 || find_bytes(out[..], "\"schema\":\"gfork.asm_mca.v1\"") < 0 { return; }
    let cb, ok_cb = parse_json_i64(out[..], "\"code_bytes\":");
    let ipc, _ = parse_json_f64(out[..], "\"ipc\":");
    let rtp, _ = parse_json_f64(out[..], "\"block_rthroughput\":");
    let dep_pct, _ = parse_json_f64(out[..], "\"dep_cycles_pct\":");
    let res_pct, _ = parse_json_f64(out[..], "\"res_pressure_pct\":");
    let sratio, _ = parse_json_f64(out[..], "\"stack_ratio\":");
    let cmovs, _ = parse_json_i64(out[..], "\"cmov\":");
    let bops, _ = parse_json_i64(out[..], "\"branch_ops\":");
    let cliffs, _ = parse_json_i64(out[..], "\"jcc_32b_cliffs\":");
    let avx_sse, _ = parse_json_i64(out[..], "\"avx_sse_transitions\":");
    let fdep, _ = parse_json_i64(out[..], "\"false_dep_ops\":");
    let mca_ok = find_bytes(out[..], "\"mca_ok\":true") >= 0;
    var stage: u8[>..] = [];
    if !parse_json_str(out[..], "\"bottleneck_stage\":", stage) { stage.append("balanced"); }
    let noff = names.len;
    names.append(fn_name);
    let soff = names.len;
    names.append(stage[..]);
    out_list.push(SymAsmFn {
        name_off: noff, name_len: fn_name.len,
        code_bytes: if ok_cb && cb > 0 { cb } else { 0 },
        dsb_safe: ok_cb && cb > 0 && cb <= dsb_max,
        ipc: ipc, rthroughput: rtp,
        dep_cycles_pct: dep_pct, res_pressure_pct: res_pct, stack_ratio: sratio,
        cmov_ops: cmovs, branch_ops: bops, jcc_32b_cliffs: cliffs,
        avx_sse_transitions: avx_sse, false_dep_ops: fdep,
        stage_off: soff, stage_len: stage.len, mca_ok: mca_ok,
    });
}

struct OptFallback {
    line:       i64 = 0,
    tag_off:    i64 = 0,
    tag_len:    i64 = 0,
    reason_off: i64 = 0,
    reason_len: i64 = 0,
}

// Pure parser over captured `goose check --simd-report` text (`53A-VERIF-FLOW-PERF`: single spawn reused!).
fn parse_simd_report_text(combined: const u8[:], pool: u8[>..]&, out: OptFallback[>..]&) -> i64 {
    out.clear();
    var lowered_cnt: i64 = 0;
    each_split(combined, '\n') { raw_ln =>
        let ln = gfork_pack::trim_ws(raw_ln);
        if ln.len > 0 {
            let is_simd_line = find_bytes(ln, "simd") >= 0 || find_bytes(ln, "SIMD") >= 0 || find_bytes(ln, "SPMD") >= 0;
            if is_simd_line {
                let is_decline = find_bytes(ln, "declin") >= 0 || find_bytes(ln, "scalar") >= 0 ||
                                 find_bytes(ln, "cannot") >= 0 || find_bytes(ln, "not lowered") >= 0 ||
                                 find_bytes(ln, "skip") >= 0 || find_bytes(ln, "fallback") >= 0 ||
                                 find_bytes(ln, "reduction") >= 0 || find_bytes(ln, "unsupported") >= 0;
                if !is_decline {
                    if find_bytes(ln, "lowered") >= 0 || find_bytes(ln, "vector") >= 0 { lowered_cnt += 1; }
                } else {
                    var lno: i64 = 0;
                    var ci: i64 = 0;
                    while ci < ln.len {
                        if ln[ci] == ':' && ci + 1 < ln.len && ln[ci + 1] >= '0' && ln[ci + 1] <= '9' {
                            var e = ci + 1;
                            while e < ln.len && ln[e] >= '0' && ln[e] <= '9' { e += 1; }
                            let v, ok = parse_int(ln[ci + 1..e]);
                            if ok && v > 0 { lno = v; break; }
                        }
                        ci += 1;
                    }
                    let tag: const u8[:] = if find_bytes(ln, "reduction") >= 0 { "METAL-SIMD-REDUCE" }
                        else if find_bytes(ln, "call") >= 0 { "METAL-SIMD-CALL" }
                        else if find_bytes(ln, "gather") >= 0 || find_bytes(ln, "scatter") >= 0 || find_bytes(ln, "index") >= 0 { "METAL-SIMD-ADDR" }
                        else if find_bytes(ln, "alias") >= 0 || find_bytes(ln, "distinct") >= 0 { "METAL-SIMD-ALIAS" }
                        else if find_bytes(ln, "branch") >= 0 || find_bytes(ln, "break") >= 0 || find_bytes(ln, "return") >= 0 { "METAL-SIMD-CTRL" }
                        else { "METAL-SIMD-SCALAR" };
                    let toff = pool.len; pool.append(tag);
                    let roff = pool.len; pool.append(ln);
                    out.push(OptFallback { line: lno, tag_off: toff, tag_len: tag.len, reason_off: roff, reason_len: ln.len });
                }
            }
        }
    };
    for i in 1..out.len {
        let key = out[i];
        var j = i - 1;
        while j >= 0 && (out[j].line > key.line ||
               (out[j].line == key.line &&
                compare(pool[out[j].tag_off..out[j].tag_off + out[j].tag_len],
                        pool[key.tag_off..key.tag_off + key.tag_len]) > 0)) {
            out[j + 1] = out[j];
            j -= 1;
        }
        out[j + 1] = key;
    }
    return lowered_cnt;
}

// `53A-FUTHARK-TUNE` / `EXP-Z3`: Parses upstream `goose check --simd-report` into sorted `OptFallback`
// rows + `<20`-token `METAL-SIMD-*` tags (honest lowering ledger — never trusts `DT_CLAIM.simd_lowered` alone!).
// Returns `(lowered_count, cmd_ok)` so compile failures fail closed instead of reporting `PASS`!
fn parse_simd_report_fallbacks(gbin: const u8[:], target: const u8[:],
                               pool: u8[>..]&, out: OptFallback[>..]&) -> i64, bool {
    var r_out: u8[>..] = [];
    var r_err: u8[>..] = [];
    let rc = run_cmd([gbin, "check", "--simd-report", target], r_out, r_err);
    var combined: u8[>..] = [];
    combined.append(r_err[..]);
    if r_out.len > 0 {
        if combined.len > 0 && combined[combined.len - 1] != '\n' { combined.push('\n'); }
        combined.append(r_out[..]);
    }
    let lowered_cnt = parse_simd_report_text(combined[..], pool, out);
    return lowered_cnt, rc == 0;
}

fn count_live_law4_tombstones(path: const u8[:] = ".gfork/sdlc.jsonl") -> i64 {
    var raw: u8[>..] = [];
    if !read_file(path, raw) || raw.len == 0 { return 0; }
    var seen_buf: u8[>..] = [];
    var seen_off: i64[>..] = [];
    var seen_len: i64[>..] = [];
    each_split(raw[..], '\n') { ln =>
        let p = find_bytes(ln, "\"id\":\"perf_lesson1:-:");
        if p >= 0 {
            let s0 = p + 6;
            let q = find_byte(ln[s0..], '"');
            if q > 0 {
                let id = ln[s0..s0 + q];
                var dup = false;
                for si in 0..seen_off.len {
                    if seen_buf[seen_off[si]..seen_off[si] + seen_len[si]] == id { dup = true; break; }
                }
                if !dup {
                    seen_off.push(seen_buf.len);
                    seen_len.push(id.len);
                    seen_buf.append(id);
                }
            }
        }
    };
    return seen_off.len;
}

// `53A-FUTHARK-TUNE` / `53C-BENCH-REAVAL-RIVALS`: Strictly advisory `<20`-tok scans
// (`METAL-XLANE`, `METAL-STLF-BANK`, `METAL-MORSEL-CARRIER`, `METAL-4K-ALIAS`).
// Never triggers hard `metal_oracle_fail` (avoids false positives on valid `permd_u32x8` sorts!).
fn collect_metal_advisories(src: const u8[:], out: (const u8[:])[>..]&) {
    out.clear();
    if find_bytes(src, "permd_u32x8") >= 0 || find_bytes(src, "vpermd") >= 0 || find_bytes(src, "vperm2i128") >= 0 {
        out.push("METAL-XLANE");
    }
    let has_2k_hist = find_bytes(src, "i64[256]") >= 0 || find_bytes(src, "u64[256]") >= 0 ||
                      find_bytes(src, "f64[256]") >= 0;
    let has_stagger = find_bytes(src, "264") >= 0 || find_bytes(src, "272") >= 0 || find_bytes(src, "stagger") >= 0;
    if has_2k_hist && !has_stagger {
        out.push("METAL-STLF-BANK");
    }
    if (find_bytes(src, "maddubs_u8_i8") >= 0 || find_bytes(src, "madd_i16") >= 0) &&
       find_bytes(src, "i16") >= 0 && find_bytes(src, "2048") < 0 && find_bytes(src, "inner < 64") < 0 {
        out.push("METAL-MORSEL-CARRIER");
    }
    // 4 KiB store-to-load aliasing hazard (power-of-2 4K stride without stagger pad).
    let has_4k_stride = find_bytes(src, "+ 4096]") >= 0 || find_bytes(src, "* 4096]") >= 0 ||
                        find_bytes(src, "stride = 4096") >= 0 || find_bytes(src, "i64[512]") >= 0 ||
                        find_bytes(src, "u64[512]") >= 0;
    if has_4k_stride && !has_stagger && find_bytes(src, "4160") < 0 && find_bytes(src, "520") < 0 {
        out.push("METAL-4K-ALIAS");
    }
}

// `54A-CAP-CONFINEMENT-STACK`: Parse GCC/Clang `-fstack-usage` `.su` lines.
// Locates `:<digits>[:<digits>]:` from the left (handles Windows `C:\...` drive colons, `(` in paths,
// and C++ `::` in param types); fails closed on corrupt byte counts (`bad_lines`) or non-`static` qualifiers.
fn parse_stack_usage_text(raw: const u8[:], pool: u8[>..]&, out: SymStackEntry[>..]&, bad_lines: i64&) -> i64 {
    var added: i64 = 0;
    each_split(raw, '\n') { line_raw =>
        let ln = gfork_pack::trim_ws(line_raw);
        if ln.len > 0 {
            let t1 = find_byte(ln, '\t');
            if t1 <= 0 {
                bad_lines += 1;
            } else {
                let rest = ln[t1 + 1..];
                let t2 = find_byte(rest, '\t');
                if t2 <= 0 {
                    bad_lines += 1;
                } else {
                    let sz_s = gfork_pack::trim_ws(rest[..t2]);
                    let qual = gfork_pack::trim_ws(rest[t2 + 1..]);
                    let bytes, ok_b = parse_int(sz_s);
                    if !ok_b || bytes < 0 {
                        bad_lines += 1;
                    } else {
                        let lhs = ln[..t1];
                        // Scan left-to-right for `:<digits>:` (plus optional `<digits>:`) separating file loc from fn sig.
                        var sig_start: i64 = -1;
                        var ci: i64 = 0;
                        while ci < lhs.len {
                            if lhs[ci] == ':' {
                                var j = ci + 1;
                                while j < lhs.len && lhs[j] >= '0' && lhs[j] <= '9' { j += 1; }
                                if j > ci + 1 && j < lhs.len && lhs[j] == ':' {
                                    var k = j + 1;
                                    while k < lhs.len && lhs[k] >= '0' && lhs[k] <= '9' { k += 1; }
                                    if k > j + 1 && k < lhs.len && lhs[k] == ':' {
                                        sig_start = k + 1;
                                        break;
                                    }
                                    sig_start = j + 1;
                                    break;
                                }
                            }
                            ci += 1;
                        }
                        var fnm = if sig_start >= 0 && sig_start < lhs.len { gfork_pack::trim_ws(lhs[sig_start..]) } else { gfork_pack::trim_ws(lhs) };
                        let lp = find_byte(fnm, '(');
                        if lp > 0 { fnm = gfork_pack::trim_ws(fnm[..lp]); }
                        var last_sp: i64 = -1;
                        for si in 0..fnm.len { if fnm[si] == ' ' || fnm[si] == '*' { last_sp = si; } }
                        if last_sp >= 0 && last_sp + 1 < fnm.len { fnm = fnm[last_sp + 1..]; }
                        if fnm.len == 0 {
                            bad_lines += 1;
                        } else {
                            let off = pool.len;
                            pool.append(fnm);
                            out.push(SymStackEntry {
                                name_off: off, name_len: fnm.len, bytes: bytes,
                                is_dynamic: qual != "static",
                            });
                            added += 1;
                        }
                    }
                }
            }
        }
    };
    return added;
}

// Compute exact Goose C codegen symbol (`src/codegen_types.h:385-402`):
//   bare `foo` -> `foo_g`; namespaced `ns::foo` -> `ns_foo_g<ns.len>` (with `#` -> `_`).
fn goose_c_sym_base(cg_name: const u8[:], out: u8[>..]&) {
    out.clear();
    let sep = find_bytes(cg_name, "::");
    if sep > 0 {
        let ns = cg_name[..sep];
        let leaf = cg_name[sep + 2..];
        out.append(ns);
        out.push('_');
        for b in leaf { out.push(if b == '#' { '_' } else { b }); }
        format(out, "_g", ns.len);
    } else {
        for b in cg_name { out.push(if b == '#' { '_' } else { b }); }
        out.append("_g");
    }
}

// Strip optional Goose C specialization/codegen suffixes (`_simd<N>`, `_er`, `_<digits>`) from an `.su` symbol.
pure fn strip_goose_c_suffix(su_name: const u8[:]) -> const u8[:] {
    var end = su_name.len;
    // Strip `_simd<digits>`.
    let sp = find_bytes(su_name[..end], "_simd");
    if sp > 0 && sp + 5 < end {
        var all_d = true;
        for i in (sp + 5)..end { if su_name[i] < '0' || su_name[i] > '9' { all_d = false; break; } }
        if all_d { end = sp; }
    }
    // Strip `_er`.
    if end > 3 && ends_with(su_name[..end], "_er") { end -= 3; }
    // Strip `_<digits>` unique disambiguator (e.g. `leaf_g_2` -> `leaf_g`).
    var us: i64 = end - 1;
    while us > 0 && su_name[us] >= '0' && su_name[us] <= '9' { us -= 1; }
    if us > 0 && us + 1 < end && su_name[us] == '_' { end = us; }
    return su_name[..end];
}

// 3-color iterative DFS over `DT_CALL_EDGE` + `-fstack-usage` frames (O(V+E+|su|), fail-closed on
// cycles, dynamic/non-static frames, corrupt `.su` lines, unmatched target fns, or >budget).
fn run_stack_frame_audit(cg: const SymCallGraph&, cg_names: const u8[:],
                         su_pool: const u8[:], su_entries: const SymStackEntry[:],
                         bad_su_lines: i64, max_stack_bytes: i64, worst_fn_out: u8[>..]&) -> SymStackAudit {
    worst_fn_out.clear();
    var res = SymStackAudit {
        enabled: true, ok: false, max_stack_bytes: max_stack_bytes,
        worst_bytes: 0, cycles: 0, dynamic_frames: 0, su_entries: su_entries.len,
    };
    let n = cg.fn_name_off.len;
    // Build O(1) hash map from canonical Goose C symbol (and exact `cg_name`) -> `DT_FN` index list.
    var sym_keys: u8[>..] = [];
    var sym_koff: i64[>..] = [];
    var sym_klen: i64[>..] = [];
    var sym_fidx: i64[>..] = [];
    var sym_next: i64[>..] = [];
    var sym_heads = dictionary<u64, i64> {};
    var cbuf: u8[>..] = [];
    var target_fn_count: i64 = 0;
    for fi in 0..n {
        if cg.fn_in_target[fi] != 0 { target_fn_count += 1; }
        if cg.fn_name_len[fi] <= 0 { continue; }
        let fnm = cg_names[cg.fn_name_off[fi]..cg.fn_name_off[fi] + cg.fn_name_len[fi]];
        goose_c_sym_base(fnm, cbuf);
        // Key 1: exact Goose C mangled base (`leaf_g`, `ns_fn_g2`).
        let id1 = sym_fidx.len;
        sym_koff.push(sym_keys.len); sym_klen.push(cbuf.len); sym_fidx.push(fi);
        sym_keys.append(cbuf[..]);
        let h1 = fnv1a_64(cbuf[..]);
        sym_next.push(sym_heads.get(h1) ?? -1);
        let _ = sym_heads.insert(h1, id1);
        // Key 2: exact Goose/extern name (`leaf`, `main`) for direct C/extern `.su` entries.
        let id2 = sym_fidx.len;
        sym_koff.push(sym_keys.len); sym_klen.push(fnm.len); sym_fidx.push(fi);
        sym_keys.append(fnm);
        let h2 = fnv1a_64(fnm);
        sym_next.push(sym_heads.get(h2) ?? -1);
        let _ = sym_heads.insert(h2, id2);
    }

    var own_bytes: i64[>..] = []; own_bytes.resize(n, 0);
    var fn_matched: u8[>..] = []; fn_matched.resize(n, 0);
    for se in su_entries {
        let snm = su_pool[se.name_off..se.name_off + se.name_len];
        if se.is_dynamic { res.dynamic_frames += 1; }
        if se.bytes > res.worst_bytes {
            res.worst_bytes = se.bytes;
            worst_fn_out.clear(); worst_fn_out.append(snm);
        }
        let sbase = strip_goose_c_suffix(snm);
        var cur = sym_heads.get(fnv1a_64(sbase)) ?? -1;
        while cur >= 0 {
            let k = sym_keys[sym_koff[cur]..sym_koff[cur] + sym_klen[cur]];
            if k == sbase {
                let fi = sym_fidx[cur];
                if se.bytes > own_bytes[fi] { own_bytes[fi] = se.bytes; }
                fn_matched[fi] = 1;
            }
            cur = sym_next[cur];
        }
        if sbase != snm {
            var cur2 = sym_heads.get(fnv1a_64(snm)) ?? -1;
            while cur2 >= 0 {
                let k = sym_keys[sym_koff[cur2]..sym_koff[cur2] + sym_klen[cur2]];
                if k == snm {
                    let fi = sym_fidx[cur2];
                    if se.bytes > own_bytes[fi] { own_bytes[fi] = se.bytes; }
                    fn_matched[fi] = 1;
                }
                cur2 = sym_next[cur2];
            }
        }
    }
    var matched_target_fns: i64 = 0;
    for fi in 0..n { if cg.fn_in_target[fi] != 0 && fn_matched[fi] != 0 { matched_target_fns += 1; } }

    // Build CSR-style adjacency list for O(V + E) iterative 3-color DFS.
    var head: i64[>..] = []; head.resize(n, -1);
    let m = cg.edge_from.len;
    var next_e: i64[>..] = []; next_e.resize(m, -1);
    for ei in 0..m {
        let u = cg.edge_from[ei];
        next_e[ei] = head[u];
        head[u] = ei;
    }
    var color: u8[>..] = []; color.resize(n, 0);
    var memo: i64[>..] = []; memo.resize(n, 0);
    var best_child: i64[>..] = []; best_child.resize(n, 0);
    var stk_u: i64[>..] = [];
    var stk_e: i64[>..] = [];
    for root in 0..n {
        if cg.fn_in_target[root] == 0 || color[root] != 0 { continue; }
        color[root] = 1;
        best_child[root] = 0;
        stk_u.push(root);
        stk_e.push(head[root]);
        while stk_u.len > 0 {
            let top = stk_u.len - 1;
            let u = stk_u[top];
            let ei = stk_e[top];
            if ei >= 0 {
                stk_e[top] = next_e[ei];
                let v = cg.edge_to[ei];
                if color[v] == 1 {
                    res.cycles += 1;
                    if worst_fn_out.len == 0 && cg.fn_name_len[v] > 0 {
                        worst_fn_out.append(cg_names[cg.fn_name_off[v]..cg.fn_name_off[v] + cg.fn_name_len[v]]);
                    }
                } else if color[v] == 0 {
                    color[v] = 1;
                    best_child[v] = 0;
                    stk_u.push(v);
                    stk_e.push(head[v]);
                } else {
                    if memo[v] > best_child[u] { best_child[u] = memo[v]; }
                }
            } else {
                color[u] = 2;
                let max_cap: i64 = 9000000000000000000;
                let tot = if best_child[u] > 0 && own_bytes[u] > max_cap - best_child[u] { max_cap } else { own_bytes[u] + best_child[u] };
                memo[u] = tot;
                if tot > res.worst_bytes {
                    res.worst_bytes = tot;
                    if cg.fn_name_len[u] > 0 {
                        worst_fn_out.clear();
                        worst_fn_out.append(cg_names[cg.fn_name_off[u]..cg.fn_name_off[u] + cg.fn_name_len[u]]);
                    }
                }
                let _ = stk_u.pop();
                let _ = stk_e.pop();
                if stk_u.len > 0 {
                    let p = stk_u[stk_u.len - 1];
                    if tot > best_child[p] { best_child[p] = tot; }
                }
            }
        }
    }
    let target_cov_ok = (target_fn_count == 0 || matched_target_fns > 0);
    res.ok = res.su_entries > 0 && bad_su_lines == 0 && target_cov_ok &&
             res.cycles == 0 && res.dynamic_frames == 0 && res.worst_bytes <= max_stack_bytes;
    return res;
}

fn collect_stack_usage_files(gbin: const u8[:], target: const u8[:], su_dir: const u8[:],
                             su_pool: u8[>..]&, su_entries: SymStackEntry[>..]&, bad_lines: i64&) -> bool {
    if su_dir.len > 0 {
        if is_dir(su_dir) {
            var listing: u8[>..] = [];
            if !list_dir(su_dir, listing) { return false; }
            each_split(listing[..], '\n') { nm =>
                if nm.len >= 4 && ends_with(nm, ".su") {
                    var fp: u8[>..] = [];
                    format(fp, su_dir, "/", nm);
                    var raw: u8[>..] = [];
                    if read_file(fp[..], raw) {
                        let _ = parse_stack_usage_text(raw[..], su_pool, su_entries, bad_lines);
                    }
                }
            };
            return su_entries.len > 0;
        }
        var raw: u8[>..] = [];
        if !read_file(su_dir, raw) { return false; }
        return parse_stack_usage_text(raw[..], su_pool, su_entries, bad_lines) > 0;
    }
    // Auto-emit C and compile with `-fstack-usage` into a scratch dir, then clean up.
    var td = temp_dir();
    if td.len == 0 { td.append("."); }
    var work: u8[>..] = [];
    format(work, td[..], "/gs_sym_su_", pid());
    let _ = make_dir(work[..]);
    var cpath: u8[>..] = []; format(cpath, work[..], "/prog.c");
    var opath: u8[>..] = []; format(opath, work[..], "/prog.o");
    var supath: u8[>..] = []; format(supath, work[..], "/prog.su");
    var out: u8[>..] = []; var err: u8[>..] = [];
    let rc_c = run_cmd([gbin, "-o", cpath[..], "--standalone", target], out, err);
    var ok = false;
    if rc_c == 0 {
        var rc_cc = run_cmd(["clang", "-c", "-O2", "-fstack-usage", "-o", opath[..], cpath[..]], out, err);
        if rc_cc != 0 {
            rc_cc = run_cmd(["gcc", "-c", "-O2", "-fstack-usage", "-o", opath[..], cpath[..]], out, err);
        }
        if rc_cc == 0 {
            var raw: u8[>..] = [];
            if read_file(supath[..], raw) {
                ok = parse_stack_usage_text(raw[..], su_pool, su_entries, bad_lines) > 0;
            }
        }
    }
    let _ = delete_file(cpath[..]);
    let _ = delete_file(opath[..]);
    let _ = delete_file(supath[..]);
    let _ = delete_dir(work[..]);
    return ok;
}

// `54A-REPLAY-DDMIN-FLAGGER`: Deterministic runtime-to-code join over `trace_ir::collect_trace_flags` + `GFTBLv1` + MCA + fallbacks.
fn sympathy_join(log: const trace_ir::TraceLog&, target: const u8[:], budget_p999_ns: u64, tail_min_ns: u64,
                 names: const u8[:], asm_results: const SymAsmFn[:], fallbacks: const OptFallback[:],
                 fn_effs: const SymFnEff[:], n_split64: i64, stlf_hits: i64,
                 flag_pool: u8[>..]&, flags_out: trace_ir::TraceFlag[>..]&) -> i64 {
    let _, _ = trace_ir::collect_trace_flags(log, budget_p999_ns, tail_min_ns, flag_pool, flags_out);
    for fi in 0..flags_out.len {
        let fpath = flag_pool[flags_out[fi].file_off..flags_out[fi].file_off + flags_out[fi].file_len];
        let ffunc = flag_pool[flags_out[fi].func_off..flags_out[fi].func_off + flags_out[fi].func_len];
        let on_target = target.len == 0 || trace_ir::path_matches_target(fpath, target);
        if !on_target { continue; }
        var matched = false;
        for ar in asm_results {
            let anm = names[ar.name_off..ar.name_off + ar.name_len];
            if trace_ir::func_short_eq(anm, ffunc) {
                if !ar.dsb_safe {
                    flags_out[fi].fix_class = "METAL-DSB"; flags_out[fi].patch_kind = "shrink_dsb_loop";
                    matched = true; break;
                }
                if ar.jcc_32b_cliffs > 0 {
                    flags_out[fi].fix_class = "METAL-JCC32"; flags_out[fi].patch_kind = "jcc_align";
                    matched = true; break;
                }
                if ar.stack_ratio > 0.15 {
                    flags_out[fi].fix_class = "W8:alloc_stack_spill"; flags_out[fi].patch_kind = "hoist_scratch";
                    matched = true; break;
                }
            }
        }
        if !matched && flags_out[fi].line > 0 {
            for fb in fallbacks {
                if fb.line == flags_out[fi].line {
                    flags_out[fi].fix_class = "METAL-SIMD-FALLBACK"; flags_out[fi].patch_kind = "fix_simd_loop";
                    matched = true; break;
                }
            }
        }
        if !matched {
            for fe in fn_effs {
                let enm = names[fe.name_off..fe.name_off + fe.name_len];
                if trace_ir::func_short_eq(enm, ffunc) ||
                   (ffunc.len == 0 && flags_out[fi].line > 0 && fe.line == flags_out[fi].line) {
                    let fc, pk, ok = trace_ir::classify_eff_fix(fe.eff_mask, EF_BLOCKING, EF_ALLOC, EF_ABORT);
                    if ok {
                        flags_out[fi].fix_class = fc; flags_out[fi].patch_kind = pk;
                        matched = true;
                    }
                    break;
                }
            }
        }
        if !matched && !flags_out[fi].has_fault && n_split64 > 0 {
            flags_out[fi].fix_class = "R1:SPLIT64"; flags_out[fi].patch_kind = "align_struct_64b"; matched = true;
        }
        if !matched && !flags_out[fi].has_fault && stlf_hits > 0 {
            flags_out[fi].fix_class = "R2:STLF"; flags_out[fi].patch_kind = "align_store_load_width";
        }
    }
    return flags_out.len;
}

fn main() {
    let av = args();
    var target: u8[>..] = [];
    var prof_path: u8[>..] = [];
    var trace_in_path: u8[>..] = [];
    var profile_cmd: u8[>..] = [];
    var su_dir_path: u8[>..] = [];
    var asm_fns_cli: (const u8[:])[>..] = [];
    var as_json = false;
    var as_oneline = false;
    var self_test = false;
    var use_asm = false;
    var verify_gates = false;
    var fail_vec = false;
    var fail_metal_oracle = false;
    var stack_audit = false;
    var max_stack_bytes: i64 = 65536;
    var max_fallbacks: i64 = -1;
    var budget_p999_ns: u64 = 0;
    var tail_min_ns: u64 = 0;
    var dsb_max: i64 = gfork_pack::DEFAULT_DSB_MAX_BYTES;
    var max_hot: i64 = 64;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help {
            print("usage: goose run tools/sympathy.goose -- <file.goose> [--format=text|json|agent|oneline|--json] [--profile=<jsonl>] [--trace-in=<trace.jsonl>] [--budget-p999-ns=<ns>] [--tail-min-ns=<ns>] [--profile-cmd=<bin args>] [--asm] [--asm-fn=<name>] [--verify-gates] [--fail-on-vec-missed] [--fail-metal-oracle] [--stack-audit] [--max-stack-bytes=65536] [--su-dir=<path>] [--max-fallbacks=<N>] [--dsb-max-bytes=4096] [--max-hot-bytes=64]");
            return;
        }
        if cf == cli::CommonFlag.FormatJson { as_json = true; as_oneline = false; i += 1; continue; }
        if cf == cli::CommonFlag.FormatAgent || a == "--format=oneline" { as_oneline = true; as_json = false; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { as_json = false; as_oneline = false; i += 1; continue; }
        if cf == cli::CommonFlag.SelfTest { self_test = true; i += 1; continue; }
        if a == "--asm" { use_asm = true; i += 1; continue; }
        if a == "--verify-gates" { verify_gates = true; i += 1; continue; }
        if a == "--fail-on-vec-missed" { verify_gates = true; fail_vec = true; i += 1; continue; }
        if a == "--fail-metal-oracle" { fail_metal_oracle = true; i += 1; continue; }
        if a == "--stack-audit" { stack_audit = true; i += 1; continue; }
        if starts_with(a, "--max-stack-bytes=") {
            let v, ok = parse_int(a[18..]);
            if !ok || v <= 0 { eprint("sympathy: --max-stack-bytes requires positive integer"); exit(2); }
            max_stack_bytes = v; stack_audit = true; i += 1; continue;
        }
        if starts_with(a, "--su-dir=") {
            if a.len <= 9 { eprint("sympathy: --su-dir requires a non-empty path"); exit(2); }
            su_dir_path.clear(); su_dir_path.append(a[9..]); stack_audit = true; i += 1; continue;
        }
        if starts_with(a, "--max-fallbacks=") {
            let v, ok = parse_int(a[16..]);
            if !ok || v < 0 { eprint("sympathy: --max-fallbacks requires non-negative integer"); exit(2); }
            max_fallbacks = v;
            i += 1; continue;
        }
        if starts_with(a, "--asm-fn=") { use_asm = true; asm_fns_cli.push(a[9..]); i += 1; continue; }
        if starts_with(a, "--profile-cmd=") { profile_cmd.clear(); profile_cmd.append(a[14..]); i += 1; continue; }
        if starts_with(a, "--profile=") { prof_path.clear(); prof_path.append(a[10..]); i += 1; continue; }
        if a == "--profile" {
            if i + 1 >= av.len { eprint("sympathy: --profile requires a file path"); exit(2); }
            prof_path.clear(); prof_path.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--trace-in=") {
            if a.len <= 11 { eprint("sympathy: --trace-in requires a non-empty file path"); exit(2); }
            trace_in_path.clear(); trace_in_path.append(a[11..]); i += 1; continue;
        }
        if a == "--trace-in" {
            if i + 1 >= av.len || av[i + 1].len == 0 { eprint("sympathy: --trace-in requires a non-empty file path"); exit(2); }
            trace_in_path.clear(); trace_in_path.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--budget-p999-ns=") {
            let v, ok = parse_int(a[17..]);
            if !ok || v < 0 { eprint("sympathy: --budget-p999-ns requires non-negative integer"); exit(2); }
            budget_p999_ns = v as! u64; i += 1; continue;
        }
        if a == "--budget-p999-ns" {
            if i + 1 >= av.len { eprint("sympathy: --budget-p999-ns requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("sympathy: --budget-p999-ns requires non-negative integer"); exit(2); }
            budget_p999_ns = v as! u64; i += 2; continue;
        }
        if starts_with(a, "--tail-min-ns=") {
            let v, ok = parse_int(a[14..]);
            if !ok || v < 0 { eprint("sympathy: --tail-min-ns requires non-negative integer"); exit(2); }
            tail_min_ns = v as! u64; i += 1; continue;
        }
        if a == "--tail-min-ns" {
            if i + 1 >= av.len { eprint("sympathy: --tail-min-ns requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("sympathy: --tail-min-ns requires non-negative integer"); exit(2); }
            tail_min_ns = v as! u64; i += 2; continue;
        }
        if starts_with(a, "--dsb-max-bytes=") {
            let v, ok = parse_int(a[16..]);
            if ok && v > 0 { dsb_max = v; }
            i += 1; continue;
        }
        if starts_with(a, "--max-hot-bytes=") {
            let v, ok = parse_int(a[16..]);
            if ok && v > 0 { max_hot = v; }
            i += 1; continue;
        }
        if starts_with(a, "-") {
            eprint("sympathy: unknown option `", a, "`");
            exit(2);
        }
        if target.len == 0 { target.append(a); }
        i += 1;
    }
    if self_test {
        var sp: u8[>..] = [];
        var sfb: OptFallback[>..] = [];
        let low_c = parse_simd_report_text("foo.goose:12: simd for: lowered\nfoo.goose:24: simd for: not lowered (reduction)\n", sp, sfb);
        assert(low_c == 1 && sfb.len == 1 && sfb[0].line == 24);
        var sadv: (const u8[:])[>..] = [];
        collect_metal_advisories("let x = permd_u32x8(a, b); var h: i64[256] = [0; 256];", sadv);
        assert(sadv.len == 2);
        // Verify CHR root-cause collapse (`W5` -> `W4,W1` -> `W3,W10`; `W7` -> `W6,W10`).
        let rc1, cs1 = collapse_root_causes(16 | 8 | 1 | 4 | 512);
        assert(rc1 == 16 && cs1 == (8 | 1 | 4 | 512));
        let rc2, cs2 = collapse_root_causes(64 | 32 | 512);
        assert(rc2 == 64 && cs2 == (32 | 512));
        let rc3, cs3 = collapse_root_causes(2 | 128);
        assert(rc3 == (2 | 128) && cs3 == 0);
        // Verify `sympathy_join`: 0 flags on clean trace, skips missing `file_len == 0`, classifies `EF_ALLOC`.
        var tj = trace_ir::TraceLog {};
        trace_ir::init_flight_ring(tj, 64);
        trace_ir::record_loc(tj, 1000, 1, 1, 1, trace_ir::EventKind.Call, "w", "", "ok", true, 0, 0, 0, 500,
                             SrcLoc { file: "app.goose", line: 10, func: "hot_alloc" });
        var st_names: u8[>..] = []; st_names.append("hot_alloc");
        let st_effs: SymFnEff[1] = [SymFnEff { name_off: 0, name_len: 9, line: 10, eff_mask: EF_ALLOC }];
        let no_asm: SymAsmFn[0] = [];
        var fpool: u8[>..] = [];
        var tfl: trace_ir::TraceFlag[>..] = [];
        assert(sympathy_join(tj, "app.goose", 5000, 0, st_names[..], no_asm[..], sfb[..], st_effs[..], 0, 0, fpool, tfl) == 0);
        trace_ir::record(tj, 2000, 2, 1, 2, trace_ir::EventKind.Fault, "w", "", "no_loc", 0, 0, 0, 99000);
        assert(sympathy_join(tj, "app.goose", 5000, 0, st_names[..], no_asm[..], sfb[..], st_effs[..], 0, 0, fpool, tfl) == 0);
        trace_ir::record_loc(tj, 3000, 3, 1, 3, trace_ir::EventKind.Call, "w", "", "slow", true, 0, 0, 0, 9000,
                             SrcLoc { file: "app.goose", line: 10, func: "hot_alloc" });
        assert(sympathy_join(tj, "app.goose", 5000, 0, st_names[..], no_asm[..], sfb[..], st_effs[..], 0, 0, fpool, tfl) == 1 &&
               tfl[0].fix_class == "ALLOC_ON_HOT_PATH");
        // Verify `54A-CAP-CONFINEMENT-STACK` `.su` parser (Windows drive + C++ `::`) + Goose C mangling + DAG + cycle + corrupt-line rejection.
        var su_p: u8[>..] = [];
        var su_e: SymStackEntry[>..] = [];
        var su_bad: i64 = 0;
        let su_n = parse_stack_usage_text("C:\\src\\a.c:10:1:fn_a_g\t100\tstatic\n/tmp/b.cpp:20:5:void ns_fn_b_g2(std::string)\t200\tstatic\n/tmp/c.c:30:1:fn_c_g_3\t50\tstatic\n", su_p, su_e, su_bad);
        assert(su_n == 3 && su_bad == 0 && su_e[0].bytes == 100 && !su_e[0].is_dynamic && su_p[su_e[1].name_off..su_e[1].name_off + su_e[1].name_len] == "ns_fn_b_g2");
        var cg_nm: u8[>..] = [];
        var cg_t = SymCallGraph {};
        cg_t.fn_name_off.push(0); cg_t.fn_name_len.push(4); cg_t.fn_in_target.push(1); cg_nm.append("fn_a");
        cg_t.fn_name_off.push(4); cg_t.fn_name_len.push(8); cg_t.fn_in_target.push(1); cg_nm.append("ns::fn_b");
        cg_t.fn_name_off.push(12); cg_t.fn_name_len.push(4); cg_t.fn_in_target.push(1); cg_nm.append("fn_c");
        cg_t.edge_from.push(0); cg_t.edge_to.push(1);
        cg_t.edge_from.push(1); cg_t.edge_to.push(2);
        var wf: u8[>..] = [];
        let sa_ok = run_stack_frame_audit(cg_t, cg_nm[..], su_p[..], su_e[..], 0, 512, wf);
        assert(sa_ok.ok && sa_ok.worst_bytes == 350 && sa_ok.cycles == 0 && wf[..] == "fn_a");
        let sa_ov = run_stack_frame_audit(cg_t, cg_nm[..], su_p[..], su_e[..], 0, 300, wf);
        assert(!sa_ov.ok && sa_ov.worst_bytes == 350);
        // Corrupt `.su` line must fail closed even when other entries are valid.
        let _ = parse_stack_usage_text("/tmp/bad.c:1:1:bad_g\t-5\tstatic\n", su_p, su_e, su_bad);
        assert(su_bad == 1 && !run_stack_frame_audit(cg_t, cg_nm[..], su_p[..], su_e[..], su_bad, 65536, wf).ok);
        cg_t.edge_from.push(2); cg_t.edge_to.push(0);
        let sa_cyc = run_stack_frame_audit(cg_t, cg_nm[..], su_p[..], su_e[..], 0, 65536, wf);
        assert(!sa_cyc.ok && sa_cyc.cycles >= 1);
        let _ = parse_stack_usage_text("/tmp/d.c:40:1:dyn_fn_g\t64\tdynamic\n", su_p, su_e, su_bad);
        let sa_dyn = run_stack_frame_audit(cg_t, cg_nm[..], su_p[..], su_e[..], 0, 65536, wf);
        assert(!sa_dyn.ok && sa_dyn.dynamic_frames == 1);
        let st_pay = "{\"schema\":\"gfork.utilization.v1\",\"self_test\":true,\"ok\":true}";
        var skey: u8[>..] = [];
        cas::key_hex("sympathy_st1", st_pay, skey);
        let _ = cas::put_receipt(skey[..], "sympathy", true, st_pay);
        if as_json { print(st_pay); }
        else { print("sympathy --self-test: PASS (simd_report parser + METAL-XLANE/STLF + CHR collapse ok)"); }
        return;
    }
    if target.len == 0 {
        eprint("usage: goose run tools/sympathy.goose -- <file.goose> [--format=text|json] [--profile=<jsonl>] [--asm] [--verify-gates] [--fail-on-vec-missed]");
        exit(2);
    }
    var src: u8[>..] = [];
    if !read_file(target[..], src) {
        eprint("sympathy: cannot read `", target[..], "`");
        exit(1);
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);

    var names: u8[>..] = [];
    var structs: SymStructInfo[>..] = [];
    var hot_fns: (const u8[:])[>..] = [];
    var hot_fn_names: u8[>..] = [];
    var fn_effs: SymFnEff[>..] = [];
    var call_graph = SymCallGraph {};
    let refl_ok = run_slab_reflection(gbin[..], target[..], names, structs, hot_fns, hot_fn_names, fn_effs, call_graph);
    var sa_res = SymStackAudit { enabled: false, ok: true, max_stack_bytes: max_stack_bytes, .. };
    var sa_worst_fn: u8[>..] = [];
    if stack_audit {
        var su_pool: u8[>..] = [];
        var su_entries: SymStackEntry[>..] = [];
        var su_bad: i64 = 0;
        let _ = collect_stack_usage_files(gbin[..], target[..], su_dir_path[..], su_pool, su_entries, su_bad);
        sa_res = run_stack_frame_audit(call_graph, names[..], su_pool[..], su_entries[..], su_bad, max_stack_bytes, sa_worst_fn);
        if !refl_ok { sa_res.ok = false; }
    }
    let stlf_hits = detect_stlf_mismatches(src[..]);

    // R4 (CP-189a): Optional local `.gfork/local/metal_profile.json` STLB cliff check.
    var metal_buf: u8[>..] = [];
    var stlb_cliff_cyc: f64 = 0.0;
    if read_file(".gfork/local/metal_profile.json", metal_buf) {
        let sc, ok_sc = parse_json_f64(metal_buf[..], "\"stlb_cliff_cyc\":");
        if ok_sc { stlb_cliff_cyc = sc; }
    }

    var asm_results: SymAsmFn[>..] = [];
    if use_asm {
        for fnm in asm_fns_cli { inspect_asm_mca(gbin[..], target[..], fnm, dsb_max, names, asm_results); }
        if asm_fns_cli.len == 0 {
            for fnm in hot_fns { inspect_asm_mca(gbin[..], target[..], fnm, dsb_max, names, asm_results); }
        }
    }

    var gates_json: u8[>..] = [];
    var gates_json_valid = false;
    var gates_ok = true;
    var simd_lowered: i64 = 0;
    var simd_not_lowered: i64 = 0;
    var simd_lane_calls: i64 = 0;
    var simd_rep_ran = false;
    var simd_rep_ok = true;
    var simd_rep_comb: u8[>..] = [];
    if verify_gates {
        var gerr: u8[>..] = [];
        var gav: (const u8[:])[>..] = [gbin[..], "asm", "--verify-gates", "--format=json"];
        if fail_vec { gav.push("--fail-on-vec-missed"); }
        gav.push(target[..]);
        let grc = run_cmd(gav[..], gates_json, gerr);
        let gtrim = gfork_pack::trim_ws(gates_json[..]);
        var verdict_pass = false;
        if gtrim.len > 0 && gtrim[0] == '{' {
            var jr = json::reader(gtrim);
            var vbuf: u8[>..] = [];
            json::each_member(jr) { key =>
                if key == "verdict" {
                    vbuf.clear();
                    if json::read_string(jr, vbuf) == "PASS" { verdict_pass = true; }
                } else { json::skip(jr); }
            };
            gates_json_valid = json::finish(jr);
        }
        // Single `--simd-report` spawn (`53A-VERIF-FLOW-PERF`): reused below by `parse_simd_report_text`!
        var sout: u8[>..] = [];
        var serr: u8[>..] = [];
        let sav: (const u8[:])[4] = [gbin[..], "check", "--simd-report", target[..]];
        let rc_s = run_cmd(sav[..], sout, serr);
        simd_rep_ran = true;
        simd_rep_ok = (rc_s == 0);
        simd_rep_comb.append(serr[..]);
        if sout.len > 0 {
            if simd_rep_comb.len > 0 && simd_rep_comb[simd_rep_comb.len - 1] != '\n' { simd_rep_comb.push('\n'); }
            simd_rep_comb.append(sout[..]);
        }
        each_split(serr[..], '\n') { sln =>
            if find_bytes(sln, ": simd for: lowered") >= 0 { simd_lowered += 1; }
            else if find_bytes(sln, ": simd for: not lowered") >= 0 { simd_not_lowered += 1; }
            else if find_bytes(sln, ": simd for: a call per lane") >= 0 { simd_lane_calls += 1; }
        };
        gates_ok = (grc == 0) && gates_json_valid && verdict_pass && (!fail_vec || (rc_s == 0 && simd_not_lowered == 0));
    }

    var prof_recs: u8[>..] = [];
    let has_prof = prof_path.len > 0 && read_file(prof_path[..], prof_recs);

    var n_hot_warns: i64 = 0;
    var n_split64_warns: i64 = 0;
    for s in structs {
        if s.is_hot && s.alloc_bytes > max_hot { n_hot_warns += 1; }
        if s.is_hot && s.split64_hits > 0 { n_split64_warns += s.split64_hits; }
    }
    var n_dsb_warns: i64 = 0;
    var n_jcc_cliffs: i64 = 0;
    var max_stack_ratio: f64 = 0.0;
    var max_dep_pct: f64 = 0.0;
    var max_code_bytes: i64 = 0;
    for ar in asm_results {
        if !ar.dsb_safe { n_dsb_warns += 1; }
        n_jcc_cliffs += ar.jcc_32b_cliffs;
        if ar.stack_ratio > max_stack_ratio { max_stack_ratio = ar.stack_ratio; }
        if ar.dep_cycles_pct > max_dep_pct { max_dep_pct = ar.dep_cycles_pct; }
        if ar.code_bytes > max_code_bytes { max_code_bytes = ar.code_bytes; }
    }

    // CP-199: Optional `--profile-cmd` empirical runtime probe + universal W1..W10 waste classifier (`gfork.utilization.v1`).
    var prof_wall_ms: f64 = 0.0;
    var prof_rc: i64 = 0;
    var prof_ran = false;
    var prof_ipc: f64 = 0.0;
    var prof_brmiss_pct: f64 = 0.0;
    var prof_l1i_mpki: f64 = 0.0;
    var prof_dtlb_mpki: f64 = 0.0;
    var prof_ctx_sw: f64 = 0.0;
    var prof_brmiss_ok = false;
    var prof_page_faults: f64 = 0.0;
    if profile_cmd.len > 0 {
        var cmd_parts: (const u8[:])[>..] = [];
        each_split(profile_cmd[..], ' ') { tok =>
            if tok.len > 0 { cmd_parts.push(tok); }
        };
        if cmd_parts.len > 0 {
            var pout: u8[>..] = [];
            var perr: u8[>..] = [];
            var t0 = clock();
            if TARGET_OS == "linux" {
                // CP-203: Expand `perf stat` with L1i/dTLB/ctx-sw/page-faults (graceful fallback on KVM!).
                var pav: (const u8[:])[>..] = [
                    "perf", "stat", "-x,", "-e",
                    "cycles,instructions,branch-misses,branches,L1-icache-load-misses,dTLB-load-misses,context-switches,page-faults"
                ];
                for cp in cmd_parts { pav.push(cp); }
                prof_rc = run_cmd(pav[..], pout, perr);
                let ext_unsup = find_bytes(perr[..], "not supported") >= 0 ||
                                find_bytes(perr[..], "event syntax error") >= 0 ||
                                find_bytes(perr[..], "invalid or unsupported event") >= 0 ||
                                find_bytes(perr[..], "unsupported event") >= 0;
                if ext_unsup && prof_rc != 0 {
                    pout.clear(); perr.clear();
                    var pav4: (const u8[:])[>..] = ["perf", "stat", "-x,", "-e", "cycles,instructions,branch-misses,branches"];
                    for cp in cmd_parts { pav4.push(cp); }
                    t0 = clock();
                    prof_rc = run_cmd(pav4[..], pout, perr);
                }
                let perf_missing = prof_rc == 127 || prof_rc < 0 ||
                                   find_bytes(perr[..], "perf_event_paranoid") >= 0 ||
                                   find_bytes(perr[..], "not found") >= 0;
                if perf_missing {
                    // Fallback directly to command only when `perf` itself is unavailable or denied.
                    t0 = clock();
                    prof_rc = run_cmd(cmd_parts[..], pout, perr);
                } else {
                    var cyc_v: f64 = 0.0;
                    var ins_v: f64 = 0.0;
                    var br_v: f64 = 0.0;
                    var brm_v: f64 = 0.0;
                    var l1i_v: f64 = 0.0;
                    var dtlb_v: f64 = 0.0;
                    each_split(perr[..], '\n') { pln =>
                        let c1 = find_byte(pln, ',');
                        if c1 > 0 {
                            let val, okv = parse_flt(pln[..c1]);
                            if okv {
                                if find_bytes(pln, ",cycles") >= 0 { cyc_v = val; }
                                else if find_bytes(pln, ",instructions") >= 0 { ins_v = val; }
                                else if find_bytes(pln, ",branch-misses") >= 0 { brm_v = val; }
                                else if find_bytes(pln, ",branches") >= 0 { br_v = val; }
                                else if find_bytes(pln, ",L1-icache-load-misses") >= 0 { l1i_v = val; }
                                else if find_bytes(pln, ",dTLB-load-misses") >= 0 { dtlb_v = val; }
                                else if find_bytes(pln, ",context-switches") >= 0 { prof_ctx_sw = val; }
                                else if find_bytes(pln, ",page-faults") >= 0 { prof_page_faults = val; }
                            }
                        }
                    };
                    if cyc_v > 0.0 && ins_v > 0.0 { prof_ipc = ins_v / cyc_v; }
                    if br_v > 0.0 && brm_v >= 0.0 { prof_brmiss_pct = (brm_v * 100.0) / br_v; prof_brmiss_ok = true; }
                    if ins_v > 0.0 && l1i_v > 0.0 { prof_l1i_mpki = (l1i_v * 1000.0) / ins_v; }
                    if ins_v > 0.0 && dtlb_v > 0.0 { prof_dtlb_mpki = (dtlb_v * 1000.0) / ins_v; }
                }
            } else {
                prof_rc = run_cmd(cmd_parts[..], pout, perr);
            }
            prof_wall_ms = (clock() - t0) * 1000.0;
            prof_ran = true;
        }
    }

    // Classify W1..W10 universal waste bitmask (bit0=W1..bit9=W10).
    let nofile_v, ok_nf = parse_json_i64(metal_buf[..], "\"rlimit_nofile\":");
    var waste_mask: u32 = 0;
    if n_dsb_warns > 0 || max_code_bytes > 16384 || n_jcc_cliffs > 0 || prof_l1i_mpki > 20.0 { waste_mask |= 1; } // W1 Frontend/DSB/L1i
    if prof_brmiss_pct > 2.0 { waste_mask |= 2; }                                               // W2 Bad Speculation
    if max_dep_pct > 45.0 { waste_mask |= 4; }                                                  // W3 Dep-Chain ILP
    if simd_not_lowered > 0 { waste_mask |= 8; }                                                // W4 Scalar-in-Hot-Loop SIMD
    if !gates_ok { waste_mask |= 16; }                                                          // W5 Kept-Trap/BCE
    if stlb_cliff_cyc > 20.0 || prof_dtlb_mpki > 10.0 { waste_mask |= 32; }                     // W6 dTLB/STLB & LLC
    if n_split64_warns > 0 || stlf_hits > 0 { waste_mask |= 64; }                               // W7 DRAM/Layout/STLF
    if max_stack_ratio > 0.15 { waste_mask |= 128; }                                            // W8 Alloc/Page-Fault/Spill
    if ok_nf && nofile_v > 0 && nofile_v <= 1024 { waste_mask |= 256; }                         // W9 Syscall/Nofile/SQLite
    if prof_ran && prof_ipc > 0.0 && prof_ipc < 0.7 { waste_mask |= 512; }                      // W10 Idle vCPU / Low-IPC stall
    let root_cause_mask, collapsed_symptom_mask = collapse_root_causes(waste_mask);

    var fallbacks: OptFallback[>..] = [];
    var simd_report_lowered: i64 = 0;
    var simd_report_ok = true;
    if fail_metal_oracle || max_fallbacks >= 0 || as_oneline || as_json || trace_in_path.len > 0 {
        if simd_rep_ran {
            simd_report_lowered = parse_simd_report_text(simd_rep_comb[..], names, fallbacks);
            simd_report_ok = simd_rep_ok;
        } else {
            simd_report_lowered, simd_report_ok = parse_simd_report_fallbacks(gbin[..], target[..], names, fallbacks);
        }
    }
    var advisories: (const u8[:])[>..] = [];
    collect_metal_advisories(src[..], advisories);
    var n_avx_sse: i64 = 0;
    var n_false_dep: i64 = 0;
    var n_w2_cmov: i64 = 0;
    var max_cmov_ops: i64 = 0;
    for ar in asm_results {
        if ar.cmov_ops > max_cmov_ops { max_cmov_ops = ar.cmov_ops; }
        n_avx_sse += ar.avx_sse_transitions;
        n_false_dep += ar.false_dep_ops;
    }
    if prof_brmiss_ok && prof_brmiss_pct <= 0.5 && max_cmov_ops >= gfork_pack::DEFAULT_CMOV_WARN_MIN_OPS {
        n_w2_cmov += 1;
        advisories.push("W2-CMOV");
    } else if has_prof && max_cmov_ops >= gfork_pack::DEFAULT_CMOV_WARN_MIN_OPS {
        var prof_rec_w2 = false;
        let est_b0 = if asm_results.len > 0 { asm_results[0].code_bytes } else { 0 };
        each_split(prof_recs[..], '\n') { rln =>
            let t = gfork_pack::trim_ws(rln);
            if t.len > 0 && t[0] == '{' {
                let br_ki, ok_br = parse_json_f64(t, "\"br_miss_per_ki\":");
                let pmu_ok = find_bytes(t, "\"hw_pmu_ok\":true") >= 0;
                let bdec = gfork_pack::evaluate_branch_policy(
                    pmu_ok && ok_br, br_ki, est_b0,
                    gfork_pack::BranchEntropyPolicy { max_dsb_bytes: dsb_max, .. },
                    max_cmov_ops);
                if bdec.warn_predictable_cmov { n_w2_cmov += 1; prof_rec_w2 = true; }
            }
        };
        if prof_rec_w2 { advisories.push("W2-CMOV"); }
    }
    var prof_runq_sat_pct: f64 = 0.0;
    if has_prof {
        let rq, ok_rq = parse_json_f64(prof_recs[..], "\"runq_sat_pct\":");
        if ok_rq && rq >= 0.0 { prof_runq_sat_pct = rq; }
    }
    if prof_ran && prof_runq_sat_pct == 0.0 && TARGET_OS == "linux" {
        let ig = prof::idle_gate_check(prof::IdleGateCfg { max_wait_ms: 0, .. });
        prof_runq_sat_pct = ig.runq_sat_pct;
    }
    if prof_runq_sat_pct > 5.0 { advisories.push("RUNQ-SAT"); }
    let live_tombstones = count_live_law4_tombstones();
    var trace_flag_pool: u8[>..] = [];
    var trace_flags: trace_ir::TraceFlag[>..] = [];
    if trace_in_path.len > 0 {
        var tr_raw: u8[>..] = [];
        if !read_file(trace_in_path[..], tr_raw) {
            eprint("sympathy: cannot read --trace-in `", trace_in_path[..], "`");
            exit(2);
        }
        var tlog = trace_ir::TraceLog {};
        if trace_ir::read_jsonl(tr_raw[..], tlog) < 0 {
            eprint("sympathy: invalid JSONL in --trace-in `", trace_in_path[..], "`");
            exit(2);
        }
        let _ = sympathy_join(tlog, target[..], budget_p999_ns, tail_min_ns, names[..], asm_results[..],
                              fallbacks[..], fn_effs[..], n_split64_warns, stlf_hits,
                              trace_flag_pool, trace_flags);
    }
    let metal_oracle_fail = (!simd_report_ok || n_split64_warns > 0 || stlf_hits > 0 || n_dsb_warns > 0 || fallbacks.len > 0);
    let fallbacks_exceeded = max_fallbacks >= 0 && fallbacks.len > max_fallbacks;

    var out: u8[>..] = [];
    if as_oneline {
        // `<20`-token terse metal-oracle line for `SILICON-CROWN` / agentic loops (`53A-FUTHARK-TUNE` / `CP-210b`).
        format(out, "METAL-ORACLE ", if metal_oracle_fail { "FAIL" } else { "PASS" },
               " split64=", n_split64_warns, " stlf=", stlf_hits, " dsb=", n_dsb_warns,
               " fallbacks=", fallbacks.len, " flags=", trace_flags.len,
               " tombstones=", live_tombstones, " roots=");
        append_waste_mask_csv(out, root_cause_mask);
        if collapsed_symptom_mask != 0 {
            out.append(" collapsed=");
            append_waste_mask_csv(out, collapsed_symptom_mask);
        }
        for fb in fallbacks {
            out.push(' ');
            out.append(names[fb.tag_off..fb.tag_off + fb.tag_len]);
            if fb.line > 0 { format(out, ":", fb.line); }
        }
        for adv in advisories { out.push(' '); out.append(adv); }
        if sa_res.enabled {
            format(out, " stack=", if sa_res.ok { "OK" } else { "FAIL" },
                   "(", sa_res.worst_bytes, "/", sa_res.max_stack_bytes, ")");
        }
        out.push('\n');
    } else if as_json {
        out.append("{\"tool\":\"goose-query-sympathy\",\"stage1_reflection\":");
        out.append(if refl_ok { "true" } else { "false" });
        out.append(",\"slab_mode\":true,\"file\":");
        json::format_string(out, target[..]);
        out.append(",\"structs\":[");
        for si in 0..structs.len {
            let s = structs[si];
            let warn = s.is_hot && s.alloc_bytes > max_hot;
            if si > 0 { out.push(','); }
            out.append("{\"name\":");
            json::format_string(out, names[s.name_off..s.name_off + s.name_len]);
            format(out, ",\"is_hot\":", if s.is_hot { "true" } else { "false" },
                   ",\"allocated_bytes\":", s.alloc_bytes,
                   ",\"pad_bytes\":", s.pad_bytes,
                   ",\"z3_entropy_bits\":", s.z3_entropy_bits,
                   ",\"hot_cold_hits\":", s.hot_cold_hits,
                   ",\"split64_hits\":", s.split64_hits,
                   ",\"hot_exceeds_64b\":", if warn { "true" } else { "false" }, "}");
        }
        out.append("],\"asm_mca\":[");
        for ai in 0..asm_results.len {
            let ar = asm_results[ai];
            if ai > 0 { out.push(','); }
            let stg = names[ar.stage_off..ar.stage_off + ar.stage_len];
            out.append("{\"fn\":");
            json::format_string(out, names[ar.name_off..ar.name_off + ar.name_len]);
            format(out, ",\"code_bytes\":", ar.code_bytes,
                   ",\"dsb_safe\":", if ar.dsb_safe { "true" } else { "false" },
                   ",\"mca_ok\":", if ar.mca_ok { "true" } else { "false" },
                   ",\"ipc\":", ar.ipc, ",\"block_rthroughput\":", ar.rthroughput,
                   ",\"dep_cycles_pct\":", ar.dep_cycles_pct,
                   ",\"res_pressure_pct\":", ar.res_pressure_pct,
                   ",\"stack_ratio\":", ar.stack_ratio,
                   ",\"branch_ops\":", ar.branch_ops,
                   ",\"jcc_32b_cliffs\":", ar.jcc_32b_cliffs,
                   ",\"bottleneck_stage\":");
            json::format_string(out, stg);
            out.append(",\"advice\":");
            json::format_string(out, bottleneck_advice(stg));
            out.push('}');
        }
        out.append("],\"roofline\":[");
        if has_prof {
            var r_cnt: i64 = 0;
            each_split(prof_recs[..], '\n') { rln =>
                let t = gfork_pack::trim_ws(rln);
                if t.len > 0 && t[0] == '{' {
                    let bpos = find_bytes(t, "\"bottleneck\":\"");
                    if bpos >= 0 {
                        let s0 = bpos + 14;
                        let q1 = find_byte(t[s0..], '"');
                        if q1 > 0 {
                            let cls = t[s0..s0 + q1];
                            let br_ki, ok_br = parse_json_f64(t, "\"br_miss_per_ki\":");
                            let pmu_ok = find_bytes(t, "\"hw_pmu_ok\":true") >= 0;
                            let est_b = if asm_results.len > 0 { asm_results[0].code_bytes } else { 0 };
                            let bdec = gfork_pack::evaluate_branch_policy(
                                pmu_ok && ok_br, br_ki, est_b,
                                gfork_pack::BranchEntropyPolicy { max_dsb_bytes: dsb_max, .. },
                                max_cmov_ops);
                            if r_cnt > 0 { out.push(','); }
                            out.append("{\"class\":");
                            json::format_string(out, cls);
                            out.append(",\"advice\":");
                            json::format_string(out, bottleneck_advice(cls));
                            out.append(",\"branch_policy\":");
                            json::format_string(out, gfork_pack::branch_lowering_name(bdec.lowering));
                            out.push('}');
                            r_cnt += 1;
                        }
                    }
                }
            };
        }
        format(out, "],\"hot_warnings\":", n_hot_warns,
               ",\"split64_warnings\":", n_split64_warns,
               ",\"stlf_warnings\":", stlf_hits,
               ",\"jcc_32b_cliffs\":", n_jcc_cliffs,
               ",\"avx_sse_transitions\":", n_avx_sse,
               ",\"false_dep_ops\":", n_false_dep,
               ",\"w2_cmov_warnings\":", n_w2_cmov,
               ",\"profile_runq_sat_pct\":", prof_runq_sat_pct,
               ",\"stlb_cliff_cyc\":", stlb_cliff_cyc,
               ",\"dsb_warning_count\":", n_dsb_warns,
               ",\"simd_lowered\":", simd_lowered,
               ",\"simd_not_lowered\":", simd_not_lowered,
               ",\"simd_lane_calls\":", simd_lane_calls,
               ",\"simd_report_lowered\":", simd_report_lowered,
               ",\"opt_fallback_count\":", fallbacks.len,
               ",\"live_law4_tombstones\":", live_tombstones,
               ",\"opt_fallbacks\":[");
        for fbi in 0..fallbacks.len {
            let fb = fallbacks[fbi];
            if fbi > 0 { out.push(','); }
            format(out, "{\"line\":", fb.line, ",\"tag\":");
            json::format_string(out, names[fb.tag_off..fb.tag_off + fb.tag_len]);
            out.append(",\"reason\":");
            json::format_string(out, names[fb.reason_off..fb.reason_off + fb.reason_len]);
            out.push('}');
        }
        out.append("],\"advisories\":[");
        for advi in 0..advisories.len {
            if advi > 0 { out.push(','); }
            json::format_string(out, advisories[advi]);
        }
        format(out, "],\"utilization_schema\":\"gfork.utilization.v1\"",
               ",\"waste_mask\":", waste_mask,
               ",\"root_cause_mask\":", root_cause_mask,
               ",\"collapsed_symptom_mask\":", collapsed_symptom_mask,
               ",\"root_causes\":");
        append_waste_mask_json(out, root_cause_mask);
        out.append(",\"collapsed_symptoms\":");
        append_waste_mask_json(out, collapsed_symptom_mask);
        format(out, ",\"profile_cmd_ran\":", if prof_ran { "true" } else { "false" },
               ",\"profile_wall_ms\":", prof_wall_ms,
               ",\"profile_ipc\":", prof_ipc,
               ",\"profile_l1i_mpki\":", prof_l1i_mpki,
               ",\"profile_dtlb_mpki\":", prof_dtlb_mpki,
               ",\"profile_ctx_sw\":", prof_ctx_sw,
               ",\"profile_page_faults\":", prof_page_faults,
               ",\"trace_flag_count\":", trace_flags.len,
               ",\"trace_flags\":[");
        for tfi in 0..trace_flags.len {
            let fl = trace_flags[tfi];
            if tfi > 0 { out.push(','); }
            out.append("{\"fix_class\":");
            json::format_string(out, fl.fix_class);
            out.append(",\"file\":");
            json::format_string(out, trace_flag_pool[fl.file_off..fl.file_off + fl.file_len]);
            format(out, ",\"line\":", fl.line, ",\"func\":");
            json::format_string(out, trace_flag_pool[fl.func_off..fl.func_off + fl.func_len]);
            out.append(",\"patch_kind\":");
            json::format_string(out, fl.patch_kind);
            format(out, ",\"max_dur_ns\":", fl.max_dur_ns, ",\"count\":", fl.count, "}");
        }
        format(out, "],\"asm_gates_ok\":", if gates_ok { "true" } else { "false" },
               ",\"stack_audit\":{\"enabled\":", if sa_res.enabled { "true" } else { "false" },
               ",\"ok\":", if sa_res.ok { "true" } else { "false" },
               ",\"max_stack_bytes\":", sa_res.max_stack_bytes,
               ",\"worst_bytes\":", sa_res.worst_bytes,
               ",\"cycles\":", sa_res.cycles,
               ",\"dynamic_frames\":", sa_res.dynamic_frames,
               ",\"su_entries\":", sa_res.su_entries,
               ",\"worst_fn\":");
        json::format_string(out, sa_worst_fn[..]);
        out.push('}');
        if verify_gates && gates_json_valid {
            out.append(",\"asm_gates\":");
            out.append(gfork_pack::trim_ws(gates_json[..]));
        }
        out.append("}\n");
    } else {
        format(out, "sympathy audit: ", target[..], " (slab_reflection=", refl_ok, " structs=", structs.len, ")\n");
        for s in structs {
            let warn = s.is_hot && s.alloc_bytes > max_hot;
            format(out, "  ", if s.is_hot && s.split64_hits > 0 { "[WARN 64B SPLIT-LOAD] " } else if warn { "[WARN >64B HOT] " } else { "[OK] " },
                   names[s.name_off..s.name_off + s.name_len], ": allocated_bytes=", s.alloc_bytes,
                   " pad=", s.pad_bytes, " split64=", s.split64_hits, " fields=", s.n_fields, "\n");
        }
        if stlf_hits > 0 {
            format(out, "  [WARN STLF] ", stlf_hits, " narrow-write/wide-load width-mismatch site(s) (16.63x penalty)\n");
        }
        for ar in asm_results {
            let stg = names[ar.stage_off..ar.stage_off + ar.stage_len];
            format(out, "  [MCA ", stg, "] ", names[ar.name_off..ar.name_off + ar.name_len],
                   ": code_bytes=", ar.code_bytes, " ipc=", ar.ipc,
                   " dep%=", ar.dep_cycles_pct, " res%=", ar.res_pressure_pct,
                   " stack=", ar.stack_ratio, " jcc_cliffs=", ar.jcc_32b_cliffs, "\n");
        }
        if stlb_cliff_cyc > 20.0 {
            format(out, "  [METAL STLB] host 4K page-walk cliff=+", stlb_cliff_cyc,
                   " cyc (prefer os::alloc_huge or u32 slab coalescing on >6 MiB random tables)\n");
        }
        for fl in trace_flags {
            format(out, "  [FLAG ", fl.fix_class, "] ",
                   trace_flag_pool[fl.file_off..fl.file_off + fl.file_len], ":", fl.line);
            if fl.func_len > 0 {
                format(out, ":", trace_flag_pool[fl.func_off..fl.func_off + fl.func_len]);
            }
            format(out, " patch=", fl.patch_kind, " max_dur_ns=", fl.max_dur_ns, " count=", fl.count, "\n");
        }
        if sa_res.enabled {
            format(out, "  [STACK ", if sa_res.ok { "OK" } else { "FAIL" },
                   "] worst_bytes=", sa_res.worst_bytes, "/", sa_res.max_stack_bytes,
                   " cycles=", sa_res.cycles, " dynamic=", sa_res.dynamic_frames,
                   " su_entries=", sa_res.su_entries);
            if sa_worst_fn.len > 0 { format(out, " worst_fn=", sa_worst_fn[..]); }
            out.push('\n');
        }
        format(out, "summary: hot_warnings=", n_hot_warns, " split64=", n_split64_warns,
               " stlf=", stlf_hits, " dsb_warnings=", n_dsb_warns, " trace_flags=", trace_flags.len,
               " simd_lowered=", simd_lowered, " simd_not_lowered=", simd_not_lowered,
               " asm_gates_ok=", gates_ok, " root_causes=");
        append_waste_mask_csv(out, root_cause_mask);
        out.append(" collapsed_symptoms=");
        append_waste_mask_csv(out, collapsed_symptom_mask);
        out.push('\n');
    }
    write_stdout(out[..]);
    let sym_ok = !((verify_gates && !gates_ok) || (fail_metal_oracle && metal_oracle_fail) || fallbacks_exceeded || (stack_audit && !sa_res.ok));
    var sym_pay: u8[>..] = [];
    format(sym_pay, "{\"schema\":\"gfork.utilization.v1\",\"target\":");
    json::format_string(sym_pay, target[..]);
    format(sym_pay, ",\"ok\":", if sym_ok { "true" } else { "false" },
           ",\"waste_mask\":", waste_mask, ",\"opt_fallback_count\":", fallbacks.len,
           ",\"split64_warnings\":", n_split64_warns, ",\"stlf_warnings\":", stlf_hits, "}");
    var sym_k: u8[>..] = [];
    cas::key_hex("sympathy1", sym_pay[..], sym_k);
    let _ = cas::put_receipt(sym_k[..], "sympathy", sym_ok, sym_pay[..]);
    if !sym_ok { exit(1); }
}
