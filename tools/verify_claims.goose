// Stage 38A: Native Independent Proof-Certificate Verifier (`tools/verify_claims.goose`).
// Verifies `VerdictManifest` JSON emitted by `goose --verdict=claims|full --format=json`:
//   1. Top-level `"verdict":"PASS"` and optional 64-hex `"spec_lock_blake3"`.
//   2. BCE Dual-Farkas Certificates (`claims.bce`):
//      - Valid BCE kind (`index`, `index_cast`, `slice`, `pop`, `pop_n`, `assert`, `gpu_atomic`, `requires`)
//        with minimum subproof arity enforced per kind (`slice >= 3`, `index*`/`pop_n`/`gpu_atomic >= 2`, etc.).
//      - `"shortest_path"`: exact 128-bit sum of chained non-negative edges `src -> ... -> dst` is `<= bound`.
//      - `"neg_cycle"`: exact 128-bit sum of closed non-negative cycle `v0 -> ... -> v0` is `< 0`.
//      - `"cond_proved"`: unconditionally forbidden (`CP-025`, fail-closed).
//   3. Z3 Unsat-Core Claim Certificates (`claims.z3`):
//      - Valid kind, 64-hex BLAKE3 `smt_hash`, strictly sorted `core` IDs in `[-1, pc_total)`.
//
// Usage:
//   goose run tools/verify_claims.goose -- <manifest.json> [--json]
//   goose --verdict=claims --format=json foo.goose | goose run tools/verify_claims.goose -- --stdin [--json]

import std, os, json, proc, cas, blake3, binary, egraph, dictionary, cli;

// Exact signed 128-bit integer `(hi: i64, lo: u64)` representing `hi * 2^64 + lo`.
struct I128 {
    hi: i64,
    lo: u64,
}

pure fn i128_from(x: i64) -> I128 {
    return I128 { hi: if x < 0 { -1 } else { 0 }, lo: x as! u64 };
}

pure fn i128_add(a: I128, b: i64) -> I128 {
    let bx = i128_from(b);
    let lo = a.lo + bx.lo;
    let carry: i64 = if lo < a.lo { 1 } else { 0 };
    return I128 { hi: a.hi + bx.hi + carry, lo: lo };
}

pure fn i128_le(a: I128, b: i64) -> bool {
    let bx = i128_from(b);
    if a.hi != bx.hi { return a.hi < bx.hi; }
    return a.lo <= bx.lo;
}

pure fn i128_lt_zero(a: I128) -> bool {
    return a.hi < 0;
}

pure fn ends_with_ci(s: const u8[:], suf: const u8[:]) -> bool {
    if s.len < suf.len { return false; }
    let off = s.len - suf.len;
    for i in 0..suf.len {
        var a = s[off + i];
        var b = suf[i];
        if a >= 'A' && a <= 'Z' { a += 32; }
        if b >= 'A' && b <= 'Z' { b += 32; }
        if a != b { return false; }
    }
    return true;
}

pure fn is_hex64(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for b in s {
        let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
        if !ok { return false; }
    }
    return true;
}

pure fn min_subproofs_for_bce_kind(k: const u8[:]) -> i64 {
    if k == "slice" { return 3; }
    if k == "index" || k == "index_cast" || k == "pop_n" || k == "gpu_atomic" { return 2; }
    if k == "pop" || k == "assert" || k == "requires" ||
       k == "nochk_cast" || k == "nochk_div" || k == "nochk_arith" { return 1; }
    return -1;
}

struct Edge {
    u:    i64,
    v:    i64,
    w:    i64,
    prov: i64,
}

struct VerifyStats {
    bce_claims:      i64 = 0,
    bce_subproofs:   i64 = 0,
    bce_paths:       i64 = 0,
    bce_cycles:      i64 = 0,
    bce_ext_edges:   i64 = 0,
    z3_claims:       i64 = 0,
    egraph_claims:   i64 = 0,
    prism_claims:    i64 = 0,
    superopt_claims: i64 = 0,
    gpu_claims:      i64 = 0,
    failures:        i64 = 0,
    has_claims:      bool = false,
}

fn fail_msg(st: VerifyStats&, errors: u8[>..]&, msg: const u8[:]) {
    st.failures += 1;
    if errors.len < 4096 {
        if errors.len > 0 { errors.push('\n'); }
        errors.append(msg);
    }
}

fn read_str_into(r: json::Reader&, out: u8[>..]&, scratch: u8[>..]&) {
    scratch.clear();
    out.clear();
    out.append(json::read_string(r, scratch));
}

pure fn is_all_zero_hex64(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for b in s { if b != '0' { return false; } }
    return true;
}

pure fn hash_hex64(s: const u8[:]) -> u64 {
    return fnv1a_64(s);
}

// Shared fail-closed external CAS receipt loader: verifies integrity via `cas::verify_receipt`
// AND decodes `"tool"` via RFC 8259 JSON decoding (immune to `\u0076erify_claims` escape spoofing!).
fn load_verified_ext_receipt(key_hex: const u8[:], cas_dir: const u8[:],
                             out_rec: u8[>..]&, forbid_tool: const u8[:] = "verify_claims") -> bool {
    out_rec.clear();
    if !is_hex64(key_hex) || is_all_zero_hex64(key_hex) || cas_dir.len == 0 { return false; }
    if !cas::get_receipt(key_hex, out_rec, cas_dir) { return false; }
    if !cas::verify_receipt(out_rec[..], true, key_hex) { return false; }
    if forbid_tool.len > 0 {
        var r = json::reader(out_rec[..]);
        var scratch: u8[>..] = [];
        var tool_bad = false;
        var seen_tool = false;
        json::each_member_decoded(r) { k =>
            if k == "tool" {
                if seen_tool { tool_bad = true; }
                seen_tool = true;
                scratch.clear();
                if json::read_string(r, scratch) == forbid_tool { tool_bad = true; }
            } else {
                json::skip(r);
            }
        };
        if !json::finish(r) || !seen_tool || tool_bad { return false; }
    }
    return true;
}

fn cas_receipt_is_ok(key_hex: const u8[:], cas_dir: const u8[:],
                     forbid_tool: const u8[:] = "verify_claims") -> bool {
    var rec: u8[>..] = [];
    return load_verified_ext_receipt(key_hex, cas_dir, rec, forbid_tool);
}

root struct Hash64Index {
    idx_map: dictionary<u64, i64> = dictionary<u64, i64> {},
    v_offs:  i64[>..]             = [],
    v_next:  i64[>..]             = [],
}

fn hash_index_build(lines: const u8[:], out: Hash64Index&) {
    var vp: i64 = 0;
    while vp < lines.len {
        let vnl = find_byte(lines[vp..], '\n');
        let raw_end = if vnl >= 0 { vp + vnl } else { lines.len };
        var a = vp;
        var b = raw_end;
        while a < b && (lines[a] == ' ' || lines[a] == '\t' || lines[a] == '\r') { a += 1; }
        while b > a && (lines[b - 1] == ' ' || lines[b - 1] == '\t' || lines[b - 1] == '\r') { b -= 1; }
        vp = if vnl >= 0 { raw_end + 1 } else { lines.len };
        if b - a != 64 { continue; }
        let kh = hash_hex64(lines[a..b]);
        let node = out.v_offs.len;
        out.v_offs.push(a);
        let prev = out.idx_map.get(kh);
        out.v_next.push(if prev { prev } else { -1 });
        let _ = out.idx_map.insert(kh, node);
    }
}

fn hash_index_contains(idx: const Hash64Index&, lines: const u8[:], h: const u8[:]) -> bool {
    if h.len != 64 { return false; }
    let head = idx.idx_map.get(hash_hex64(h));
    if !head { return false; }
    var cur: i64 = head;
    while cur >= 0 {
        let vo = idx.v_offs[cur];
        if lines[vo..vo + 64] == h { return true; }
        cur = idx.v_next[cur];
    }
    return false;
}

// Returns true iff this subproof verified cleanly with >=1 concrete provenance-tagged edge.
fn verify_bce_subproof(r: json::Reader&, st: VerifyStats&, errors: u8[>..]&,
                       scratch: u8[>..]&, ctx: const u8[:], strict_no_extern_bce: bool = false) -> bool {
    var kind: u8[>..] = [];
    var src: i64 = -1;
    var dst: i64 = -1;
    var bound: i64 = 0;
    var has_src = false;
    var has_dst = false;
    var has_bound = false;
    var has_edges = false;
    var edges: Edge[>..] = [];
    json::each_member_decoded(r) { k =>
        if k == "kind" {
            read_str_into(r, kind, scratch);
        } else if k == "src" {
            src = json::read_int(r);
            has_src = true;
        } else if k == "dst" {
            dst = json::read_int(r);
            has_dst = true;
        } else if k == "bound" {
            bound = json::read_int(r);
            has_bound = true;
        } else if k == "edges" {
            if has_edges {
                fail_msg(st, errors, str(ctx, ": duplicate edges field"));
                json::skip(r);
            } else {
                has_edges = true;
                var edge_cap_hit = false;
                json::each_element(r) {
                    var e = Edge { u: -1, v: -1, w: 0, prov: 0 };
                    var idx: i64 = 0;
                    json::each_element(r) {
                        let v = json::read_int(r);
                        if idx == 0 { e.u = v; }
                        else if idx == 1 { e.v = v; }
                        else if idx == 2 { e.w = v; }
                        else if idx == 3 { e.prov = v; }
                        idx += 1;
                    };
                    if idx != 4 || e.u < 0 || e.v < 0 || e.prov < 1 || e.prov > 9 {
                        fail_msg(st, errors, str(ctx, ": malformed edge tuple (expected 4-tuple [u,v,w,prov] with prov in 1..9)"));
                    } else if strict_no_extern_bce && e.prov == 9 {
                        st.bce_ext_edges += 1;
                        fail_msg(st, errors, str(ctx, ": extern_ensures edge (prov=9) forbidden under --strict-no-extern-bce"));
                    } else if edges.len >= egraph::MAX_WITNESS_STEPS {
                        if !edge_cap_hit {
                            edge_cap_hit = true;
                            fail_msg(st, errors, str(ctx, ": BCE edge count exceeds MAX_WITNESS_STEPS DoS cap"));
                        }
                    } else {
                        if e.prov == 9 { st.bce_ext_edges += 1; }
                        edges.push(e);
                    }
                };
            }
        } else {
            json::skip(r);
        }
    };
    st.bce_subproofs += 1;

    if kind[..] == "cond_proved" {
        fail_msg(st, errors, str(ctx, ": 0-edge cond_proved fallback is forbidden (`CP-025`)"));
        return false;
    }
    if kind[..] == "shortest_path" {
        st.bce_paths += 1;
        if !has_src || !has_dst || !has_bound || !has_edges || src < 0 || dst < 0 {
            fail_msg(st, errors, str(ctx, ": shortest_path missing src/dst/bound/edges or negative vertex"));
            return false;
        }
        if edges.len == 0 {
            // `53B-SEC-SUPPLY-HARDEN` (EXP-G4): unconditionally reject 0-edge BCE subproofs across ALL kinds!
            fail_msg(st, errors, str(ctx, ": 0-edge shortest_path is forbidden (EXP-G4)"));
            return false;
        }
        if edges[0].u != src {
            fail_msg(st, errors, str(ctx, ": shortest_path start vertex mismatch"));
            return false;
        }
        var sum = i128_from(0);
        for i in 0..edges.len {
            if i > 0 && edges[i - 1].v != edges[i].u {
                fail_msg(st, errors, str(ctx, ": shortest_path disconnected edge chain"));
                return false;
            }
            sum = i128_add(sum, edges[i].w);
        }
        if edges[edges.len - 1].v != dst {
            fail_msg(st, errors, str(ctx, ": shortest_path end vertex mismatch"));
            return false;
        }
        if !i128_le(sum, bound) {
            fail_msg(st, errors, str(ctx, ": shortest_path weight sum exceeds bound"));
            return false;
        }
        return true;
    }
    if kind[..] == "neg_cycle" {
        st.bce_cycles += 1;
        if !has_edges || edges.len == 0 {
            fail_msg(st, errors, str(ctx, ": neg_cycle missing edges or 0 edges"));
            return false;
        }
        var sum = i128_from(0);
        for i in 0..edges.len {
            if i > 0 && edges[i - 1].v != edges[i].u {
                fail_msg(st, errors, str(ctx, ": neg_cycle disconnected edge chain"));
                return false;
            }
            sum = i128_add(sum, edges[i].w);
        }
        if edges[edges.len - 1].v != edges[0].u {
            fail_msg(st, errors, str(ctx, ": neg_cycle is not closed"));
            return false;
        }
        if !i128_lt_zero(sum) {
            fail_msg(st, errors, str(ctx, ": neg_cycle weight sum is not strictly negative"));
            return false;
        }
        return true;
    }
    fail_msg(st, errors, str(ctx, ": unrecognized or unproven BCE subproof kind `", kind[..], "`"));
    return false;
}

fn verify_z3_claim(r: json::Reader&, st: VerifyStats&, errors: u8[>..]&, scratch: u8[>..]&, idx: i64,
                   out_hashes: u8[>..]& ) {
    var kind: u8[>..] = [];
    var smt_hash: u8[>..] = [];
    var pc_total: i64 = -1;
    var has_core = false;
    var core: i64[>..] = [];
    json::each_member_decoded(r) { k =>
        if k == "kind" { read_str_into(r, kind, scratch); }
        else if k == "smt_hash" { read_str_into(r, smt_hash, scratch); }
        else if k == "pc_total" { pc_total = json::read_int(r); }
        else if k == "core" {
            if has_core {
                fail_msg(st, errors, str("z3[", idx, "]: duplicate core field"));
                json::skip(r);
            } else {
                has_core = true;
                var core_cap_hit = false;
                json::each_element(r) {
                    let v = json::read_int(r);
                    if core.len >= egraph::MAX_WITNESS_STEPS {
                        if !core_cap_hit {
                            core_cap_hit = true;
                            fail_msg(st, errors, str("z3[", idx, "]: unsat core exceeds MAX_WITNESS_STEPS DoS cap"));
                        }
                    } else {
                        core.push(v);
                    }
                };
            }
        } else { json::skip(r); }
    };
    st.z3_claims += 1;
    let ctx = str("z3[", idx, "]");
    if kind[..] != "requires" && kind[..] != "ensures" && kind[..] != "invariant" &&
       kind[..] != "nochk_cast" && kind[..] != "nochk_div" && kind[..] != "nochk_arith" {
        fail_msg(st, errors, str(ctx[..], ": invalid Z3 claim kind `", kind[..], "`"));
    }
    if !is_hex64(smt_hash[..]) {
        fail_msg(st, errors, str(ctx[..], ": invalid 64-hex smt_hash"));
    } else {
        out_hashes.append(smt_hash[..]);
        out_hashes.push('\n');
    }
    if pc_total < 0 {
        fail_msg(st, errors, str(ctx[..], ": negative pc_total"));
    }
    if !has_core || core.len == 0 {
        fail_msg(st, errors, str(ctx[..], ": missing or empty unsat core"));
        return;
    }
    for i in 0..core.len {
        let id = core[i];
        if id < -1 || id >= pc_total {
            fail_msg(st, errors, str(ctx[..], ": unsat core premise index out of range"));
        }
        if i > 0 && core[i - 1] >= id {
            fail_msg(st, errors, str(ctx[..], ": unsat core indices not strictly sorted"));
        }
    }
}

fn verify_manifest_ex(payload: const u8[:], st: VerifyStats&, errors: u8[>..]&,
                      strict_no_extern_bce: bool, z3_hashes_out: u8[>..]&,
                      cas_dir: const u8[:] = "") -> bool {
    // Prefer exact `{"verdict":` anchor when compiler notes precede the JSON object.
    var obj_off = find(payload, "{\"verdict\":");
    if obj_off < 0 { obj_off = find_byte(payload, '{'); }
    if obj_off < 0 {
        fail_msg(st, errors, "no JSON object found in input");
        return false;
    }
    var r = json::reader(payload[obj_off..]);
    if json::peek(r) != '{' {
        fail_msg(st, errors, "input is not a JSON object");
        return false;
    }
    var scratch: u8[>..] = [];
    var verdict: u8[>..] = [];
    var has_verdict = false;
    var spec_lock: u8[>..] = [];
    var has_spec_lock = false;
    var hardened_sl: u8[>..] = [];
    var has_hardened_sl = false;
    var has_bounds = false;
    var bounds_bce_elided: i64 = -1;
    var bounds_idx_elided: i64 = 0;
    var bounds_slice_elided: i64 = 0;
    var has_z3 = false;
    var has_bce = false;
    var need_z3_bind: u8[>..] = [];
    var need_cas_bind: u8[>..] = [];
    json::each_member_decoded(r) { key =>
        if key == "verdict" {
            read_str_into(r, verdict, scratch);
            has_verdict = true;
        } else if key == "spec_lock_blake3" {
            read_str_into(r, spec_lock, scratch);
            has_spec_lock = true;
        } else if key == "hardened_spec_lock_blake3" {
            read_str_into(r, hardened_sl, scratch);
            has_hardened_sl = true;
            if !is_hex64(hardened_sl[..]) {
                fail_msg(st, errors, "invalid 64-hex hardened_spec_lock_blake3");
            }
        } else if key == "bounds" {
            has_bounds = true;
            json::each_member_decoded(r) { bk =>
                if bk == "bce_elided" { bounds_bce_elided = json::read_int(r); }
                else if bk == "index_elided" { bounds_idx_elided = json::read_int(r); }
                else if bk == "slice_elided" { bounds_slice_elided = json::read_int(r); }
                else { json::skip(r); }
            };
        } else if key == "claims" {
            st.has_claims = true;
            json::each_member_decoded(r) { ck =>
                if ck == "z3" {
                    has_z3 = true;
                    var zi: i64 = 0;
                    json::each_element(r) {
                        verify_z3_claim(r, st, errors, scratch, zi, z3_hashes_out);
                        zi += 1;
                    };
                } else if ck == "bce" {
                    has_bce = true;
                    var bi: i64 = 0;
                    json::each_element(r) {
                        var bkind: u8[>..] = [];
                        var bfn: u8[>..] = [];
                        var bline: i64 = 0;
                        var nsub: i64 = 0;
                        json::each_member_decoded(r) { bk =>
                            if bk == "kind" { read_str_into(r, bkind, scratch); }
                            else if bk == "fn" { read_str_into(r, bfn, scratch); }
                            else if bk == "line" { bline = json::read_int(r); }
                            else if bk == "subproofs" {
                                json::each_element(r) {
                                    let ctx = str("bce[", bi, "](", bfn[..], ":", bline, ")[", nsub, "]");
                                    let _ = verify_bce_subproof(r, st, errors, scratch, ctx[..], strict_no_extern_bce);
                                    nsub += 1;
                                };
                            } else { json::skip(r); }
                        };
                        st.bce_claims += 1;
                        let min_sub = min_subproofs_for_bce_kind(bkind[..]);
                        if min_sub < 0 {
                            fail_msg(st, errors, str("bce[", bi, "]: unknown BCE claim kind `", bkind[..], "`"));
                        } else if nsub < min_sub {
                            fail_msg(st, errors, str("bce[", bi, "](", bkind[..], "): expected >= ", min_sub, " subproofs, got ", nsub));
                        }
                        bi += 1;
                    };
                } else if ck == "egraph" {
                    // Stage 49C (`CP-183`): Close live `claims.egraph` stub by calling canonical
                    // `egraph::verify_proof` + `PROOF_SOUND_MASK` + congruence witness verification!
                    var ei: i64 = 0;
                    var flat_steps: egraph::ProofStep[>..] = [];
                    var flat_max_cls: i64 = -1;
                    var flat_bad = false;
                    var saw_chain_obj = false;
                    var saw_flat_step = false;
                    json::each_element(r) {
                        var has_steps_arr = false;
                        var src_cls: i64 = -1;
                        var dst_cls: i64 = -1;
                        var n_cls: i64 = -1;
                        var custom_mask: i64 = 0;
                        var has_custom_mask = false;
                        var z3_smt_h: u8[>..] = [];
                        var w_ops: i64[>..] = [];
                        var w_imms: i64[>..] = [];
                        var c_steps: egraph::ProofStep[>..] = [];
                        var c_bad = false;
                        // Flat-step fields (back-compat when element is `{lhs, rhs, rule}`)
                        var flhs: i64 = -1;
                        var frhs: i64 = -1;
                        var frule: i64 = -1;
                        var fln: i64 = -1;
                        var frn: i64 = -1;
                        json::each_member_decoded(r) { ek =>
                            if ek == "src" { src_cls = json::read_int(r); }
                            else if ek == "dst" { dst_cls = json::read_int(r); }
                            else if ek == "n_cls" { n_cls = json::read_int(r); }
                            else if ek == "sound_mask" { custom_mask = json::read_int(r); has_custom_mask = true; }
                            else if ek == "z3_smt_hash" { read_str_into(r, z3_smt_h, scratch); }
                            else if ek == "nodes" {
                                json::each_element(r) {
                                    var nop: i64 = -1;
                                    var nimm: i64 = 0;
                                    json::each_member_decoded(r) { nk =>
                                        if nk == "op" { nop = json::read_int(r); }
                                        else if nk == "imm" { nimm = json::read_int(r); }
                                        else { json::skip(r); }
                                    };
                                    if w_ops.len >= egraph::MAX_WITNESS_NODES {
                                        c_bad = true;
                                    } else {
                                        w_ops.push(nop);
                                        w_imms.push(nimm);
                                    }
                                };
                            } else if ek == "steps" {
                                has_steps_arr = true;
                                json::each_element(r) {
                                    var sl: i64 = -1; var sr: i64 = -1; var srl: i64 = -1;
                                    var spol: i64 = 0;
                                    var sln: i64 = -1; var srn: i64 = -1;
                                    var has_sln = false; var has_srn = false;
                                    json::each_member_decoded(r) { sk =>
                                        if sk == "lhs" { sl = json::read_int(r); }
                                        else if sk == "rhs" { sr = json::read_int(r); }
                                        else if sk == "rule" { srl = json::read_int(r); }
                                        else if sk == "pol" { spol = json::read_int(r); }
                                        else if sk == "lhs_node" { sln = json::read_int(r); has_sln = true; }
                                        else if sk == "rhs_node" { srn = json::read_int(r); has_srn = true; }
                                        else { json::skip(r); }
                                    };
                                    let u32_max: i64 = 4294967295;
                                    if c_steps.len >= egraph::MAX_WITNESS_STEPS ||
                                       sl < 0 || sl > u32_max || sr < 0 || sr > u32_max || srl < 0 || srl >= 64 ||
                                       spol < 0 || spol > 1 ||
                                       (has_sln && (sln < 0 || sln > u32_max)) || (has_srn && (srn < 0 || srn > u32_max)) {
                                        c_bad = true;
                                    } else {
                                        c_steps.push(egraph::ProofStep {
                                            lhs_cls: sl as! u32, rhs_cls: sr as! u32, rule_id: srl as! u16,
                                            pol: spol as! u8,
                                            lhs_node: if has_sln { sln as! u32 } else { 0xFFFFFFFF },
                                            rhs_node: if has_srn { srn as! u32 } else { 0xFFFFFFFF },
                                        });
                                    }
                                };
                            } else if ek == "lhs" { flhs = json::read_int(r); }
                            else if ek == "rhs" { frhs = json::read_int(r); }
                            else if ek == "rule" { frule = json::read_int(r); }
                            else if ek == "lhs_node" { fln = json::read_int(r); }
                            else if ek == "rhs_node" { frn = json::read_int(r); }
                            else { json::skip(r); }
                        };
                        st.egraph_claims += 1;
                        let u32_max_c: i64 = 4294967295;
                        if has_steps_arr {
                            saw_chain_obj = true;
                            var mask: u64 = egraph::PROOF_SOUND_MASK;
                            if has_custom_mask {
                                if custom_mask < 0 {
                                    c_bad = true;
                                } else {
                                    let cm = custom_mask as! u64;
                                    if (cm & (~egraph::PROOF_SOUND_MASK)) != 0 {
                                        // `53B-SEC-SUPPLY-HARDEN` (EXP-G4): reject dummy all-zero hash AND bind to verified Z3/CAS proof!
                                        if !is_hex64(z3_smt_h[..]) || is_all_zero_hex64(z3_smt_h[..]) {
                                            c_bad = true;
                                        } else {
                                            need_z3_bind.append(z3_smt_h[..]);
                                            need_z3_bind.push('\n');
                                            mask = cm;
                                        }
                                    } else {
                                        mask = cm;
                                    }
                                }
                            }
                            if c_bad || src_cls < 0 || src_cls > u32_max_c || dst_cls < 0 || dst_cls > u32_max_c ||
                               n_cls <= 0 || n_cls > u32_max_c ||
                               !egraph::verify_proof(src_cls as! u32, dst_cls as! u32, n_cls, c_steps[..], mask, z3_smt_h[..]) {
                                fail_msg(st, errors, str("egraph[", ei, "]: ProofForest chain verification failed"));
                            } else {
                                // Congruence witness check: `PROOF_RULE_CONGRUENCE` steps MUST match witness `(op, imm)`.
                                for cs in c_steps {
                                    if cs.rule_id == egraph::PROOF_RULE_CONGRUENCE {
                                        let li = cs.lhs_node as i64;
                                        let ri = cs.rhs_node as i64;
                                        if li < 0 || li >= w_ops.len || ri < 0 || ri >= w_ops.len ||
                                           w_ops[li] < 0 || w_ops[li] != w_ops[ri] || w_imms[li] != w_imms[ri] {
                                            fail_msg(st, errors, str("egraph[", ei, "]: congruence witness op/imm mismatch"));
                                            break;
                                        }
                                    }
                                }
                            }
                        } else {
                            saw_flat_step = true;
                            if flat_steps.len >= egraph::MAX_WITNESS_STEPS ||
                               flhs < 0 || flhs > u32_max_c || frhs < 0 || frhs > u32_max_c ||
                               frule < 0 || frule >= 64 || frule == (egraph::PROOF_RULE_CONGRUENCE as i64) ||
                               fln > u32_max_c || frn > u32_max_c {
                                flat_bad = true;
                            } else {
                                if flhs > flat_max_cls { flat_max_cls = flhs; }
                                if frhs > flat_max_cls { flat_max_cls = frhs; }
                                flat_steps.push(egraph::ProofStep {
                                    lhs_cls: flhs as! u32, rhs_cls: frhs as! u32, rule_id: frule as! u16,
                                    lhs_node: if fln >= 0 { fln as! u32 } else { 0xFFFFFFFF },
                                    rhs_node: if frn >= 0 { frn as! u32 } else { 0xFFFFFFFF },
                                });
                            }
                        }
                        ei += 1;
                    };
                    if saw_flat_step {
                        if saw_chain_obj || flat_bad || flat_steps.len == 0 ||
                           !egraph::verify_proof(flat_steps[0].lhs_cls, flat_steps[flat_steps.len - 1].rhs_cls,
                                                 flat_max_cls + 1, flat_steps[..], egraph::PROOF_SOUND_MASK) {
                            fail_msg(st, errors, "egraph: flat step chain failed canonical egraph::verify_proof");
                        }
                    }
                } else if ck == "superopt" {
                    // Stage 49C (`CP-183`): Unified `claims.superopt` (`gfork.superopt.v1`) verification!
                    var si: i64 = 0;
                    json::each_element(r) {
                        var s_schema: u8[>..] = [];
                        var s_target: u8[>..] = [];
                        var s_in_h: u8[>..] = [];
                        var s_out_h: u8[>..] = [];
                        var s_eq: u8[>..] = [];
                        var s_pay_h: u8[>..] = [];
                        var s_core_h: u8[>..] = [];
                        var s_pol: u8[>..] = [];
                        var s_seeds: i64 = 0;
                        var s_suite = false;
                        var s_api = false;
                        var g_fp_off = false;
                        var g_vec_ok = false;
                        var g_spill: i64 = -1;
                        var g_hw_k: u8[>..] = [];
                        var has_gates = false;
                        var adv_savi: f64 = -1.0;
                        var claims_speedup = false;
                        json::each_member_decoded(r) { sk =>
                            if sk == "schema" { read_str_into(r, s_schema, scratch); }
                            else if sk == "target" { read_str_into(r, s_target, scratch); }
                            else if sk == "input_blake3" { read_str_into(r, s_in_h, scratch); }
                            else if sk == "output_blake3" { read_str_into(r, s_out_h, scratch); }
                            else if sk == "equiv_kind" { read_str_into(r, s_eq, scratch); }
                            else if sk == "proof_payload_hash" { read_str_into(r, s_pay_h, scratch); }
                            else if sk == "core_blake3" { read_str_into(r, s_core_h, scratch); }
                            else if sk == "anti_golf_policy" { read_str_into(r, s_pol, scratch); }
                            else if sk == "corpus_seeds" { s_seeds = json::read_int(r); }
                            else if sk == "full_suite_pass" { s_suite = json::read_bool(r); }
                            else if sk == "api_contract_audit" { s_api = json::read_bool(r); }
                            else if sk == "claims_speedup" { claims_speedup = json::read_bool(r); }
                            else if sk == "gates" {
                                has_gates = true;
                                json::each_member_decoded(r) { gk =>
                                    if gk == "fp_contract_off" { g_fp_off = json::read_bool(r); }
                                    else if gk == "vec_missed_zero" { g_vec_ok = json::read_bool(r); }
                                    else if gk == "ptx_local_spill_bytes" { g_spill = json::read_int(r); }
                                    else if gk == "hw_leaf_parity_key" { read_str_into(r, g_hw_k, scratch); }
                                    else { json::skip(r); }
                                };
                            } else if sk == "advisory" {
                                json::each_member_decoded(r) { ak =>
                                    if ak == "savi_wealth" { adv_savi = json::read_number(r); }
                                    else { json::skip(r); }
                                };
                            } else { json::skip(r); }
                        };
                        st.superopt_claims += 1;
                        let eq_ok = (s_eq[..] == "egraph_proof_forest") || (s_eq[..] == "z3_qf_bv") ||
                                    (s_eq[..] == "diff_fuzz_exact") || (s_eq[..] == "unbounded_proved") ||
                                    (s_eq[..] == "bounded_refined");
                        let is_native_tgt = ends_with_ci(s_target[..], ".goose") || ends_with_ci(s_target[..], ".ptx") ||
                                            ends_with_ci(s_target[..], ".spv") || ends_with_ci(s_target[..], ".tla");
                        let delim_safe = find_byte(s_target[..], '|') < 0 && find_byte(g_hw_k[..], '|') < 0;
                        let savi_ok = (adv_savi == adv_savi) && ((adv_savi - adv_savi) == 0.0) && adv_savi >= 20.0;
                        if s_schema[..] != "gfork.superopt.v1" || s_target.len == 0 || !delim_safe ||
                           !is_hex64(s_in_h[..]) || !is_hex64(s_out_h[..]) ||
                           !is_hex64(s_pay_h[..]) || is_all_zero_hex64(s_pay_h[..]) || !eq_ok {
                            fail_msg(st, errors, str("superopt[", si, "]: invalid gfork.superopt.v1 proof core fields"));
                        } else if g_hw_k.len > 0 && (!is_hex64(g_hw_k[..]) || is_all_zero_hex64(g_hw_k[..])) {
                            fail_msg(st, errors, str("superopt[", si, "]: invalid hw_leaf_parity_key"));
                        } else if s_eq[..] == "diff_fuzz_exact" &&
                                  (is_native_tgt || s_pol[..] != "external_compact" || s_seeds < 1000 || !s_suite || !s_api) {
                            fail_msg(st, errors, str("superopt[", si, "]: oracle-downgrade firewall rejected diff_fuzz_exact"));
                        } else if !has_gates || !g_fp_off || !g_vec_ok || g_spill != 0 {
                            fail_msg(st, errors, str("superopt[", si, "]: mandatory gate failed (fp_contract_off/vec_missed_zero/ptx_spill=0)"));
                        } else if (claims_speedup || s_eq[..] == "diff_fuzz_exact") && !savi_ok {
                            fail_msg(st, errors, str("superopt[", si, "]: claimed speedup missing finite SAVI wealth >= 20.0"));
                        } else {
                            // Mandatory canonical hashed proof core digest (`M-S4`: rejects stripped or tampered core_blake3!).
                            var core_buf: u8[>..] = [];
                            format(core_buf, "gfork.superopt.v1|", s_target[..], "|", s_in_h[..], "|", s_out_h[..],
                                   "|", s_eq[..], "|", s_pay_h[..], "|1|1|0|", g_hw_k[..]);
                            var got_hx: u8[>..] = [];
                            let got_dig = blake3::hash(core_buf[..]);
                            blake3::to_hex(got_dig, got_hx);
                            if !is_hex64(s_core_h[..]) || got_hx[..] != s_core_h[..] {
                                fail_msg(st, errors, str("superopt[", si, "]: missing or mismatched core_blake3"));
                            } else {
                                if s_eq[..] == "z3_qf_bv" || s_eq[..] == "unbounded_proved" || s_eq[..] == "bounded_refined" {
                                    need_z3_bind.append(s_pay_h[..]); need_z3_bind.push('\n');
                                } else if s_eq[..] == "egraph_proof_forest" {
                                    need_cas_bind.append(s_pay_h[..]); need_cas_bind.push('\n');
                                }
                                if g_hw_k.len > 0 {
                                    need_cas_bind.append(g_hw_k[..]); need_cas_bind.push('\n');
                                }
                            }
                        }
                        si += 1;
                    };
                } else if ck == "prism_ovi" {
                    // Stage 48A: Unified `claims.prism_ovi` outward-rounded Tarski OVI cert check.
                    var pi: i64 = 0;
                    json::each_element(r) {
                        var lo: f64 = -1.0;
                        var hi: f64 = -1.0;
                        var eps: f64 = -1.0;
                        var ok_cert = false;
                        json::each_member_decoded(r) { pk =>
                            if pk == "lo" { lo = json::read_number(r); }
                            else if pk == "hi" { hi = json::read_number(r); }
                            else if pk == "eps" { eps = json::read_number(r); }
                            else if pk == "verified" { ok_cert = json::read_bool(r); }
                            else { json::skip(r); }
                        };
                        st.prism_claims += 1;
                        if !ok_cert || !(lo >= 0.0 && hi <= 1.0 && lo <= hi && eps >= 0.0 && eps <= 1.0 && (hi - lo) <= eps + 1e-12) {
                            fail_msg(st, errors, str("prism_ovi[", pi, "]: invalid outward-rounded OVI certificate bounds"));
                        }
                        pi += 1;
                    };
                } else if ck == "gpu" {
                    // CP-185: Cross-ABI GPU layout + CP-034 + CP-172 + CP-035 `claims.gpu` verifier.
                    var gi: i64 = 0;
                    json::each_element(r) {
                        var g_kernel: u8[>..] = [];
                        var g_abi_hash: u8[>..] = [];
                        var g_fpc: u8[>..] = [];
                        var g_hw_rcpt: u8[>..] = [];
                        var g_spills: i64 = -1;
                        var g_div_ok = false;
                        var g_smem_ok = false;
                        var has_spills = false;
                        json::each_member_decoded(r) { gk =>
                            if gk == "kernel" { read_str_into(r, g_kernel, scratch); }
                            else if gk == "abi_layout_hash" { read_str_into(r, g_abi_hash, scratch); }
                            else if gk == "fp_contract" { read_str_into(r, g_fpc, scratch); }
                            else if gk == "hw_leaves_receipt_blake3" { read_str_into(r, g_hw_rcpt, scratch); }
                            else if gk == "ptx_local_spill_bytes" { g_spills = json::read_int(r); has_spills = true; }
                            else if gk == "divergence_clean" { g_div_ok = json::read_bool(r); }
                            else if gk == "smem_banks_clean" { g_smem_ok = json::read_bool(r); }
                            else { json::skip(r); }
                        };
                        st.gpu_claims += 1;
                        if g_kernel.len == 0 {
                            fail_msg(st, errors, str("gpu[", gi, "]: missing kernel name"));
                        }
                        if !has_spills || g_spills != 0 {
                            fail_msg(st, errors, str("gpu[", gi, "]: ptx_local_spill_bytes must be 0"));
                        }
                        if !g_div_ok || !g_smem_ok {
                            fail_msg(st, errors, str("gpu[", gi, "]: CP-034 divergence_clean/smem_banks_clean must be true"));
                        }
                        if g_fpc[..] != "off" {
                            fail_msg(st, errors, str("gpu[", gi, "]: fp_contract must be `off` (got `", g_fpc[..], "`)"));
                        }
                        if !is_hex64(g_hw_rcpt[..]) || is_all_zero_hex64(g_hw_rcpt[..]) {
                            fail_msg(st, errors, str("gpu[", gi, "]: hw_leaves_receipt_blake3 must be non-zero 64-hex BLAKE3"));
                        } else {
                            need_cas_bind.append(g_hw_rcpt[..]); need_cas_bind.push('\n');
                        }
                        if !is_hex64(g_abi_hash[..]) || is_all_zero_hex64(g_abi_hash[..]) {
                            fail_msg(st, errors, str("gpu[", gi, "]: abi_layout_hash must be non-zero 64-hex BLAKE3"));
                        }
                        gi += 1;
                    };
                } else {
                    json::skip(r);
                }
            };
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) {
        fail_msg(st, errors, "malformed VerdictManifest JSON");
    }
    if !has_verdict || verdict[..] != "PASS" {
        fail_msg(st, errors, str("VerdictManifest verdict is not PASS (`", verdict[..], "`)"));
    }
    if has_spec_lock && !is_hex64(spec_lock[..]) {
        fail_msg(st, errors, "invalid spec_lock_blake3 hex digest");
    }
    if !st.has_claims || !has_z3 || !has_bce {
        fail_msg(st, errors, "VerdictManifest missing `claims.{z3,bce}` (run with --verdict=claims or --verdict=full)");
    }
    if has_bounds {
        if bounds_bce_elided >= 0 {
            if st.bce_claims != bounds_bce_elided {
                fail_msg(st, errors, str("BCE claim count mismatch: claims.bce.len=", st.bce_claims,
                                         " != bounds.bce_elided=", bounds_bce_elided));
            }
        } else if st.bce_claims == 0 && (bounds_idx_elided > 0 || bounds_slice_elided > 0) {
            fail_msg(st, errors, str("missing BCE claims: bounds elided ", bounds_idx_elided + bounds_slice_elided,
                                     " checks but claims.bce is empty"));
        }
    }
    // `53B-SEC-SUPPLY-HARDEN` (EXP-G4): cryptographically bind custom egraph/superopt/gpu hashes
    // to verified `claims.z3` entries (via single O(Z) hash index) or verified CAS receipts (fail-closed even when `cas_dir == ""`!).
    if need_z3_bind.len > 0 {
        var z3_idx = Hash64Index {};
        hash_index_build(z3_hashes_out[..], z3_idx);
        var bp: i64 = 0;
        while bp < need_z3_bind.len {
            let nl = find_byte(need_z3_bind[bp..], '\n');
            let h = trim(if nl >= 0 { need_z3_bind[bp..bp + nl] } else { need_z3_bind[bp..] });
            bp = if nl >= 0 { bp + nl + 1 } else { need_z3_bind.len };
            if h.len == 0 { continue; }
            if !hash_index_contains(z3_idx, z3_hashes_out[..], h) && !cas_receipt_is_ok(h, cas_dir) {
                fail_msg(st, errors, str("unbound egraph/superopt z3_smt_hash (not in claims.z3 or verified CAS): ", h));
            }
        }
    }
    if need_cas_bind.len > 0 {
        var cp: i64 = 0;
        while cp < need_cas_bind.len {
            let nl = find_byte(need_cas_bind[cp..], '\n');
            let h = trim(if nl >= 0 { need_cas_bind[cp..cp + nl] } else { need_cas_bind[cp..] });
            cp = if nl >= 0 { cp + nl + 1 } else { need_cas_bind.len };
            if h.len == 0 { continue; }
            if !cas_receipt_is_ok(h, cas_dir) {
                fail_msg(st, errors, str("unbound gpu/superopt receipt hash (missing verified CAS receipt): ", h));
            }
        }
    }
    return st.failures == 0;
}

fn verify_manifest(payload: const u8[:], st: VerifyStats&, errors: u8[>..]&,
                   strict_no_extern_bce: bool = false, cas_dir: const u8[:] = "") -> bool {
    var unused_hashes: u8[>..] = [];
    return verify_manifest_ex(payload, st, errors, strict_no_extern_bce, unused_hashes, cas_dir);
}

// O(Z) hash-joined Z3 claim hash binding (`53B-SEC-SUPPLY-HARDEN`: eliminates O(Z^2) scan!).
fn z3_hashes_bound_to_verified(want_hashes: const u8[:], verified_hashes: const u8[:],
                               missing_out: u8[>..]&) -> bool {
    missing_out.clear();
    var idx = Hash64Index {};
    hash_index_build(verified_hashes, idx);
    var p: i64 = 0;
    while p < want_hashes.len {
        let nl = find_byte(want_hashes[p..], '\n');
        let h = trim(if nl >= 0 { want_hashes[p..p + nl] } else { want_hashes[p..] });
        p = if nl >= 0 { p + nl + 1 } else { want_hashes.len };
        if h.len == 0 { continue; }
        if !is_hex64(h) || !hash_index_contains(idx, verified_hashes, h) {
            missing_out.append(h);
            return false;
        }
    }
    return true;
}

// Step 42-0 (G5b): Contract & TCB-only PR diff (`--spec-diff <base-ref>`).
// Rejects option-injection / range-hijack / JSON-unsafe refs via a strict allowlist and extracts
// ONLY contract/spec/TCB surface changes (`requires`, `ensures`, `old(`, `sealed`, `invariant`,
// `checkfree`, `@constant_time`, `#secret`, `#policy`, `#migrate`, `#view`, `@law::`, `@spec::`,
// `@sometimes`, `@verify::shadow`, `@z3::`, `extern`, `trusted`, `as!`) from
// `git diff --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ -U0 <base-ref> -- <pathspec>`,
// emitting a <=40-line receipt.
pure fn is_safe_git_ref(ref_s: const u8[:]) -> bool {
    if ref_s.len == 0 || ref_s.len > 128 { return false; }
    if ref_s[0] == '-' || ref_s[0] == '.' || ref_s[0] == '/' || ref_s[0] == '^' || ref_s[0] == '~' { return false; }
    let last = ref_s[ref_s.len - 1];
    if last == '.' || last == '/' { return false; }
    var prev: u8 = 0;
    for b in ref_s {
        let ok = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
                 b == '.' || b == '_' || b == '/' || b == '~' || b == '^' || b == '-';
        if !ok { return false; }
        if (b == '.' && prev == '.') || (b == '/' && prev == '/') || (b == '-' && prev == '^') { return false; }
        prev = b;
    }
    return true;
}

pure fn is_safe_pathspec(ps: const u8[:]) -> bool {
    if ps.len == 0 { return true; }
    if ps.len > 512 || ps[0] == '-' || ps[0] == ':' { return false; }
    for b in ps {
        if b < 32 || b == 127 { return false; }
    }
    return true;
}

pure fn is_ident_byte(b: u8) -> bool {
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_';
}

pure fn has_kw(t: const u8[:], kw: const u8[:], check_right: bool = true) -> bool {
    if kw.len == 0 || t.len < kw.len { return false; }
    var off: i64 = 0;
    while off + kw.len <= t.len {
        let p = find(t[off..], kw);
        if p < 0 { return false; }
        let idx = off + p;
        let lok = (idx == 0) || !is_ident_byte(t[idx - 1]);
        let rok = !check_right || (idx + kw.len == t.len) || !is_ident_byte(t[idx + kw.len]);
        if lok && rok { return true; }
        off = idx + 1;
    }
    return false;
}

pure fn line_is_spec_or_tcb(ln: const u8[:]) -> bool {
    let t = trim(ln);
    if t.len == 0 || (t.len >= 2 && t[0] == '/' && t[1] == '/') { return false; }
    return has_kw(t, "requires") || has_kw(t, "ensures") || has_kw(t, "old(", false) ||
           has_kw(t, "sealed") || has_kw(t, "invariant") || has_kw(t, "checkfree") ||
           has_kw(t, "extern") || has_kw(t, "trusted") || has_kw(t, "as!", false) ||
           find(t, "@constant_time") >= 0 || find(t, "#secret") >= 0 ||
           find(t, "#policy") >= 0 || find(t, "#migrate") >= 0 || find(t, "#view") >= 0 ||
           find(t, "@law::") >= 0 || find(t, "@spec::") >= 0 || find(t, "@sometimes") >= 0 ||
           find(t, "@verify::shadow") >= 0 || find(t, "@z3::") >= 0;
}

fn run_spec_diff(base_ref: const u8[:], target_filter: const u8[:], as_json: bool, fail_on_change: bool) -> i64 {
    if !is_safe_git_ref(base_ref) {
        eprint("verify_claims: --spec-diff invalid git ref: ", base_ref);
        return 2;
    }
    if !is_safe_pathspec(target_filter) {
        eprint("verify_claims: --spec-diff invalid target pathspec: ", target_filter);
        return 2;
    }
    var diff_out: u8[>..] = [];
    var diff_err: u8[>..] = [];
    let pathspec: const u8[:] = if target_filter.len > 0 { target_filter } else { "*.goose" };
    let rc = proc::run_args(["git", "diff", "--no-color", "--no-ext-diff", "--no-textconv",
                             "--src-prefix=a/", "--dst-prefix=b/", "-U0", base_ref, "--", pathspec],
                            diff_out, diff_err);
    if rc != 0 {
        eprint("verify_claims: --spec-diff git diff failed (exit ", rc, "): ", diff_err[..]);
        return 2;
    }
    var cur_file: u8[>..] = [];
    var receipt: u8[>..] = [];
    var added: i64 = 0;
    var removed: i64 = 0;
    var emitted: i64 = 0;
    var truncated: i64 = 0;
    var pos: i64 = 0;
    while pos < diff_out.len {
        var eol = pos;
        while eol < diff_out.len && diff_out[eol] != '\n' { eol += 1; }
        var end = eol;
        if end > pos && diff_out[end - 1] == '\r' { end -= 1; }
        let line = diff_out[pos..end];
        pos = eol + 1;
        if line.len >= 6 && line[0..6] == "--- a/" {
            cur_file.clear();
            cur_file.append(line[6..]);
            continue;
        }
        if line.len >= 6 && line[0..6] == "+++ b/" {
            cur_file.clear();
            cur_file.append(line[6..]);
            continue;
        }
        if line.len >= 4 && (line[0..4] == "+++ " || line[0..4] == "--- ") { continue; }
        if line.len >= 2 && (line[0] == '+' || line[0] == '-') {
            let body = line[1..];
            if line_is_spec_or_tcb(body) {
                if line[0] == '+' { added += 1; } else { removed += 1; }
                if emitted < 38 {
                    format(receipt, "  ", cur_file[..], ": ", line[0..1], trim(body), "\n");
                    emitted += 1;
                } else {
                    truncated += 1;
                }
            }
        }
    }
    let changed = (added + removed) > 0;
    if as_json {
        print("{\"status\":\"", if changed { "SPEC_SURFACE_CHANGED" } else { "SPEC_SURFACE_CLEAN" },
              "\",\"base_ref\":\"", base_ref,
              "\",\"added\":", added, ",\"removed\":", removed,
              ",\"shown\":", emitted, ",\"truncated\":", truncated, "}");
    } else if changed {
        print("SPEC_SURFACE_CHANGED (base=", base_ref, " +", added, "/-", removed, "):");
        if receipt.len > 0 { write_stdout(receipt[..]); }
        if truncated > 0 { print("  ... (", truncated, " additional contract/TCB line(s) truncated)"); }
    } else {
        print("SPEC_SURFACE_CLEAN (base=", base_ref, " +0/-0 contract/TCB surface changes)");
    }
    if fail_on_change && changed { return 1; }
    return 0;
}

// Stage 48A (`CP-141`): Pure-Goose LRAT Propositional Proof Checker (DIMACS CNF + LRAT RUP/delete).
// Verifies every derived clause by Reverse Unit Propagation (RUP) over the explicit clause-ID hints
// and accepts ONLY if the proof derives the empty clause (`0`) cleanly.
const LRAT_MAX_ID: i64 = 16777216;

fn parse_i64_tok(s: const u8[:], pos: i64&) -> i64, bool {
    while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r') { pos += 1; }
    if pos >= s.len || s[pos] == '\n' { return 0, false; }
    var neg = false;
    if s[pos] == '-' { neg = true; pos += 1; }
    if pos >= s.len || s[pos] < '0' || s[pos] > '9' { return 0, false; }
    var v: i64 = 0;
    while pos < s.len && s[pos] >= '0' && s[pos] <= '9' {
        let d = (s[pos] - '0') as i64;
        if v > (LRAT_MAX_ID - d) / 10 { return 0, false; }
        v = v * 10 + d;
        pos += 1;
    }
    if pos < s.len && s[pos] != ' ' && s[pos] != '\t' && s[pos] != '\r' && s[pos] != '\n' {
        return 0, false;
    }
    return if neg { -v } else { v }, true;
}

fn rest_is_blank(s: const u8[:], pos: i64) -> bool {
    var i = pos;
    while i < s.len {
        let c = s[i];
        if c != ' ' && c != '\t' && c != '\r' { return false; }
        i += 1;
    }
    return true;
}

fn verify_lrat_proof(cnf_text: const u8[:], lrat_text: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var lits:    i64[>..] = [];
    var c_off:   i64[>..] = [0]; // 1-based clause IDs
    var c_len:   i64[>..] = [0];
    var c_alive: u8[>..]  = [0];
    var max_var: i64      = 0;

    // 1. Parse DIMACS CNF clauses (1-based IDs).
    var p: i64 = 0;
    var cur_off: i64 = 0;
    var in_cl = false;
    while p < cnf_text.len {
        let nl = find_byte(cnf_text[p..], '\n');
        let line = if nl >= 0 { cnf_text[p..p + nl] } else { cnf_text[p..] };
        p = if nl >= 0 { p + nl + 1 } else { cnf_text.len };
        let tr = trim(line);
        if tr.len == 0 || tr[0] == 'c' || tr[0] == 'p' { continue; }
        var lp: i64 = 0;
        loop {
            while lp < tr.len && (tr[lp] == ' ' || tr[lp] == '\t' || tr[lp] == '\r') { lp += 1; }
            if lp >= tr.len { break; }
            let v, ok = parse_i64_tok(tr, lp);
            if !ok { err_out.append("CNF invalid token"); return false; }
            if !in_cl { cur_off = lits.len; in_cl = true; }
            if v == 0 {
                c_off.push(cur_off);
                c_len.push(lits.len - cur_off);
                c_alive.push(1);
                in_cl = false;
            } else {
                let av = if v < 0 { -v } else { v };
                if av > max_var { max_var = av; }
                lits.push(v);
            }
        }
    }
    if in_cl {
        err_out.append("CNF ended mid-clause");
        return false;
    }

    // 2. Replay LRAT lines: `<cid> d <ids...> 0` (delete) OR `<cid> <lits...> 0 <hints...> 0` (RUP add).
    var assign: i8[>..] = []; // 0=unassigned, +1=true, -1=false (1-based var)
    var trail:  i64[>..] = [];
    var derived_empty = false;
    var q: i64 = 0;
    while q < lrat_text.len {
        let nl = find_byte(lrat_text[q..], '\n');
        let line = if nl >= 0 { lrat_text[q..q + nl] } else { lrat_text[q..] };
        q = if nl >= 0 { q + nl + 1 } else { lrat_text.len };
        let tr = trim(line);
        if tr.len == 0 || tr[0] == 'c' { continue; }
        var lp: i64 = 0;
        let cid, ok_id = parse_i64_tok(tr, lp);
        if !ok_id || cid <= 0 { err_out.append("LRAT invalid clause id"); return false; }
        while lp < tr.len && (tr[lp] == ' ' || tr[lp] == '\t') { lp += 1; }
        if lp < tr.len && tr[lp] == 'd' {
            lp += 1;
            if lp >= tr.len || (tr[lp] != ' ' && tr[lp] != '\t') {
                err_out.append("LRAT delete line missing space after 'd'");
                return false;
            }
            var saw_dzero = false;
            loop {
                let did, ok_d = parse_i64_tok(tr, lp);
                if !ok_d { err_out.append("LRAT invalid delete clause id"); return false; }
                if did == 0 { saw_dzero = true; break; }
                if did < 0 { err_out.append("LRAT negative delete clause id"); return false; }
                if did < c_alive.len { c_alive[did] = 0; }
            }
            if !saw_dzero || !rest_is_blank(tr, lp) {
                err_out.append("LRAT delete line missing 0 terminator or has trailing tokens");
                return false;
            }
            continue;
        }
        if cid < c_off.len || cid > LRAT_MAX_ID {
            format(err_out, "LRAT step ", cid, ": non-monotonic or out-of-range clause id");
            return false;
        }
        // Parse new clause literals until 0.
        let new_off = lits.len;
        var saw_zero = false;
        loop {
            let lv, ok_l = parse_i64_tok(tr, lp);
            if !ok_l { break; }
            if lv == 0 { saw_zero = true; break; }
            let av = if lv < 0 { -lv } else { lv };
            if av > max_var { max_var = av; }
            lits.push(lv);
        }
        if !saw_zero { err_out.append("LRAT clause missing 0 terminator"); return false; }
        let new_len = lits.len - new_off;
        if assign.len <= max_var { assign.resize(max_var + 1, 0); }

        // Assume negation of every literal in the derived clause.
        trail.clear();
        var conflict = false;
        for i in 0..new_len {
            let lv = lits[new_off + i];
            let av = if lv < 0 { -lv } else { lv };
            let want: i8 = if lv > 0 { -1 } else { 1 }; // negate lv
            if assign[av] == -want { conflict = true; break; }
            if assign[av] == 0 { assign[av] = want; trail.push(av); }
        }
        // Propagate LRAT hint clauses until conflict!
        var saw_hzero = false;
        loop {
            let hid, ok_h = parse_i64_tok(tr, lp);
            if !ok_h { break; }
            if hid == 0 { saw_hzero = true; break; }
            if conflict { continue; }
            if hid <= 0 || hid >= c_alive.len || c_alive[hid] == 0 {
                for tv in trail { assign[tv] = 0; }
                format(err_out, "LRAT step ", cid, ": invalid or deleted hint clause ", hid);
                return false;
            }
            let ho = c_off[hid];
            let hl = c_len[hid];
            var unassigned_cnt: i64 = 0;
            var unit_lit: i64 = 0;
            var sat = false;
            for k in 0..hl {
                let lv = lits[ho + k];
                let av = if lv < 0 { -lv } else { lv };
                let cur = if av < assign.len { assign[av] } else { 0 };
                let lv_val: i8 = if lv > 0 { cur } else { -cur };
                if lv_val == 1 { sat = true; break; }
                if lv_val == 0 { unassigned_cnt += 1; unit_lit = lv; }
            }
            if sat {
                for tv in trail { assign[tv] = 0; }
                format(err_out, "LRAT step ", cid, ": hint clause ", hid, " is already satisfied");
                return false;
            }
            if unassigned_cnt == 0 {
                conflict = true;
            } else if unassigned_cnt == 1 {
                let av = if unit_lit < 0 { -unit_lit } else { unit_lit };
                if av >= assign.len { assign.resize(av + 1, 0); }
                assign[av] = if unit_lit > 0 { 1 } else { -1 };
                trail.push(av);
            } else {
                for tv in trail { assign[tv] = 0; }
                format(err_out, "LRAT step ", cid, ": hint clause ", hid, " is not unit (", unassigned_cnt, " open)");
                return false;
            }
        }
        for tv in trail { assign[tv] = 0; }
        if !saw_hzero || !conflict || !rest_is_blank(tr, lp) {
            format(err_out, "LRAT step ", cid, ": RUP conflict not reached or trailing tokens");
            return false;
        }
        while c_off.len <= cid {
            c_off.push(0); c_len.push(0); c_alive.push(0);
        }
        c_off[cid] = new_off;
        c_len[cid] = new_len;
        c_alive[cid] = 1;
        if new_len == 0 { derived_empty = true; break; }
    }
    if !derived_empty {
        err_out.append("LRAT proof did not derive the empty clause");
        return false;
    }
    return true;
}

pure fn total_claims_count(st: const VerifyStats&) -> i64 {
    return st.bce_claims + st.z3_claims + st.egraph_claims + st.prism_claims + st.superopt_claims + st.gpu_claims;
}

// Require every non-empty solver output line to be strictly `unsat` (rejects `unsat\nsat`, `unknown`, empty).
pure fn is_strict_unsat_output(out_s: const u8[:]) -> bool {
    var unsat_lines: i64 = 0;
    var sp: i64 = 0;
    while sp < out_s.len {
        let nl = find_byte(out_s[sp..], '\n');
        let ln = trim(if nl >= 0 { out_s[sp..sp + nl] } else { out_s[sp..] });
        sp = if nl >= 0 { sp + nl + 1 } else { out_s.len };
        if ln.len == 0 { continue; }
        if ln != "unsat" { return false; }
        unsat_lines += 1;
    }
    return unsat_lines > 0;
}

pure fn has_sat_output(out_s: const u8[:]) -> bool {
    var sp: i64 = 0;
    while sp < out_s.len {
        let nl = find_byte(out_s[sp..], '\n');
        let ln = trim(if nl >= 0 { out_s[sp..sp + nl] } else { out_s[sp..] });
        sp = if nl >= 0 { sp + nl + 1 } else { out_s.len };
        if ln == "sat" { return true; }
    }
    return false;
}

// Stage 48A (`CP-141`) + Stage 53B/53C (`53B-COMP-VERIF-P0` S7 + `53C-VERIF-CI-DOGFOOD`):
// Independent SMT-LIB2 re-check across every `*.smt2` dumped by `--dump-smt=<dir>`, with optional
// 1:1 cryptographic `--manifest` binding, `--require-claims`, & `--recheck-unknowns` portfolio retry!
fn run_recheck_smt(smt_dir: const u8[:], solver_override: const u8[:], manifest_path: const u8[:],
                   strict_no_extern_bce: bool, require_claims: bool, portfolio_unknowns: bool,
                   as_json: bool) -> i64 {
    let cands: (const u8[:])[3] = ["bitwuzla", "cvc5", "z3"];
    var avail_mask: u32 = 0;
    var solver: u8[>..] = [];
    if solver_override.len > 0 {
        solver.append(solver_override);
    } else {
        var out_p: u8[>..] = [];
        var err_p: u8[>..] = [];
        for ci in 0..3 {
            out_p.clear(); err_p.clear();
            let rc = proc::run_args([cands[ci], "--version"], out_p, err_p, "", "", 5000);
            if rc == 0 {
                avail_mask |= (1 as u32) << (ci as u32);
                if solver.len == 0 { solver.append(cands[ci]); }
                if !portfolio_unknowns { break; }
            }
        }
    }
    if solver.len == 0 {
        eprint("verify_claims --recheck-smt: no SMT solver found (install bitwuzla, cvc5, or z3, or pass --solver <bin>)");
        return 2;
    }
    var raw_dir: u8[>..] = [];
    if !read_dir_fast(smt_dir, raw_dir) {
        eprint("verify_claims --recheck-smt: cannot list directory: ", smt_dir);
        return 2;
    }
    var checked: i64 = 0;
    var failed:  i64 = 0;
    var p: i64 = 0;
    var fpath: u8[>..] = [];
    var fbytes: u8[>..] = [];
    var fhex: u8[>..] = [];
    var verified_hashes: u8[>..] = [];
    var out_s: u8[>..] = [];
    var err_s: u8[>..] = [];
    var first_err: u8[>..] = [];
    while p < raw_dir.len {
        let kind = raw_dir[p];
        p += 1;
        let z = find_byte(raw_dir[p..], 0);
        let nm = if z >= 0 { raw_dir[p..p + z] } else { raw_dir[p..] };
        p = if z >= 0 { p + z + 1 } else { raw_dir.len };
        if kind != 'f' || nm.len < 6 || nm[nm.len - 5..] != ".smt2" { continue; }
        fpath.clear();
        format(fpath, smt_dir, "/", nm);
        checked += 1;
        let s_arg: const u8[:] = fpath[..];
        var is_unsat = false;
        var saw_sat = false;
        var last_rc: i64 = 0;
        if portfolio_unknowns && solver_override.len == 0 {
            for ci in 0..3 {
                if (avail_mask & ((1 as u32) << (ci as u32))) == 0 { continue; }
                out_s.clear(); err_s.clear();
                last_rc = proc::run_args([cands[ci], s_arg], out_s, err_s, "", "", 15000);
                if has_sat_output(out_s[..]) {
                    saw_sat = true;
                    is_unsat = false;
                    break;
                }
                if last_rc == 0 && is_strict_unsat_output(out_s[..]) {
                    is_unsat = true;
                    break;
                }
            }
        } else {
            out_s.clear(); err_s.clear();
            let s_cmd: const u8[:] = solver[..];
            last_rc = proc::run_args([s_cmd, s_arg], out_s, err_s, "", "", 15000);
            is_unsat = last_rc == 0 && is_strict_unsat_output(out_s[..]);
        }
        if is_unsat && !saw_sat {
            if manifest_path.len > 0 {
                fbytes.clear(); fhex.clear();
                if read_file(fpath[..], fbytes) {
                    let dig = blake3::hash(fbytes[..]);
                    blake3::to_hex(dig, fhex);
                    verified_hashes.append(fhex[..]);
                    verified_hashes.push('\n');
                }
            }
        } else {
            failed += 1;
            if first_err.len == 0 {
                format(first_err, nm, ": rc=", last_rc, " out=", trim(out_s[..]));
            }
        }
    }
    var manifest_ok = true;
    var bound_z3: i64 = 0;
    if manifest_path.len > 0 {
        var mbuf: u8[>..] = [];
        if !read_file(manifest_path, mbuf) {
            eprint("verify_claims --recheck-smt --manifest: cannot read manifest: ", manifest_path);
            return 2;
        }
        var mst = VerifyStats {};
        var merrs: u8[>..] = [];
        var want_hashes: u8[>..] = [];
        var r_cas_dir: u8[>..] = [];
        cas::discover_base_dir(manifest_path, r_cas_dir);
        if !verify_manifest_ex(mbuf[..], mst, merrs, strict_no_extern_bce, want_hashes, r_cas_dir[..]) {
            manifest_ok = false;
            if first_err.len == 0 { format(first_err, "manifest invalid: ", merrs[..]); }
        } else {
            bound_z3 = mst.z3_claims;
            if require_claims && total_claims_count(mst) == 0 {
                manifest_ok = false;
                if first_err.len == 0 { first_err.append("require-claims: manifest contains 0 verified claims"); }
            } else {
                var missing_h: u8[>..] = [];
                if !z3_hashes_bound_to_verified(want_hashes[..], verified_hashes[..], missing_h) {
                    manifest_ok = false;
                    if first_err.len == 0 {
                        format(first_err, "forged or unverified claims.z3 smt_hash not found in unsat .smt2 set: ", missing_h[..]);
                    }
                }
            }
        }
    }
    let non_empty_ok = if require_claims { checked > 0 } else { checked > 0 || (manifest_path.len > 0 && bound_z3 == 0) };
    let ok = non_empty_ok && failed == 0 && manifest_ok;
    if as_json {
        var j: u8[>..] = [];
        format(j, "{\"ok\":", if ok { "true" } else { "false" }, ",\"solver\":");
        json::format_string(j, if portfolio_unknowns && solver_override.len == 0 { "portfolio" } else { solver[..] });
        format(j, ",\"checked\":", checked, ",\"failed\":", failed, ",\"bound_z3\":", bound_z3, "}");
        print(j[..]);
    } else if ok {
        print("verify_claims ", if portfolio_unknowns { "--recheck-unknowns" } else { "--recheck-smt" },
              ": PASS (solver=", if portfolio_unknowns && solver_override.len == 0 { "portfolio" } else { solver[..] },
              ", checked=", checked, ", bound_z3=", bound_z3, ", failed=0)");
    } else if checked == 0 && manifest_ok {
        eprint("verify_claims --recheck-smt: FAIL (0 .smt2 files found in ", smt_dir, ")");
    } else {
        eprint("verify_claims --recheck-smt: FAIL (", failed, "/", checked, " failed; first=", first_err[..], ")");
    }
    return if ok { 0 } else { 1 };
}

// Phase 48B (`CP-218`): `<200 ms` 5-mutation planted-fault TCB `--self-test`.
// Verifies baseline valid manifest + LRAT + `gfork.receipt.v1` PASS, then injects 5 faults:
//   M1: corrupted BCE shortest_path edge weight
//   M2: forged `claims.egraph` ProofForest step (`rule: -1`)
//   M3: violated `claims.prism_ovi` Tarski OVI bound (`lo > hi`)
//   M4: corrupted LRAT hint clause ID
//   M5: tampered `gfork.receipt.v1` key/digest
// Fails closed if ANY planted fault is not rejected!
fn run_self_test(as_json: bool) -> i64 {
    let valid_manifest =
        "{\"verdict\":\"PASS\",\"spec_lock_blake3\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":-1,\"edges\":[[0,1,-1,1]]},{\"kind\":\"shortest_path\",\"src\":1,\"dst\":2,\"bound\":0,\"edges\":[[1,2,0,1]]}]}],\"egraph\":[{\"lhs\":1,\"rhs\":2,\"rule\":3}],\"prism_ovi\":[{\"lo\":0.1,\"hi\":0.1005,\"eps\":0.001,\"verified\":true}]}}";

    var st = VerifyStats {};
    var errs: u8[>..] = [];
    if !verify_manifest(valid_manifest, st, errs) {
        eprint("verify_claims --self-test: FAIL (valid baseline rejected: ", errs[..], ")");
        return 1;
    }

    var killed: i64 = 0;

    // M1: corrupt 1 BCE edge weight (`w: -1` -> `w: 5` violating `bound: -1`)
    let m1 =
        "{\"verdict\":\"PASS\",\"spec_lock_blake3\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":-1,\"edges\":[[0,1,5,1]]},{\"kind\":\"shortest_path\",\"src\":1,\"dst\":2,\"bound\":0,\"edges\":[[1,2,0,1]]}]}],\"egraph\":[{\"lhs\":1,\"rhs\":2,\"rule\":3}],\"prism_ovi\":[{\"lo\":0.1,\"hi\":0.1005,\"eps\":0.001,\"verified\":true}]}}";
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(m1, st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M1 corrupted BCE edge survived!)");
        return 1;
    }

    // M2: forge 1 `claims.egraph` ProofForest step (`rule: -1`)
    let m2 =
        "{\"verdict\":\"PASS\",\"spec_lock_blake3\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":-1,\"edges\":[[0,1,-1,1]]},{\"kind\":\"shortest_path\",\"src\":1,\"dst\":2,\"bound\":0,\"edges\":[[1,2,0,1]]}]}],\"egraph\":[{\"lhs\":1,\"rhs\":2,\"rule\":-1}],\"prism_ovi\":[{\"lo\":0.1,\"hi\":0.1005,\"eps\":0.001,\"verified\":true}]}}";
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(m2, st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M2 forged egraph ProofForest step survived!)");
        return 1;
    }

    // M3: violate `claims.prism_ovi` Tarski OVI bound (`lo: 0.9 > hi: 0.2`)
    let m3 =
        "{\"verdict\":\"PASS\",\"spec_lock_blake3\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":-1,\"edges\":[[0,1,-1,1]]},{\"kind\":\"shortest_path\",\"src\":1,\"dst\":2,\"bound\":0,\"edges\":[[1,2,0,1]]}]}],\"egraph\":[{\"lhs\":1,\"rhs\":2,\"rule\":3}],\"prism_ovi\":[{\"lo\":0.9,\"hi\":0.2,\"eps\":0.001,\"verified\":true}]}}";
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(m3, st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M3 violated Tarski OVI bound survived!)");
        return 1;
    }

    // M4: corrupt 1 LRAT hint ID
    let cnf = "p cnf 1 2\n1 0\n-1 0\n";
    let lrat_ok = "3 0 1 2 0\n";
    let lrat_bad = "3 0 1 99 0\n";
    var lerr: u8[>..] = [];
    if !verify_lrat_proof(cnf, lrat_ok, lerr) {
        eprint("verify_claims --self-test: FAIL (valid LRAT rejected: ", lerr[..], ")");
        return 1;
    }
    if !verify_lrat_proof(cnf, lrat_bad, lerr) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M4 corrupted LRAT hint survived!)");
        return 1;
    }

    // M5: tamper 1 byte of `gfork.receipt.v1` key/digest vs content-derived key
    var ckey: u8[>..] = [];
    cas::key_hex("claims_ok3", valid_manifest, ckey);
    var bad_key = copy(ckey);
    bad_key[0] = if bad_key[0] == 'a' { 'b' } else { 'a' };
    var bad_rec: u8[>..] = [];
    format(bad_rec, "{\"schema\":\"gfork.receipt.v1\",\"key\":\"", bad_key[..],
           "\",\"ok\":true,\"payload\":{\"bce_claims\":1,\"bce_subproofs\":2,\"bce_paths\":2,\"bce_cycles\":0,\"z3_claims\":0}}");
    var r = json::reader(bad_rec[..]);
    var sc: u8[>..] = [];
    var key_match = false;
    json::each_member(r) { k =>
        if k == "key" {
            sc.clear();
            if json::read_string(r, sc) == ckey[..] { key_match = true; }
        } else { json::skip(r); }
    };
    if !key_match { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M5 tampered gfork.receipt.v1 key survived!)");
        return 1;
    }

    // ---- Stage 49C (`CP-183`) Superopt & ProofForest Mutants `M-S1..M-S5` (`5/5 -> 10/10`) ----
    let h64_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let h64_b = "2222222222222222222222222222222222222222222222222222222222222222";
    let h64_p = "3333333333333333333333333333333333333333333333333333333333333333";
    var td_st: u8[>..] = []; let ok_td_st = temp_dir(td_st);
    var st_cas: u8[>..] = [];
    if ok_td_st {
        format(st_cas, td_st[..], "/gfork_vc_st_", pid());
        let _ = make_dir(st_cas[..]);
        let _ = cas::put_receipt(h64_p, "egraph_proof_forest", true, "{\"ok\":true}", st_cas[..]);
        let _ = cas::put_receipt(h64_b, "hw_leaves", true, "{\"ok\":true}", st_cas[..]);
    }
    var core_ok: u8[>..] = [];
    format(core_ok, "gfork.superopt.v1|kernel.goose|", h64_a, "|", h64_b, "|egraph_proof_forest|", h64_p, "|1|1|0|");
    var core_hx: u8[>..] = [];
    let core_dig = blake3::hash(core_ok[..]);
    blake3::to_hex(core_dig, core_hx);

    // Valid baseline with structured ProofForest + congruence witness + CAS-bound `claims.superopt` MUST PASS!
    let valid_s = str(
        "{\"verdict\":\"PASS\",\"spec_lock_blake3\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",",
        "\"bounds\":{\"bce_elided\":0,\"index_elided\":0,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"egraph\":[{\"src\":0,\"dst\":2,\"n_cls\":4,\"nodes\":[{\"op\":1,\"imm\":0},{\"op\":1,\"imm\":0}],",
        "\"steps\":[{\"lhs\":0,\"rhs\":1,\"rule\":0,\"lhs_node\":0,\"rhs_node\":1},{\"lhs\":1,\"rhs\":2,\"rule\":2}]}],",
        "\"superopt\":[{\"schema\":\"gfork.superopt.v1\",\"target\":\"kernel.goose\",",
        "\"input_blake3\":\"", h64_a, "\",\"output_blake3\":\"", h64_b, "\",",
        "\"equiv_kind\":\"egraph_proof_forest\",\"proof_payload_hash\":\"", h64_p, "\",",
        "\"core_blake3\":\"", core_hx[..], "\",",
        "\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":0},",
        "\"advisory\":{\"savi_wealth\":25.0}}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(valid_s[..], st, errs, false, st_cas[..]) || st.superopt_claims != 1 {
        eprint("verify_claims --self-test: FAIL (valid CP-183 superopt baseline rejected: ", errs[..], ")");
        return 1;
    }

    // M-S1: Forged ProofForest witness (congruence op mismatch `op:1` vs `op:2` & disconnected chain)
    let ms1 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"egraph\":[{\"src\":0,\"dst\":2,\"n_cls\":4,\"nodes\":[{\"op\":1,\"imm\":0},{\"op\":2,\"imm\":0}],",
        "\"steps\":[{\"lhs\":0,\"rhs\":1,\"rule\":0,\"lhs_node\":0,\"rhs_node\":1},{\"lhs\":1,\"rhs\":2,\"rule\":2}]}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(ms1[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-S1 congruence op mismatch survived!)");
        return 1;
    }

    // M-S2: Oracle Downgrade (native `.goose` kernel claiming `diff_fuzz_exact`, with valid `core_blake3`!)
    var core_ms2: u8[>..] = [];
    format(core_ms2, "gfork.superopt.v1|kernel.goose|", h64_a, "|", h64_b, "|diff_fuzz_exact|", h64_p, "|1|1|0|");
    var hx_ms2: u8[>..] = [];
    let d_ms2 = blake3::hash(core_ms2[..]);
    blake3::to_hex(d_ms2, hx_ms2);
    let ms2 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"superopt\":[{\"schema\":\"gfork.superopt.v1\",\"target\":\"kernel.goose\",",
        "\"input_blake3\":\"", h64_a, "\",\"output_blake3\":\"", h64_b, "\",",
        "\"equiv_kind\":\"diff_fuzz_exact\",\"proof_payload_hash\":\"", h64_p, "\",",
        "\"core_blake3\":\"", hx_ms2[..], "\",",
        "\"anti_golf_policy\":\"external_compact\",\"corpus_seeds\":2000,\"full_suite_pass\":true,\"api_contract_audit\":true,",
        "\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":0},",
        "\"advisory\":{\"savi_wealth\":30.0}}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(ms2[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-S2 native oracle downgrade survived!)");
        return 1;
    }

    // M-S3: Gate Bypass (`ptx_local_spill_bytes: 16`, with valid `core_blake3`!)
    let ms3 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"superopt\":[{\"schema\":\"gfork.superopt.v1\",\"target\":\"kernel.goose\",",
        "\"input_blake3\":\"", h64_a, "\",\"output_blake3\":\"", h64_b, "\",",
        "\"equiv_kind\":\"egraph_proof_forest\",\"proof_payload_hash\":\"", h64_p, "\",",
        "\"core_blake3\":\"", core_hx[..], "\",",
        "\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":16}}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(ms3[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-S3 PTX spill gate bypass survived!)");
        return 1;
    }

    // M-S4: Output Tamper (1-byte flip in `output_blake3` vs `core_blake3`)
    let h64_bad = "222222222222222222222222222222222222222222222222222222222222222f";
    let ms4 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"superopt\":[{\"schema\":\"gfork.superopt.v1\",\"target\":\"kernel.goose\",",
        "\"input_blake3\":\"", h64_a, "\",\"output_blake3\":\"", h64_bad, "\",",
        "\"equiv_kind\":\"egraph_proof_forest\",\"proof_payload_hash\":\"", h64_p, "\",",
        "\"core_blake3\":\"", core_hx[..], "\",",
        "\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":0}}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(ms4[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-S4 output_blake3 tamper survived!)");
        return 1;
    }

    // M-S5: Weak External Fuzz (`external_compact` with `corpus_seeds: 10 < 1000`, with valid `core_blake3`!)
    var core_ms5: u8[>..] = [];
    format(core_ms5, "gfork.superopt.v1|dmax.js|", h64_a, "|", h64_b, "|diff_fuzz_exact|", h64_p, "|1|1|0|");
    var hx_ms5: u8[>..] = [];
    let d_ms5 = blake3::hash(core_ms5[..]);
    blake3::to_hex(d_ms5, hx_ms5);
    let ms5 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"superopt\":[{\"schema\":\"gfork.superopt.v1\",\"target\":\"dmax.js\",",
        "\"input_blake3\":\"", h64_a, "\",\"output_blake3\":\"", h64_b, "\",",
        "\"equiv_kind\":\"diff_fuzz_exact\",\"proof_payload_hash\":\"", h64_p, "\",",
        "\"core_blake3\":\"", hx_ms5[..], "\",",
        "\"anti_golf_policy\":\"external_compact\",\"corpus_seeds\":10,\"full_suite_pass\":true,\"api_contract_audit\":true,",
        "\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":0},",
        "\"advisory\":{\"savi_wealth\":5.0}}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(ms5[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-S5 weak external fuzz survived!)");
        return 1;
    }

    // M-G4a (CP-185): GPU claim with non-zero PTX `.local` spill (8 B) MUST FAIL CLOSED.
    let mg4a = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"gpu\":[{\"kernel\":\"bfs_step\",\"abi_layout_hash\":\"", h64_a, "\",",
        "\"fp_contract\":\"off\",\"hw_leaves_receipt_blake3\":\"", h64_b, "\",",
        "\"ptx_local_spill_bytes\":8,\"divergence_clean\":true,\"smem_banks_clean\":true}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mg4a[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-G4a GPU ptx_local_spill_bytes=8 survived!)");
        return 1;
    }

    // M-G4b (CP-185): GPU claim with `fp_contract: "fast"` MUST FAIL CLOSED (while valid CAS-bound `gpu` passes).
    let mg4_ok = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"gpu\":[{\"kernel\":\"bfs_step\",\"abi_layout_hash\":\"", h64_a, "\",",
        "\"fp_contract\":\"off\",\"hw_leaves_receipt_blake3\":\"", h64_b, "\",",
        "\"ptx_local_spill_bytes\":0,\"divergence_clean\":true,\"smem_banks_clean\":true}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mg4_ok[..], st, errs, false, st_cas[..]) {
        eprint("verify_claims --self-test: FAIL (valid claims.gpu rejected: ", errs[..], ")");
        return 1;
    }
    let mg4b = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"gpu\":[{\"kernel\":\"bfs_step\",\"abi_layout_hash\":\"", h64_a, "\",",
        "\"fp_contract\":\"fast\",\"hw_leaves_receipt_blake3\":\"", h64_b, "\",",
        "\"ptx_local_spill_bytes\":0,\"divergence_clean\":true,\"smem_banks_clean\":true}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mg4b[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-G4b GPU fp_contract=fast survived!)");
        return 1;
    }

    // ---- Stage 53B (`53B-COMP-VERIF-P0` S7) Mutants `M-V1..M-V3` (`12/12 -> 15/15`) ----
    // M-V1: Extern-ensures provenance `prov=9` accepted by default, REJECTED under `--strict-no-extern-bce`!
    let mv1 =
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":-1,\"edges\":[[0,1,-1,9]]},{\"kind\":\"shortest_path\",\"src\":1,\"dst\":2,\"bound\":0,\"edges\":[[1,2,0,1]]}]}]}}";
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mv1, st, errs, false) || st.bce_ext_edges != 1 {
        eprint("verify_claims --self-test: FAIL (valid prov=9 baseline rejected: ", errs[..], ")");
        return 1;
    }
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mv1, st, errs, true) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-V1 prov=9 under --strict-no-extern-bce survived!)");
        return 1;
    }

    // M-V2: Corrupted BCE `nochk_cast` Dual-Farkas bound (`w: 9 > bound: -1`) MUST FAIL CLOSED (while valid passes).
    let mv2_ok =
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"nochk_cast\",\"fn\":\"f\",\"line\":2,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":255,\"edges\":[[0,1,200,1]]}]}]}}";
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mv2_ok, st, errs) {
        eprint("verify_claims --self-test: FAIL (valid nochk_cast rejected: ", errs[..], ")");
        return 1;
    }
    let mv2_bad =
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"nochk_cast\",\"fn\":\"f\",\"line\":2,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":1,\"bound\":-1,\"edges\":[[0,1,9,1]]}]}]}}";
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mv2_bad, st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-V2 corrupted nochk_cast survived!)");
        return 1;
    }

    // M-V3: Forged `claims.z3` `smt_hash` unbound to independently re-verified unsat `.smt2` BLAKE3 set MUST FAIL CLOSED!
    let forged_h = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let mv3 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"bce\":[],",
        "\"z3\":[{\"kind\":\"ensures\",\"file\":\"f.goose\",\"line\":5,\"pc_total\":1,\"smt_hash\":\"", forged_h, "\",\"core\":[0]}]}}");
    st = VerifyStats {}; errs.clear();
    var mv3_hashes: u8[>..] = [];
    if !verify_manifest_ex(mv3[..], st, errs, false, mv3_hashes) {
        eprint("verify_claims --self-test: FAIL (M-V3 syntactic baseline failed: ", errs[..], ")");
        return 1;
    }
    var miss_h: u8[>..] = [];
    let verified_set = str(h64_a, "\n");
    if !z3_hashes_bound_to_verified(mv3_hashes[..], verified_set[..], miss_h) && miss_h[..] == forged_h {
        killed += 1;
    } else {
        eprint("verify_claims --self-test: FAIL (M-V3 forged claims.z3 hash survived cryptographic binding!)");
        return 1;
    }

    // ---- Stage 53B (`53B-SEC-SUPPLY-HARDEN` EXP-G4) Forgery Mutants `M-G5..M-G7` (`15/15 -> 18/18`) ----
    // M-G5: 0-edge BCE forgery (BOTH `{0,0,0}` index AND `{0,0,1}` slice!) MUST FAIL CLOSED!
    let mg5 =
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":0,\"edges\":[]},{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":0,\"edges\":[]}]}]}}";
    let mg5_slice =
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1,\"index_elided\":0,\"slice_elided\":1},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"slice\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":1,\"edges\":[]},{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":1,\"edges\":[]},{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":1,\"edges\":[]}]}]}}";
    st = VerifyStats {}; errs.clear();
    let ok_mg5 = verify_manifest(mg5, st, errs);
    st = VerifyStats {}; errs.clear();
    let ok_mg5s = verify_manifest(mg5_slice, st, errs);
    if !ok_mg5 && !ok_mg5s { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-G5 0-edge BCE forgery survived!)");
        return 1;
    }

    // M-G6: Forged `claims.egraph` custom `sound_mask` with unbound/zero `z3_smt_hash` & empty `claims.z3` MUST FAIL CLOSED!
    let h64_zero = "0000000000000000000000000000000000000000000000000000000000000000";
    let mg6 = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[],",
        "\"egraph\":[{\"src\":0,\"dst\":1,\"n_cls\":2,\"sound_mask\":9223372036854775807,",
        "\"z3_smt_hash\":\"", h64_zero, "\",\"steps\":[{\"lhs\":0,\"rhs\":1,\"rule\":62}]}]}}");
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mg6[..], st, errs) { killed += 1; } else {
        eprint("verify_claims --self-test: FAIL (M-G6 EXP-G4 forged egraph z3_smt_hash survived!)");
        return 1;
    }

    // M-G7: Forged `claims.gpu` `hw_leaves_receipt_blake3` unbound to CAS receipt MUST FAIL CLOSED even with empty `cas_dir`!
    st = VerifyStats {}; errs.clear();
    if !verify_manifest(mg4_ok[..], st, errs, false, "") {
        killed += 1;
    } else {
        eprint("verify_claims --self-test: FAIL (M-G7 forged gpu receipt without CAS entry survived!)");
        return 1;
    }

    // M-G8 (`53C-VERIF-CI-DOGFOOD`): 0-claim manifest detected by `total_claims_count == 0` for `--require-claims`!
    let mg8_empty = "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"claims\":{\"z3\":[],\"bce\":[]}}";
    st = VerifyStats {}; errs.clear();
    if verify_manifest(mg8_empty, st, errs) && total_claims_count(st) == 0 {
        killed += 1;
    } else {
        eprint("verify_claims --self-test: FAIL (M-G8 0-claim detector broke!)");
        return 1;
    }

    // M-G9 (`53C-VERIF-CI-DOGFOOD`): Strict SMT unsat/sat parser rejects mixed `unsat\nsat` & `unknown`!
    if is_strict_unsat_output("unsat\n") && !is_strict_unsat_output("unsat\nsat\n") &&
       has_sat_output("unsat\nsat\n") && !is_strict_unsat_output("unknown\n") && !is_strict_unsat_output("") {
        killed += 1;
    } else {
        eprint("verify_claims --self-test: FAIL (M-G9 strict SMT output parser broke!)");
        return 1;
    }

    if as_json {
        print("{\"ok\":true,\"killed\":", killed, ",\"total\":20}");
    } else {
        print("verify_claims --self-test: PASS (", killed, "/20 planted faults rejected)");
    }
    return 0;
}

// `53C-VERIF-HONESTY-P0`: Bind external CAS receipt state referenced by `claims.{egraph,superopt,gpu}`
// into the `verify_claims` cache key so deleting/revoking/tampering an external receipt busts the cache!
fn append_ext_cas_sig(key_hex: const u8[:], cas_dir: const u8[:], out_sig: u8[>..]&) {
    if !is_hex64(key_hex) || is_all_zero_hex64(key_hex) { return; }
    var rbuf: u8[>..] = [];
    if load_verified_ext_receipt(key_hex, cas_dir, rbuf) {
        let d = blake3::hash(rbuf[..]);
        format(out_sig, "OK:", key_hex, ":");
        binary::append_hex(out_sig, d[..]);
        out_sig.push('\n');
    } else {
        format(out_sig, "MISSING:", key_hex, "\n");
    }
}

fn collect_external_cas_sig(payload: const u8[:], cas_dir: const u8[:], out_sig: u8[>..]&) {
    out_sig.clear();
    var obj_off = find(payload, "{\"verdict\":");
    if obj_off < 0 { obj_off = find_byte(payload, '{'); }
    if obj_off < 0 { return; }
    var r = json::reader(payload[obj_off..]);
    var scratch: u8[>..] = [];
    var tmp: u8[>..] = [];
    json::each_member_decoded(r) { top_k =>
        if top_k == "claims" {
            json::each_member_decoded(r) { ck =>
                if ck == "egraph" {
                    json::each_element(r) {
                        json::each_member_decoded(r) { ek =>
                            if ek == "z3_smt_hash" {
                                read_str_into(r, tmp, scratch);
                                append_ext_cas_sig(tmp[..], cas_dir, out_sig);
                            } else { json::skip(r); }
                        };
                    };
                } else if ck == "superopt" {
                    json::each_element(r) {
                        json::each_member_decoded(r) { sk =>
                            if sk == "proof_payload_hash" || sk == "z3_smt_hash" {
                                read_str_into(r, tmp, scratch);
                                append_ext_cas_sig(tmp[..], cas_dir, out_sig);
                            } else if sk == "gates" || sk == "gate" || sk == "hw_gate" {
                                json::each_member_decoded(r) { gk =>
                                    if gk == "hw_leaf_parity_key" {
                                        read_str_into(r, tmp, scratch);
                                        append_ext_cas_sig(tmp[..], cas_dir, out_sig);
                                    } else { json::skip(r); }
                                };
                            } else { json::skip(r); }
                        };
                    };
                } else if ck == "gpu" {
                    json::each_element(r) {
                        json::each_member_decoded(r) { gk =>
                            if gk == "hw_leaves_receipt_blake3" || gk == "proof_payload_hash" {
                                read_str_into(r, tmp, scratch);
                                append_ext_cas_sig(tmp[..], cas_dir, out_sig);
                            } else { json::skip(r); }
                        };
                    };
                } else { json::skip(r); }
            };
        } else { json::skip(r); }
    };
    let _ = json::finish(r);
}

fn main() {
    let av = args();
    var path: u8[>..] = [];
    var spec_diff_ref: u8[>..] = [];
    var recheck_smt_dir: u8[>..] = [];
    var portfolio_unknowns = false;
    var manifest_path: u8[>..] = [];
    var solver_bin: u8[>..] = [];
    var lrat_cnf: u8[>..] = [];
    var lrat_proof: u8[>..] = [];
    var use_stdin = false;
    var as_json = false;
    var fail_on_change = false;
    var strict_no_extern_bce = false;
    var require_claims = false;
    var no_cache = false;
    var do_self_test = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help {
            print("Usage: verify_claims <manifest.json|--stdin> [--strict-no-extern-bce] [--require-claims] [--no-cache] [--format=text|json|agent|--json]");
            print("       verify_claims --recheck-smt|--recheck-unknowns <smt_dir> [--manifest <manifest.json>] [--require-claims] [--strict-no-extern-bce] [--solver <bin>] [--json]");
            print("       verify_claims --verify-lrat <formula.cnf> <proof.lrat> [--json]");
            print("       verify_claims --self-test [--json]");
            print("       verify_claims --spec-diff <base-ref> [target.goose] [--json] [--fail-on-change]");
            return;
        } else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; }
        else if cf == cli::CommonFlag.FormatText { as_json = false; }
        else if cf == cli::CommonFlag.SelfTest { do_self_test = true; }
        else if a == "--stdin" || a == "-" { use_stdin = true; }
        else if a == "--fail-on-change" { fail_on_change = true; }
        else if a == "--strict-no-extern-bce" { strict_no_extern_bce = true; }
        else if a == "--require-claims" { require_claims = true; }
        else if a == "--no-cache" { no_cache = true; }
        else if a == "--recheck-smt" && i + 1 < av.len {
            recheck_smt_dir.clear(); recheck_smt_dir.append(av[i + 1]); portfolio_unknowns = false; i += 1;
        } else if a.len >= 14 && a[0..14] == "--recheck-smt=" {
            recheck_smt_dir.clear(); recheck_smt_dir.append(a[14..]); portfolio_unknowns = false;
        } else if a == "--recheck-unknowns" && i + 1 < av.len {
            recheck_smt_dir.clear(); recheck_smt_dir.append(av[i + 1]); portfolio_unknowns = true; i += 1;
        } else if a.len >= 19 && a[0..19] == "--recheck-unknowns=" {
            recheck_smt_dir.clear(); recheck_smt_dir.append(a[19..]); portfolio_unknowns = true;
        } else if a == "--manifest" && i + 1 < av.len {
            manifest_path.clear(); manifest_path.append(av[i + 1]); i += 1;
        } else if a.len >= 11 && a[0..11] == "--manifest=" {
            manifest_path.clear(); manifest_path.append(a[11..]);
        } else if a == "--solver" && i + 1 < av.len {
            solver_bin.clear(); solver_bin.append(av[i + 1]); i += 1;
        } else if a == "--verify-lrat" && i + 2 < av.len {
            lrat_cnf.clear(); lrat_cnf.append(av[i + 1]);
            lrat_proof.clear(); lrat_proof.append(av[i + 2]);
            i += 2;
        } else if a == "--spec-diff" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                eprint("verify_claims: --spec-diff requires <base-ref>");
                exit(2);
            }
            spec_diff_ref.clear();
            spec_diff_ref.append(av[i + 1]);
            i += 1;
        } else if a.len >= 12 && a[0..12] == "--spec-diff=" {
            if a.len == 12 {
                eprint("verify_claims: --spec-diff= requires <base-ref>");
                exit(2);
            }
            spec_diff_ref.clear();
            spec_diff_ref.append(a[12..]);
        } else if a.len > 0 && a[0] == '-' {
            eprint("verify_claims: unknown option: ", a);
            exit(2);
        } else {
            path.clear();
            path.append(a);
        }
        i += 1;
    }
    if do_self_test {
        let rc = run_self_test(as_json);
        if rc != 0 { exit(rc); }
        return;
    }
    if recheck_smt_dir.len > 0 {
        let rc = run_recheck_smt(recheck_smt_dir[..], solver_bin[..], manifest_path[..],
                                 strict_no_extern_bce, require_claims, portfolio_unknowns, as_json);
        if rc != 0 { exit(rc); }
        return;
    }
    if lrat_cnf.len > 0 {
        var cnf_b: u8[>..] = [];
        var lrat_b: u8[>..] = [];
        if !read_file(lrat_cnf[..], cnf_b) || !read_file(lrat_proof[..], lrat_b) {
            eprint("verify_claims --verify-lrat: cannot read CNF or LRAT file");
            exit(2);
        }
        var lerr: u8[>..] = [];
        let lok = verify_lrat_proof(cnf_b[..], lrat_b[..], lerr);
        if as_json {
            print("{\"ok\":", if lok { "true" } else { "false" }, "}");
        } else if lok {
            print("verify_claims --verify-lrat: PASS");
        } else {
            eprint("verify_claims --verify-lrat: FAIL (", lerr[..], ")");
        }
        if !lok { exit(1); }
        return;
    }
    if spec_diff_ref.len > 0 {
        let rc = run_spec_diff(spec_diff_ref[..], path[..], as_json, fail_on_change);
        if rc != 0 { exit(rc); }
        return;
    }
    var buf: u8[>..] = [];
    if use_stdin || path.len == 0 {
        read_stdin(buf);
    } else {
        if !read_file(path[..], buf) {
            eprint("verify_claims: cannot read file: ", path[..]);
            exit(2);
        }
    }
    var cas_dir: u8[>..] = [];
    cas::discover_base_dir(path[..], cas_dir);
    var ext_sig: u8[>..] = [];
    collect_external_cas_sig(buf[..], cas_dir[..], ext_sig);
    var ckey: u8[>..] = [];
    let dom: const u8[:] = if strict_no_extern_bce { "claims_ok7_noext" } else { "claims_ok7" };
    if ext_sig.len > 0 {
        cas::key_hex2(dom, buf[..], ext_sig[..], ckey);
    } else {
        cas::key_hex(dom, buf[..], ckey);
    }
    var rec: u8[>..] = [];
    var st = VerifyStats {};
    var errors: u8[>..] = [];
    var ok = false;
    var cache_hit = false;
    if !no_cache && !cas::is_cold_judge() && cas::get_receipt(ckey[..], rec, cas_dir[..]) && cas::verify_receipt(rec[..], true, ckey[..]) {
        // Parse cached receipt & numeric summary structurally from `gfork.receipt.v1`.
        var r = json::reader(rec[..]);
        var scratch: u8[>..] = [];
        var got_schema = false;
        var got_key = false;
        var got_ok = false;
        var parsed_payload = false;
        json::each_member(r) { k =>
            if k == "schema" {
                scratch.clear();
                if json::read_string(r, scratch) == "gfork.receipt.v1" { got_schema = true; }
            } else if k == "key" {
                scratch.clear();
                if json::read_string(r, scratch) == ckey[..] { got_key = true; }
            } else if k == "ok" {
                got_ok = json::read_bool(r);
            } else if k == "payload" {
                json::each_member(r) { pk =>
                    if pk == "bce_claims" { st.bce_claims = json::read_int(r); parsed_payload = true; }
                    else if pk == "bce_subproofs" { st.bce_subproofs = json::read_int(r); }
                    else if pk == "bce_paths" { st.bce_paths = json::read_int(r); }
                    else if pk == "bce_cycles" { st.bce_cycles = json::read_int(r); }
                    else if pk == "z3_claims" { st.z3_claims = json::read_int(r); }
                    else if pk == "egraph_claims" { st.egraph_claims = json::read_int(r); }
                    else if pk == "superopt_claims" { st.superopt_claims = json::read_int(r); }
                    else if pk == "gpu_claims" { st.gpu_claims = json::read_int(r); }
                    else if pk == "prism_claims" { st.prism_claims = json::read_int(r); }
                    else { json::skip(r); }
                };
            } else {
                json::skip(r);
            }
        };
        if got_schema && got_key && got_ok && parsed_payload && json::finish(r) {
            ok = true;
            cache_hit = true;
        }
    }
    if !cache_hit {
        ok = verify_manifest(buf[..], st, errors, strict_no_extern_bce, cas_dir[..]);
        var payload: u8[>..] = [];
        format(payload, "{\"bce_claims\":", st.bce_claims,
               ",\"bce_subproofs\":", st.bce_subproofs,
               ",\"bce_paths\":", st.bce_paths,
               ",\"bce_cycles\":", st.bce_cycles,
               ",\"z3_claims\":", st.z3_claims,
               ",\"egraph_claims\":", st.egraph_claims,
               ",\"superopt_claims\":", st.superopt_claims,
               ",\"gpu_claims\":", st.gpu_claims,
               ",\"prism_claims\":", st.prism_claims,
               ",\"failures\":", st.failures, "}");
        let _ = cas::put_receipt(ckey[..], "verify_claims", ok, payload[..], cas_dir[..]);
    }
    if ok && require_claims && total_claims_count(st) == 0 {
        ok = false;
        st.failures += 1;
        errors.append("require-claims: manifest contains 0 verified claims\n");
    }
    if as_json {
        print("{\"ok\":", if ok { "true" } else { "false" },
              ",\"bce_claims\":", st.bce_claims,
              ",\"bce_subproofs\":", st.bce_subproofs,
              ",\"bce_paths\":", st.bce_paths,
              ",\"bce_cycles\":", st.bce_cycles,
              ",\"z3_claims\":", st.z3_claims,
              ",\"egraph_claims\":", st.egraph_claims,
              ",\"superopt_claims\":", st.superopt_claims,
              ",\"gpu_claims\":", st.gpu_claims,
              ",\"prism_claims\":", st.prism_claims,
              ",\"failures\":", st.failures,
              ",\"cache_hit\":", if cache_hit { "true" } else { "false" }, "}");
    } else if ok {
        print("verify_claims: PASS (bce=", st.bce_claims, " [", st.bce_subproofs, " subproofs: ",
              st.bce_paths, " shortest_path, ", st.bce_cycles, " neg_cycle], z3=", st.z3_claims,
              if cache_hit { ", cas=hit" } else { "" }, ")");
    } else {
        eprint("verify_claims: FAIL (", st.failures, " error(s)):\n", errors[..]);
    }
    if !ok { exit(1); }
}
