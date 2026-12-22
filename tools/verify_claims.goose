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

import std, os, json, proc, cas;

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
    if k == "pop" || k == "assert" || k == "requires" { return 1; }
    return -1;
}

struct Edge {
    u:    i64,
    v:    i64,
    w:    i64,
    prov: i64,
}

struct VerifyStats {
    bce_claims:    i64 = 0,
    bce_subproofs: i64 = 0,
    bce_paths:     i64 = 0,
    bce_cycles:    i64 = 0,
    z3_claims:     i64 = 0,
    failures:      i64 = 0,
    has_claims:    bool = false,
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

// Returns true iff this subproof used `"cond_proved"`.
fn verify_bce_subproof(r: json::Reader&, st: VerifyStats&, errors: u8[>..]&,
                       scratch: u8[>..]&, ctx: const u8[:]) -> bool {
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
                    if idx != 4 || e.u < 0 || e.v < 0 || e.prov < 1 || e.prov > 8 {
                        fail_msg(st, errors, str(ctx, ": malformed edge tuple (expected 4-tuple [u,v,w,prov] with prov in 1..8)"));
                    } else {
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
        return true;
    }
    if kind[..] == "shortest_path" {
        st.bce_paths += 1;
        if !has_src || !has_dst || !has_bound || !has_edges || src < 0 || dst < 0 {
            fail_msg(st, errors, str(ctx, ": shortest_path missing src/dst/bound/edges or negative vertex"));
            return false;
        }
        if edges.len == 0 {
            if src != dst || 0 > bound {
                fail_msg(st, errors, str(ctx, ": empty shortest_path requires src==dst && 0<=bound"));
            }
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
        }
        return false;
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
        }
        return false;
    }
    fail_msg(st, errors, str(ctx, ": unrecognized or unproven BCE subproof kind `", kind[..], "`"));
    return false;
}

fn verify_z3_claim(r: json::Reader&, st: VerifyStats&, errors: u8[>..]&, scratch: u8[>..]&, idx: i64) {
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
                json::each_element(r) { core.push(json::read_int(r)); };
            }
        } else { json::skip(r); }
    };
    st.z3_claims += 1;
    let ctx = str("z3[", idx, "]");
    if kind[..] != "requires" && kind[..] != "ensures" && kind[..] != "invariant" {
        fail_msg(st, errors, str(ctx[..], ": invalid Z3 claim kind `", kind[..], "`"));
    }
    if !is_hex64(smt_hash[..]) {
        fail_msg(st, errors, str(ctx[..], ": invalid 64-hex smt_hash"));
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

fn verify_manifest(payload: const u8[:], st: VerifyStats&, errors: u8[>..]&) -> bool {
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
    var has_bounds = false;
    var bounds_bce_elided: i64 = -1;
    var bounds_idx_elided: i64 = 0;
    var bounds_slice_elided: i64 = 0;
    var has_z3 = false;
    var has_bce = false;
    json::each_member_decoded(r) { key =>
        if key == "verdict" {
            read_str_into(r, verdict, scratch);
            has_verdict = true;
        } else if key == "spec_lock_blake3" {
            read_str_into(r, spec_lock, scratch);
            has_spec_lock = true;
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
                        verify_z3_claim(r, st, errors, scratch, zi);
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
                                    let _ = verify_bce_subproof(r, st, errors, scratch, ctx[..]);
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
    return st.failures == 0;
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

fn main() {
    let av = args();
    var path: u8[>..] = [];
    var spec_diff_ref: u8[>..] = [];
    var use_stdin = false;
    var as_json = false;
    var fail_on_change = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--stdin" || a == "-" { use_stdin = true; }
        else if a == "--json" || a == "--format=json" { as_json = true; }
        else if a == "--fail-on-change" { fail_on_change = true; }
        else if a == "--spec-diff" {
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
        } else if a == "--help" || a == "-h" {
            print("Usage: verify_claims <manifest.json|--stdin> [--json]");
            print("       verify_claims --spec-diff <base-ref> [target.goose] [--json] [--fail-on-change]");
            return;
        } else if a.len > 0 && a[0] == '-' {
            eprint("verify_claims: unknown option: ", a);
            exit(2);
        } else {
            path.clear();
            path.append(a);
        }
        i += 1;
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
    var ckey: u8[>..] = [];
    cas::key_hex("claims_ok1", buf[..], ckey);
    var rec: u8[>..] = [];
    var st = VerifyStats {};
    var errors: u8[>..] = [];
    var ok = false;
    var cache_hit = false;
    if cas::get_receipt(ckey[..], rec, cas_dir[..]) {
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
        ok = verify_manifest(buf[..], st, errors);
        var payload: u8[>..] = [];
        format(payload, "{\"bce_claims\":", st.bce_claims,
               ",\"bce_subproofs\":", st.bce_subproofs,
               ",\"bce_paths\":", st.bce_paths,
               ",\"bce_cycles\":", st.bce_cycles,
               ",\"z3_claims\":", st.z3_claims,
               ",\"failures\":", st.failures, "}");
        let _ = cas::put_receipt(ckey[..], "verify_claims", ok, payload[..], cas_dir[..]);
    }
    if as_json {
        print("{\"ok\":", if ok { "true" } else { "false" },
              ",\"bce_claims\":", st.bce_claims,
              ",\"bce_subproofs\":", st.bce_subproofs,
              ",\"bce_paths\":", st.bce_paths,
              ",\"bce_cycles\":", st.bce_cycles,
              ",\"z3_claims\":", st.z3_claims,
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
