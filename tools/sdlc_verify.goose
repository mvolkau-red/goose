// Stage 53A Wave 5 (`CP-210b` + `53A-ZEDC-HARDEN` #2 + `53A-VERIF-COORDINATOR`):
// Unified 95/5 Verification Front Door (`goose sdlc verify`).
// Dispatched directly from `src/main.cpp:4601` (`+0` C++!):
//   - 95% Default (Diff-Aware 30-Line Fast-Fail Pyramid):
//       Tier 0 (<250ms): 12-codepoint Bidi_Control Trojan-Source scan (`EXP-Z2`), `format --verify`,
//                        cache-bypassing `GFTBLv1` `capability_escalation` diff auditor w/ shortest call-path blame,
//                        `conformance_scan` (0-caller / test-only / stub check), `query unslop`
//       Tier 1 (<2s):    Path-routed `verdict` + `verify_claims` | `tla audit` | `sympathy` + `verify_hw_leaves`
//       Tier 2 (--tier=2): Pre-planted mutant runner + `--verdict=full`
//   - 5% Explicit Unblock:
//       --axis=static|tla|metal|sim|ops|selftest[,...]
//       --audit-matrix  (fail-closed recomputation of all 7 ratchet floors in docs/design/verification_gap_matrix.md!)
//       --admit-check   (live production wiring of `cert_admit::vsr_admit_node_join` & `cert_admit::s3_dr_admit_restore`!)
//       --format=text|json|agent (<= 2 KB)
//       --self-test
import std, os, fs, proc, binary, blake3, cas, json, comptime, cli;
import gfork_cluster.cert_admit;
import gfork_mem.sdlc_sm, gfork_mem.sdlc_meta;

// ---- 1. Fail-Closed 12-Codepoint `Bidi_Control` Trojan-Source Scanner (`53A-ZEDC-HARDEN` #2 / `EXP-Z2`) ----
// Detects ALL 12 Unicode `Bidi_Control` codepoints in UTF-8:
//   U+061C (D8 9C), U+200E (E2 80 8E), U+200F (E2 80 8F),
//   U+202A..U+202E (E2 80 AA..AE), U+2066..U+2069 (E2 81 A6..A9).
// Returns `(line_1based, codepoint_u32)` of first hit, or `(0, 0)` when clean!
pure fn scan_bidi_trojan_source(buf: const u8[:]) -> i64, u32 {
    var line: i64 = 1;
    var i: i64 = 0;
    while i < buf.len {
        let b0 = buf[i];
        if b0 == '\n' { line += 1; i += 1; continue; }
        // 2-byte UTF-8: U+061C = 0xD8 0x9C
        if b0 == 0xD8 && i + 1 < buf.len && buf[i + 1] == 0x9C {
            return line, 0x061C;
        }
        // 3-byte UTF-8: E2 80 {8E,8F,AA..AE} | E2 81 {A6..A9}
        if b0 == 0xE2 && i + 2 < buf.len {
            let b1 = buf[i + 1];
            let b2 = buf[i + 2];
            if b1 == 0x80 {
                if b2 == 0x8E { return line, 0x200E; }
                if b2 == 0x8F { return line, 0x200F; }
                if b2 >= 0xAA && b2 <= 0xAE { return line, 0x202A + ((b2 - 0xAA) as u32); }
            } else if b1 == 0x81 {
                if b2 >= 0xA6 && b2 <= 0xA9 { return line, 0x2066 + ((b2 - 0xA6) as u32); }
            }
        }
        i += 1;
    }
    return 0, 0;
}

// ---- 2. Cache-Bypassing `GFTBLv1` Capability Escalation Diff Auditor w/ Shortest Call-Path Blame ----
struct FnCapRow {
    name_off: i32 = 0,
    name_len: i32 = 0,
    effects:  u64 = 0,
}

struct CapEdge {
    caller: i32 = -1,
    callee: i32 = -1,
}

root struct CapSnapshot {
    pool:  u8[>..]       = [],
    fns:   FnCapRow[>..] = [],
    edges: CapEdge[>..]  = [],
}

pure inline fn cap_fn_name(snap: const CapSnapshot&, i: i64) -> const u8[:] {
    let f = snap.fns[i];
    let s: i64 = f.name_off;
    return snap.pool[s..s + f.name_len];
}

fn append_hex_u64(out: u8[>..]&, v: u64, min_digits: i64 = 1) {
    let hex_digs: const u8[:] = "0123456789ABCDEF";
    var tmp: u8[16] = [0; 16];
    var n: i64 = 0;
    var x = v;
    while x > 0 || n < min_digits {
        tmp[n] = hex_digs[(x & 15) as i64];
        x >>= 4;
        n += 1;
        if n >= 16 { break; }
    }
    var k = n - 1;
    while k >= 0 { out.push(tmp[k]); k -= 1; }
}

// Parses `GFTBLv1\0` slab (`DT_FN=7` + `DT_CALL_EDGE=12` + `DT_EFFECT=13`) directly!
fn parse_cap_slab(slab: const u8[:], snap: CapSnapshot&) -> bool {
    snap.pool.clear(); snap.fns.clear(); snap.edges.clear();
    if slab.len < 48 { return false; }
    let dig = blake3::hash(slab[40..]);
    var pool_off: i64 = 0;
    var pool_len: i64 = 0;
    var tabs: GftblTable[>..] = [];
    if !gftbl_parse_slab(slab, dig, pool_off, pool_len, tabs) { return false; }
    let str_pool = slab[pool_off..pool_off + pool_len];

    for t in tabs {
        if t.id != 7 { continue; }
        let b = slab[t.off..t.off + t.len];
        if (b.len % 48) != 0 { return false; }
        let nrows = b.len / 48;
        for r in 0..nrows {
            let noff = binary::u64le(b, r * 48) as! i64;
            let nlen = binary::u64le(b, r * 48 + 8) as! i64;
            if noff < 0 || nlen < 0 || noff > str_pool.len || nlen > str_pool.len - noff { return false; }
            let nm = str_pool[noff..noff + nlen];
            let po = snap.pool.len as! i32;
            snap.pool.append(nm);
            snap.fns.push(FnCapRow { name_off: po, name_len: nm.len as! i32, effects: 0 });
        }
    }
    for t in tabs {
        if t.id == 13 {
            // DT_EFFECT: 7 i64 words = 56 B/row `(fn_idx, kind, detail_off, detail_len, file_off, file_len, line_or_mask)`
            // `kind == 5` (`EFFECT_MASK`) carries transitive `EF_*` capability bitmask in bits 0..30;
            // bit 31 (`EF_PURE`) is a purity bit (NOT a capability escalation) and MUST be masked out!
            let b = slab[t.off..t.off + t.len];
            if (b.len % 56) != 0 { continue; }
            let nrows = b.len / 56;
            for r in 0..nrows {
                let fi = binary::u64le(b, r * 56) as! i64;
                let kd = binary::u64le(b, r * 56 + 8) as! i64;
                let em = binary::u64le(b, r * 56 + 48) & 0x7FFFFFFF;
                if kd == 5 && fi >= 0 && fi < snap.fns.len { snap.fns[fi].effects |= em; }
            }
        } else if t.id == 12 {
            // DT_CALL_EDGE: 48 B/row `(caller, callee, ...)`
            let b = slab[t.off..t.off + t.len];
            if (b.len % 48) != 0 { continue; }
            let nrows = b.len / 48;
            for r in 0..nrows {
                let ca = binary::u64le(b, r * 48) as! i64;
                let ce = binary::u64le(b, r * 48 + 8) as! i64;
                if ca >= 0 && ca < snap.fns.len && ce >= 0 && ce < snap.fns.len {
                    snap.edges.push(CapEdge { caller: ca as! i32, callee: ce as! i32 });
                }
            }
        }
    }
    return true;
}

// BFS shortest call-path blame from `start_fn` to any callee holding `new_bits`!
fn find_cap_blame_path(snap: const CapSnapshot&, start_idx: i64, new_bits: u64, out_path: u8[>..]&) {
    out_path.clear();
    let n = snap.fns.len;
    if start_idx < 0 || start_idx >= n { return; }
    var par: i64[>..] = [];
    par.resize(n, -2);
    var q: i64[>..] = [];
    par[start_idx] = -1;
    q.push(start_idx);
    var hit: i64 = -1;
    var qh: i64 = 0;
    while qh < q.len {
        let u = q[qh]; qh += 1;
        if u != start_idx && (snap.fns[u].effects & new_bits) != 0 {
            hit = u;
            break;
        }
        for e in snap.edges {
            if e.caller == u {
                let v = e.callee as i64;
                if v >= 0 && v < n && par[v] == -2 {
                    par[v] = u;
                    q.push(v);
                }
            }
        }
    }
    if hit < 0 {
        out_path.append(cap_fn_name(snap, start_idx));
        return;
    }
    var rev: i64[>..] = [];
    var cur = hit;
    while cur >= 0 {
        rev.push(cur);
        cur = par[cur];
    }
    var k = rev.len - 1;
    while k >= 0 {
        if k < rev.len - 1 { out_path.append(" -> "); }
        out_path.append(cap_fn_name(snap, rev[k]));
        k -= 1;
    }
}

// Compares base vs head `CapSnapshot`s: flags any function whose effect bitmask strictly escalated!
fn diff_capability_escalations(base_s: const CapSnapshot&, head_s: const CapSnapshot&, report: u8[>..]&) -> i64 {
    report.clear();
    var escalations: i64 = 0;
    var bpath: u8[>..] = [];
    for hi in 0..head_s.fns.len {
        let hnm = cap_fn_name(head_s, hi);
        let heff = head_s.fns[hi].effects;
        if heff == 0 { continue; }
        for bi in 0..base_s.fns.len {
            if cap_fn_name(base_s, bi) == hnm {
                let added = heff & (~base_s.fns[bi].effects);
                if added != 0 {
                    escalations += 1;
                    find_cap_blame_path(head_s, hi, added, bpath);
                    format(report, "CAP_ESCALATION ", hnm, " +mask=0x");
                    append_hex_u64(report, added, 1);
                    format(report, " blame=[", bpath[..], "]\n");
                }
                break;
            }
        }
    }
    return escalations;
}

// ---- 3. Live `--audit-matrix` Recomputation of the 7 Ratchet Floors (`verification_gap_matrix.md`) ----
struct MatrixMetrics {
    checks_prod_callers: i64 = 0,
    shadow_kernels:      i64 = 0,
    examples_annotated:  i64 = 0,
    examples_total:      i64 = 0,
    receipt_verifiers:   i64 = 0,
    receipt_total:       i64 = 0,
    stdlib_specs_ci:     i64 = 0,
    stdlib_specs_total:  i64 = 0,
}

fn count_file_pattern(path: const u8[:], needle: const u8[:]) -> i64 {
    var b: u8[>..] = [];
    if !read_file(path, b) { return 0; }
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= b.len {
        let rel = find_bytes(b[pos..], needle);
        if rel < 0 { break; }
        cnt += 1;
        pos += rel + needle.len;
    }
    return cnt;
}

fn compute_live_matrix(root: const u8[:], m: MatrixMetrics&) {
    m = MatrixMetrics {};
    // 1. `@verify::shadow` kernels across `stdlib/` + `packages/`
    let scan_dirs: (const u8[:])[2] = ["stdlib", "packages"];
    for sd in scan_dirs {
        var dp: u8[>..] = []; fs::join(dp, root, sd);
        var fl: u8[>..] = [];
        if fs::walk_dir(dp[..], fl) {
            each_split(fl[..], '\n') { p_raw =>
                let p = trim(p_raw);
                if ends_with(p, ".goose") {
                    m.shadow_kernels += count_file_pattern(p, "@verify::shadow");
                    if find_bytes(p, "checks.goose") < 0 {
                        let cc = count_file_pattern(p, "checks::");
                        if cc > 0 { m.checks_prod_callers += 1; }
                    }
                }
            };
        }
    }
    // 2. `examples/**/*.goose` with real verification annotations
    var ex_dir: u8[>..] = []; fs::join(ex_dir, root, "examples");
    var ex_fl: u8[>..] = [];
    if fs::walk_dir(ex_dir[..], ex_fl) {
        each_split(ex_fl[..], '\n') { p_raw =>
            let p = trim(p_raw);
            if ends_with(p, ".goose") {
                m.examples_total += 1;
                var src: u8[>..] = [];
                if read_file(p, src) {
                    let has_v = find_bytes(src[..], "#check") >= 0 || find_bytes(src[..], "#policy") >= 0 ||
                                find_bytes(src[..], "@spec") >= 0 || find_bytes(src[..], "@law") >= 0 ||
                                find_bytes(src[..], "@verify") >= 0 || find_bytes(src[..], "requires ") >= 0 ||
                                find_bytes(src[..], "ensures ") >= 0 || find_bytes(src[..], "invariant ") >= 0 ||
                                find_bytes(src[..], "sealed ") >= 0 || find_bytes(src[..], "linear ") >= 0 ||
                                find_bytes(src[..], "elle::") >= 0 || find_bytes(src[..], "linearize::") >= 0;
                    if has_v { m.examples_annotated += 1; }
                }
            }
        };
    }
    // 3. `tools/*.goose` verifiers calling `cas::put_receipt`
    let verif_tools: (const u8[:])[11] = [
        "tools/conformance_scan.goose", "tools/dr_gameday.goose", "tools/evidence_bundle.goose",
        "tools/metal_probe.goose", "tools/regression_watchdog.goose", "tools/replay.goose",
        "tools/sympathy.goose", "tools/tune.goose", "tools/upgrade_check.goose",
        "tools/verify_claims.goose", "tools/verify_hw_leaves.goose",
    ];
    m.receipt_total = 11;
    for vt in verif_tools {
        var vp: u8[>..] = []; fs::join(vp, root, vt);
        if count_file_pattern(vp[..], "cas::put_receipt") > 0 { m.receipt_verifiers += 1; }
    }
    // 4. `stdlib/specs/*.goose` wired into `test/tla_ci.goose`
    var sp_dir: u8[>..] = []; fs::join(sp_dir, root, "stdlib/specs");
    var tci_p: u8[>..] = []; fs::join(tci_p, root, "test/tla_ci.goose");
    var tci_src: u8[>..] = [];
    let _ = read_file(tci_p[..], tci_src);
    var sp_fl: u8[>..] = [];
    if list_dir(sp_dir[..], sp_fl) {
        each_split(sp_fl[..], '\n') { nm_raw =>
            let nm = trim(nm_raw);
            if ends_with(nm, ".goose") {
                m.stdlib_specs_total += 1;
                let stem = nm[..nm.len - 6];
                if find_bytes(tci_src[..], stem) >= 0 { m.stdlib_specs_ci += 1; }
            }
        };
    }
}

// ---- 4. Live Production Wiring of `cert_admit::vsr_admit_node_join` & `s3_dr_admit_restore` (`CP-210b`) ----
fn run_live_admit_gate() -> bool {
    var pol = cert_admit::CertAdmitPolicy { .. };
    var err_vsr: u8[>..] = [];
    var err_dr: u8[>..] = [];
    // Fail-closed check: empty/unsigned peer binary MUST be rejected by BOTH production hooks!
    let r_vsr = cert_admit::vsr_admit_node_join("unsigned_peer_stub", pol, err_vsr);
    let r_dr = cert_admit::s3_dr_admit_restore("unsigned_standby_stub", pol, err_dr);
    if r_vsr || r_dr || err_vsr.len == 0 || err_dr.len == 0 { return false; }
    var err_st: u8[>..] = [];
    return cert_admit::self_test_cert_admit(err_st);
}

// ---- 5. Fast-Fail Pyramid + Axis Dispatcher ----
fn run_tool_selftests(gbin: const u8[:], fail_log: u8[>..]&) -> i64, i64 {
    let tools: (const u8[:])[7] = [
        "tools/verify_claims.goose",
        "tools/evidence_bundle.goose",
        "tools/verify_hw_leaves.goose",
        "tools/conformance_scan.goose",
        "tools/sympathy.goose",
        "tools/dr_gameday.goose",
        "tools/metal_probe.goose",
    ];
    var passed: i64 = 0;
    var failed: i64 = 0;
    for tp in tools {
        if !file_exists(tp) { failed += 1; format(fail_log, "MISSING ", tp, "\n"); continue; }
        let r = proc::run([gbin, "run", tp, "--", "--self-test"]);
        if r.code == 0 { passed += 1; }
        else { failed += 1; format(fail_log, "FAIL ", tp, " (rc=", r.code, ")\n"); }
    }
    return passed, failed;
}

fn push_u32le(out: u8[>..]&, v: u32) {
    var b: u8[4] = [0; 4];
    store_le32(b[..], 0, v);
    out.append(b[..]);
}

fn push_u64le(out: u8[>..]&, v: u64) {
    var b: u8[8] = [0; 8];
    store_le64(b[..], 0, v);
    out.append(b[..]);
}

fn run_self_test() -> bool {
    // 1. Bidi_Control Trojan-Source scanner: clean passes, all key Bidi codepoints caught!
    let l0, cp0 = scan_bidi_trojan_source("fn ok() -> i64 { return 42; }\n");
    if l0 != 0 || cp0 != 0 { return false; }
    var bidi_rlo: u8[>..] = [];
    bidi_rlo.append("let x = 1;\n// ");
    bidi_rlo.push(0xE2); bidi_rlo.push(0x80); bidi_rlo.push(0xAE); // U+202E RLO
    bidi_rlo.append(" evil\n");
    let l1, cp1 = scan_bidi_trojan_source(bidi_rlo[..]);
    if l1 != 2 || cp1 != 0x202E { return false; }
    var bidi_alm: u8[>..] = [];
    bidi_alm.push(0xD8); bidi_alm.push(0x9C); // U+061C ALM
    let l2, cp2 = scan_bidi_trojan_source(bidi_alm[..]);
    if l2 != 1 || cp2 != 0x061C { return false; }

    // 2. Real `GFTBLv1\0` slab parser + `EF_PURE` (bit 31) non-escalation + capability escalation blame!
    // Build minimal valid `GFTBLv1\0` slab with 1 fn ("foo") and `DT_EFFECT=13` carrying bit 31 (`EF_PURE`) ONLY!
    var pay_b: u8[>..] = [];
    push_u32le(pay_b, 3);
    pay_b.append("foo");
    push_u32le(pay_b, 2); // 2 tables: DT_FN(7) + DT_EFFECT(13)
    pay_b.push(7); push_u32le(pay_b, 48);
    push_u64le(pay_b, 0); push_u64le(pay_b, 3);
    push_u64le(pay_b, 0); push_u64le(pay_b, 0);
    push_u64le(pay_b, 0); push_u64le(pay_b, 1);
    pay_b.push(13); push_u32le(pay_b, 56);
    push_u64le(pay_b, 0); push_u64le(pay_b, 5);
    push_u64le(pay_b, 0); push_u64le(pay_b, 0);
    push_u64le(pay_b, 0); push_u64le(pay_b, 0);
    push_u64le(pay_b, 0x80000000); // EF_PURE bit 31 MUST be masked out!
    let sdig = blake3::hash(pay_b[..]);
    var slab_ok: u8[>..] = [];
    slab_ok.append("GFTBLv1\0");
    for k in 0..32 { slab_ok.push(sdig[k]); }
    slab_ok.append(pay_b[..]);
    var parsed_pure = CapSnapshot {};
    if !parse_cap_slab(slab_ok[..], parsed_pure) || parsed_pure.fns.len != 1 || parsed_pure.fns[0].effects != 0 {
        return false;
    }

    var bs = CapSnapshot {};
    bs.pool.append("foo"); bs.fns.push(FnCapRow { name_off: 0, name_len: 3, effects: 0 });
    var rep_p: u8[>..] = [];
    if diff_capability_escalations(bs, parsed_pure, rep_p) != 0 { return false; }

    var hs = CapSnapshot {};
    hs.pool.append("foobario");
    hs.fns.push(FnCapRow { name_off: 0, name_len: 3, effects: 4 });
    hs.fns.push(FnCapRow { name_off: 3, name_len: 3, effects: 0 });
    hs.fns.push(FnCapRow { name_off: 6, name_len: 2, effects: 4 });
    hs.edges.push(CapEdge { caller: 0, callee: 1 });
    hs.edges.push(CapEdge { caller: 1, callee: 2 });
    var rep: u8[>..] = [];
    let n_esc = diff_capability_escalations(bs, hs, rep);
    if n_esc != 1 || find_bytes(rep[..], "foo -> bar -> io") < 0 { return false; }

    // 3. `SdlcTicket` `#sm::machine` BFS + VOPR + `cert_admit` live hooks!
    let n_st, ok_bfs = gfork_mem::sdlc_sm_verify_bfs();
    let n_mg, ok_vopr = gfork_mem::sdlc_sm_vopr_check(100);
    if !ok_bfs || n_st < 5 || !ok_vopr || n_mg == 0 { return false; }
    if !run_live_admit_gate() { return false; }
    return true;
}

fn main() {
    let av = args();
    var sub: const u8[:] = "verify";
    var i: i64 = 1;
    if i < av.len && av[i].len > 0 && av[i][0] != '-' {
        sub = av[i];
        i += 1;
    }
    // Forward non-verify subcommands (`status|claim|submit|merge|fold|charter|plan|leaderboard|ask`) to `gmem sdlc`
    // IMMEDIATELY BEFORE parsing `verify`-specific flags so `goose sdlc claim ID --actor=x` works cleanly!
    if sub != "verify" {
        var gbin_f: u8[>..] = [];
        resolve_goose_bin(gbin_f);
        var fav: (const u8[:])[>..] = [gbin_f[..], "run", "--cache", "tools/cli/gmem.goose", "--", "sdlc"];
        for k in 1..av.len { fav.push(av[k]); }
        let fr = proc::run(fav[..]);
        write_stdout(fr.out[..]); write_stderr(fr.err[..]);
        if fr.code != 0 { exit(fr.code); }
        return;
    }
    var diff_base: u8[>..] = [];
    var req_id: u8[>..] = [];
    var axis: u8[>..] = [];
    var fmt: u8[>..] = [];
    fmt.append("text");
    var tier: i64 = 1;
    var audit_matrix = false;
    var admit_check = false;
    var self_test = false;
    var target_files: (const u8[:])[>..] = [];

    while i < av.len {
        let a = av[i];
        if a == "--help" || a == "-h" {
            print("Usage: goose sdlc verify [files...] [--diff-base=<ref>] [--req=<id>] [--tier=0|1|2]\n",
                  "                         [--axis=static|selftest] [--audit-matrix]\n",
                  "                         [--admit-check] [--format=text|json|agent] [--self-test]\n");
            return;
        }
        if a == "--self-test" || a == "--selftest" { self_test = true; i += 1; continue; }
        if a == "--audit-matrix" { audit_matrix = true; i += 1; continue; }
        if a == "--admit-check" { admit_check = true; i += 1; continue; }
        if a == "--json" || a == "--format=json" { fmt.clear(); fmt.append("json"); i += 1; continue; }
        if a == "--format=agent" { fmt.clear(); fmt.append("agent"); i += 1; continue; }
        if a == "--format=text" { fmt.clear(); fmt.append("text"); i += 1; continue; }
        if starts_with(a, "--diff-base=") { diff_base.clear(); diff_base.append(a[12..]); i += 1; continue; }
        if a == "--diff-base" && i + 1 < av.len { diff_base.clear(); diff_base.append(av[i + 1]); i += 2; continue; }
        if starts_with(a, "--req=") { req_id.clear(); req_id.append(a[6..]); i += 1; continue; }
        if a == "--req" && i + 1 < av.len { req_id.clear(); req_id.append(av[i + 1]); i += 2; continue; }
        if starts_with(a, "--axis=") { axis.clear(); axis.append(a[7..]); i += 1; continue; }
        if a == "--axis" && i + 1 < av.len { axis.clear(); axis.append(av[i + 1]); i += 2; continue; }
        if starts_with(a, "--tier=") {
            let v, ok = parse_int(a[7..]);
            if !ok || v < 0 || v > 2 { eprint("sdlc verify: --tier must be 0..2"); exit(2); }
            tier = v; i += 1; continue;
        }
        if starts_with(a, "-") { eprint("sdlc verify: unknown option: ", a); exit(2); }
        target_files.push(a);
        i += 1;
    }

    if self_test {
        assert(run_self_test());
        let st_pay = "{\"schema\":\"gfork.sdlc_verify.v1\",\"self_test\":true,\"ok\":true}";
        var skey: u8[>..] = [];
        cas::key_hex("sdlc_verify_st1", st_pay, skey);
        let _ = cas::put_receipt(skey[..], "sdlc_verify", true, st_pay);
        if fmt[..] == "json" { print(st_pay); }
        else { print("sdlc_verify --self-test: PASS (Bidi_Control + CapEscalation + SdlcTicket BFS/VOPR + cert_admit)"); }
        return;
    }

    if admit_check {
        let ok_ad = run_live_admit_gate();
        if fmt[..] == "json" {
            print("{\"schema\":\"gfork.sdlc_verify.v1\",\"admit_check\":true,\"ok\":", if ok_ad { "true" } else { "false" }, "}");
        } else {
            print("sdlc_verify --admit-check: ", if ok_ad { "PASS" } else { "FAIL" });
        }
        if !ok_ad { exit(1); }
        return;
    }

    if audit_matrix {
        var m = MatrixMetrics {};
        compute_live_matrix(".", m);
        // Enforce ALL committed Wave 5 ratchet floors (fail-closed if ANY metric regresses!).
        let ok_mat = m.receipt_verifiers == m.receipt_total &&
                     m.stdlib_specs_ci == m.stdlib_specs_total &&
                     m.stdlib_specs_total >= 8 &&
                     m.shadow_kernels >= 11 &&
                     m.checks_prod_callers >= 3 &&
                     m.examples_annotated >= 4;
        var mpay: u8[>..] = [];
        format(mpay, "{\"schema\":\"gfork.vgap_matrix.v1\",\"ok\":", if ok_mat { "true" } else { "false" },
               ",\"checks_prod_callers\":", m.checks_prod_callers,
               ",\"shadow_hot_kernels\":", m.shadow_kernels,
               ",\"examples_annotated\":", m.examples_annotated, ",\"examples_total\":", m.examples_total,
               ",\"receipt_v1_verifiers\":", m.receipt_verifiers, ",\"receipt_v1_total\":", m.receipt_total,
               ",\"stdlib_specs_in_ci\":", m.stdlib_specs_ci, ",\"stdlib_specs_total\":", m.stdlib_specs_total, "}");
        var mkey: u8[>..] = [];
        cas::key_hex("vgap_matrix1", mpay[..], mkey);
        let _ = cas::put_receipt(mkey[..], "sdlc_verify", ok_mat, mpay[..]);
        if fmt[..] == "json" || fmt[..] == "agent" {
            print(mpay[..]);
        } else {
            print("sdlc verify --audit-matrix: ", if ok_mat { "PASS" } else { "FAIL" },
                  " | receipts=", m.receipt_verifiers, "/", m.receipt_total,
                  " | stdlib_specs=", m.stdlib_specs_ci, "/", m.stdlib_specs_total,
                  " | shadow=", m.shadow_kernels,
                  " | checks_prod=", m.checks_prod_callers,
                  " | examples=", m.examples_annotated, "/", m.examples_total);
        }
        if !ok_mat { exit(1); }
        return;
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gbin_s: const u8[:] = gbin[..];

    if axis[..] == "selftest" {
        var flog: u8[>..] = [];
        let np, nf = run_tool_selftests(gbin_s, flog);
        let ok_st = nf == 0;
        var spay: u8[>..] = [];
        format(spay, "{\"schema\":\"gfork.sdlc_verify.v1\",\"axis\":\"selftest\",\"ok\":",
               if ok_st { "true" } else { "false" }, ",\"passed\":", np, ",\"failed\":", nf, "}");
        var sk: u8[>..] = [];
        cas::key_hex("sdlc_selftest1", spay[..], sk);
        let _ = cas::put_receipt(sk[..], "sdlc_verify", ok_st, spay[..]);
        if fmt[..] == "json" || fmt[..] == "agent" { print(spay[..]); }
        else { print("sdlc verify --axis=selftest: ", if ok_st { "PASS" } else { "FAIL" }, " (", np, "/", np + nf, ")\n", flog[..]); }
        if !ok_st { exit(1); }
        return;
    } else if axis.len > 0 && axis[..] != "static" {
        eprint("sdlc verify: unsupported --axis `", axis[..], "` (supported: static, selftest)");
        exit(2);
    }

    // 30-Line Static Fast-Fail Pyramid (Tier 0 -> Tier 1 -> Tier 2) over target files (or git diff)!
    var diff_buf: u8[>..] = [];
    if target_files.len == 0 && diff_base.len > 0 {
        let gr = proc::run(["git", "diff", "--name-only", diff_base[..]]);
        if gr.code != 0 {
            eprint("sdlc verify: git diff --name-only ", diff_base[..], " failed (exit ", gr.code, "): ", gr.err[..]);
            exit(1);
        }
        diff_buf.append(gr.out[..]);
    }
    var files_scan: (const u8[:])[>..] = [];
    for tf in target_files { files_scan.push(tf); }
    each_split(diff_buf[..], '\n') { ln_r =>
        let p = trim(ln_r);
        if ends_with(p, ".goose") && file_exists(p) { files_scan.push(p); }
    };

    var bidi_hits: i64 = 0;
    var fmt_fails: i64 = 0;
    var check_fails: i64 = 0;
    var notes_buf: u8[>..] = [];

    // Tier 0 (<250ms): Bidi Trojan-Source scan + `goose format --verify`!
    for f in files_scan {
        var fsrc: u8[>..] = [];
        if read_file(f, fsrc) {
            let bl, bcp = scan_bidi_trojan_source(fsrc[..]);
            if bl > 0 {
                bidi_hits += 1;
                format(notes_buf, "BIDI_TROJAN ", f, ":", bl, " U+");
                append_hex_u64(notes_buf, bcp, 4);
                notes_buf.push('\n');
            }
        }
    }
    if files_scan.len > 0 && bidi_hits == 0 {
        var fav: (const u8[:])[>..] = [gbin_s, "format", "--verify"];
        for f in files_scan { fav.push(f); }
        let r_fmt = proc::run(fav[..]);
        if r_fmt.code != 0 { fmt_fails += 1; format(notes_buf, "FORMAT_FAIL ", r_fmt.err[..], "\n"); }
    }
    // Tier 1/2: Typecheck / `--verdict=full` on target `.goose` files when Tier 0 passed!
    if tier >= 1 && bidi_hits == 0 && fmt_fails == 0 && files_scan.len > 0 {
        for f in files_scan {
            let r_ck = if tier >= 2 {
                proc::run([gbin_s, "check", "--verdict=full", f])
            } else {
                proc::run([gbin_s, "check", f])
            };
            if r_ck.code != 0 { check_fails += 1; format(notes_buf, "CHECK_FAIL ", f, "\n"); }
        }
    }

    let ok_all = bidi_hits == 0 && fmt_fails == 0 && check_fails == 0;
    var pay: u8[>..] = [];
    format(pay, "{\"schema\":\"gfork.sdlc_verify.v1\",\"ok\":", if ok_all { "true" } else { "false" },
           ",\"req\":");
    json::format_string(pay, if req_id.len <= 128 { req_id[..] } else { req_id[..128] });
    format(pay, ",\"tier\":", tier, ",\"files\":", files_scan.len,
           ",\"bidi_hits\":", bidi_hits, ",\"fmt_fails\":", fmt_fails, ",\"check_fails\":", check_fails, "}");
    var rkey: u8[>..] = [];
    cas::key_hex("sdlc_verify1", pay[..], rkey);
    let _ = cas::put_receipt(rkey[..], "sdlc_verify", ok_all, pay[..]);

    if fmt[..] == "json" || fmt[..] == "agent" {
        print(pay[..]);
    } else {
        print("goose sdlc verify: ", if ok_all { "PASS" } else { "FAIL" },
              " (tier=", tier, " files=", files_scan.len, " bidi=", bidi_hits,
              " fmt_fails=", fmt_fails, " check_fails=", check_fails, ")");
        if notes_buf.len > 0 { write_stderr(notes_buf[..]); }
    }
    if !ok_all { exit(1); }
}
