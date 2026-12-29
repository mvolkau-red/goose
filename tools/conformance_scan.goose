// Step 52-0 (`CP-210a`): GFTBLv1 Conformance Scanner (`tools/conformance_scan.goose`)
// Detects:
//   1. 0-caller dead functions (non-main/non-export/non-extern with 0 incoming DT_CALL_EDGE)
//   2. Test-only islands (functions in packages/stdlib only called from test/ — e.g. cert_admit:723,728)
//   3. Dead stubs (`todo()` call body nodes)
//   4. `SimBlockDev`-only storage test mirages (tests using SimBlockDev without real disk/OS IO)
// Zero C/C++, runs directly over `goose query tables --table=fns,call_edges,body_nodes --format=slab`.
import std, os, fs, proc, binary, blake3, json, csr, dictionary, comptime, cas;

struct ScanFn {
    name_off:     i32  = 0,
    name_len:     i32  = 0,
    file_off:     i32  = 0,
    file_len:     i32  = 0,
    line:         i64  = 0,
    flags:        i64  = 0,
    prod_callers: i64  = 0,
    test_callers: i64  = 0,
    has_todo:     bool = false,
}

pure inline fn fn_name(pool: const u8[:], f: const ScanFn&) -> const u8[:] {
    let s: i64 = f.name_off;
    return pool[s..s + f.name_len];
}

pure inline fn fn_file(pool: const u8[:], f: const ScanFn&) -> const u8[:] {
    let s: i64 = f.file_off;
    return pool[s..s + f.file_len];
}

pure fn is_test_path(p: const u8[:]) -> bool {
    return starts_with(p, "test/") || starts_with(p, "test\\") ||
           find(p, "/test/") >= 0 || find(p, "\\test\\") >= 0 ||
           find(p, "_verify.goose") >= 0 || find(p, "_test.goose") >= 0;
}

pure fn is_pkg_or_stdlib(p: const u8[:]) -> bool {
    return starts_with(p, "packages/") || starts_with(p, "packages\\") ||
           find(p, "/packages/") >= 0 || find(p, "\\packages\\") >= 0 ||
           starts_with(p, "stdlib/") || starts_with(p, "stdlib\\") ||
           find(p, "/stdlib/") >= 0 || find(p, "\\stdlib\\") >= 0;
}

fn norm_path(p: const u8[:], out: u8[>..]&) {
    out.clear();
    for c in p { out.push(if c == '\\' { '/' } else { c }); }
}

pure fn fn_key_hash(name: const u8[:], file: const u8[:], line: i64) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in name { h = (h ^ b) * 1099511628211; }
    h = (h ^ 0xFF) * 1099511628211;
    for b in file { h = (h ^ b) * 1099511628211; }
    h = (h ^ (line as! u64)) * 1099511628211;
    return h;
}

// Parse ONE fail-closed `GFTBLv1\0` slab and merge functions, call edges & todo() stubs into `(str_pool, fns, fn_map, edge_src, edge_dst)`.
fn ingest_gftbl_slab(slab: const u8[:], root_is_test: bool, str_pool: u8[>..]&,
                     fns: ScanFn[>..]&, fn_map: dictionary<u64, i64>&,
                     edge_src: u32[>..]&, edge_dst: u32[>..]&) -> bool {
    if slab.len < 48 { return false; }
    let dig = blake3::hash(slab[40..]);
    var pool_off: i64 = 0;
    var pool_len: i64 = 0;
    var tabs: GftblTable[>..] = [];
    if !gftbl_parse_slab(slab, dig, pool_off, pool_len, tabs) { return false; }
    let pool = slab[pool_off..pool_off + pool_len];

    var local_to_global: i64[>..] = [];
    var local_is_test:   u8[>..]  = [];
    var fp: u8[>..] = [];
    for t in tabs {
        if t.id != 7 { continue; } // DT_FN = 7 (6 i64 words = 48 B)
        let b = slab[t.off..t.off + t.len];
        if (b.len % 48) != 0 { return false; }
        let nrows = b.len / 48;
        for r in 0..nrows {
            let noff = binary::u64le(b, r * 48) as! i64;
            let nlen = binary::u64le(b, r * 48 + 8) as! i64;
            let flgs = binary::u64le(b, r * 48 + 16) as! i64;
            let foff = binary::u64le(b, r * 48 + 24) as! i64;
            let flen = binary::u64le(b, r * 48 + 32) as! i64;
            let line = binary::u64le(b, r * 48 + 40) as! i64;
            if noff < 0 || nlen < 0 || noff > pool.len || nlen > pool.len - noff { return false; }
            if foff < 0 || flen < 0 || foff > pool.len || flen > pool.len - foff { return false; }
            let nm = pool[noff..noff + nlen];
            norm_path(pool[foff..foff + flen], fp);
            // O(1) lookup keyed on `(name, file, line)` with linear-probe fallback on hash collision!
            let kh = fn_key_hash(nm, fp[..], line);
            var gi: i64 = -1;
            let ei = get(fn_map, kh) ?? -1;
            if ei >= 0 && fn_name(str_pool[..], fns[ei]) == nm && fn_file(str_pool[..], fns[ei]) == fp[..] &&
               fns[ei].line == line {
                gi = ei;
            } else if ei >= 0 {
                for si in 0..fns.len {
                    if fns[si].line == line && fn_name(str_pool[..], fns[si]) == nm &&
                       fn_file(str_pool[..], fns[si]) == fp[..] {
                        gi = si;
                        break;
                    }
                }
            }
            if gi < 0 {
                let no = str_pool.len as! i32; str_pool.append(nm);
                let fo = str_pool.len as! i32; str_pool.append(fp[..]);
                gi = fns.len;
                fns.push(ScanFn {
                    name_off: no, name_len: nm.len as! i32,
                    file_off: fo, file_len: fp.len as! i32,
                    line: line, flags: flgs,
                });
                if ei < 0 { let _ = insert(fn_map, kh, gi); }
            }
            local_to_global.push(gi);
            // Classify caller strictly by its OWN source file path (NOT `root_is_test` on imported packages!).
            let caller_is_test = if fp.len == 0 { root_is_test } else { is_test_path(fp[..]) };
            local_is_test.push(if caller_is_test { 1 } else { 0 });
        }
    }

    // Ingest DT_CALL_EDGE = 12 (6 i64 words = 48 B: caller, callee, file_off, file_len, line, discarded).
    for t in tabs {
        if t.id != 12 { continue; }
        let b = slab[t.off..t.off + t.len];
        if (b.len % 48) != 0 { return false; }
        let nrows = b.len / 48;
        for r in 0..nrows {
            let caller = binary::u64le(b, r * 48) as! i64;
            let callee = binary::u64le(b, r * 48 + 8) as! i64;
            if caller < 0 || caller >= local_to_global.len { continue; }
            if callee < 0 || callee >= local_to_global.len { continue; }
            let g_caller = local_to_global[caller];
            let g_callee = local_to_global[callee];
            if g_caller == g_callee { continue; }
            edge_src.push(g_caller as! u32);
            edge_dst.push(g_callee as! u32);
            if local_is_test[caller] != 0 {
                fns[g_callee].test_callers += 1;
            } else {
                fns[g_callee].prod_callers += 1;
            }
        }
    }

    // Ingest DT_BODY_NODE = 15 (5 i64 words = 40 B: fn_idx, kind, target_off, target_len, line) for Call(kind=1) todo() stubs.
    for t in tabs {
        if t.id != 15 { continue; }
        let b = slab[t.off..t.off + t.len];
        if (b.len % 40) != 0 { return false; }
        let nrows = b.len / 40;
        for r in 0..nrows {
            let fi = binary::u64le(b, r * 40) as! i64;
            let bkind = binary::u64le(b, r * 40 + 8) as! i64;
            let toff = binary::u64le(b, r * 40 + 16) as! i64;
            let tlen = binary::u64le(b, r * 40 + 24) as! i64;
            if bkind != 1 || fi < 0 || fi >= local_to_global.len { continue; }
            if toff >= 0 && tlen > 0 && toff <= pool.len && tlen <= pool.len - toff {
                let tgt = pool[toff..toff + tlen];
                if tgt == "todo" || tgt == "std::todo" {
                    fns[local_to_global[fi]].has_todo = true;
                }
            }
        }
    }
    return true;
}

fn check_sim_mirage(file_p: const u8[:]) -> bool {
    var src: u8[>..] = [];
    if !read_file(file_p, src) || src.len == 0 { return false; }
    if find(src[..], "SimBlockDev") < 0 { return false; }
    let has_real_io = find(src[..], "DirectIoRing") >= 0 || find(src[..], "O_DIRECT") >= 0 ||
                      find(src[..], "FileBlockDev") >= 0 || find(src[..], "RealOsEnv") >= 0 ||
                      find(src[..], "open_direct") >= 0;
    return !has_real_io;
}

fn scan_one_file(gbin_s: const u8[:], p: const u8[:], scan_sim: bool,
                 sim_mirages: csr::CsrBytes&, str_pool: u8[>..]&,
                 fns: ScanFn[>..]&, fn_map: dictionary<u64, i64>&,
                 edge_src: u32[>..]&, edge_dst: u32[>..]&) -> bool {
    if scan_sim && check_sim_mirage(p) {
        var sm: u8[>..] = []; norm_path(p, sm);
        let _ = csr::csr_push(sim_mirages, sm[..]);
    }
    var slab: u8[>..] = [];
    var serr: u8[>..] = [];
    let rc = proc::run_args([gbin_s, "query", "tables", p, "--table=fns,call_edges,body_nodes", "--format=slab"],
                            slab, serr, "", "", 30000);
    return rc == 0 && ingest_gftbl_slab(slab[..], is_test_path(p), str_pool, fns, fn_map, edge_src, edge_dst);
}

fn main() {
    let av = args();
    var targets: (const u8[:])[>..] = [];
    var as_json = false;
    var scan_sim = false;
    var self_test = false;
    var filter_pkg: u8[>..] = [];
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--help" || a == "-h" {
            print("Usage: conformance_scan [files...] [--filter <substr>] [--sim-mirage] [--self-test] [--json|--format=json]\n");
            return;
        } else if a == "--json" || a == "--format=json" {
            as_json = true;
        } else if a == "--format=text" {
            as_json = false;
        } else if a == "--self-test" || a == "--selftest" {
            self_test = true;
        } else if a == "--sim-mirage" {
            scan_sim = true;
        } else if a == "--filter" && i + 1 < av.len {
            filter_pkg.clear(); filter_pkg.append(av[i + 1]); i += 1;
        } else if starts_with(a, "--filter=") {
            filter_pkg.clear(); filter_pkg.append(a[9..]);
        } else if a.len > 0 && a[0] != '-' {
            targets.push(a);
        }
        i += 1;
    }

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gbin_s: const u8[:] = gbin[..];

    if self_test {
        var sp: u8[>..] = [];
        var sfns: ScanFn[>..] = [];
        var smap = dictionary<u64, i64> {};
        var ssim = csr::CsrBytes {};
        var ses: u32[>..] = [];
        var sed: u32[>..] = [];
        assert(!scan_one_file(gbin_s, ".work/__nonexistent_conf_scan_file__.goose", false, ssim, sp, sfns, smap, ses, sed));
        assert(scan_one_file(gbin_s, "tools/conformance_scan.goose", false, ssim, sp, sfns, smap, ses, sed));
        assert(sfns.len > 0);
        if as_json {
            print("{\"schema\":\"gfork.conformance.v1\",\"self_test\":true,\"ok\":true,\"fns\":", sfns.len, "}");
        } else {
            print("conformance_scan --self-test: PASS (fns=", sfns.len, ", fail-closed missing-file ok)");
        }
        return;
    }

    var str_pool: u8[>..] = [];
    var fns: ScanFn[>..] = [];
    var fn_map = dictionary<u64, i64> {};
    var edge_src: u32[>..] = [];
    var edge_dst: u32[>..] = [];
    var sim_mirages = csr::CsrBytes {};
    var scanned_files: i64 = 0;
    var failed_explicit: i64 = 0;

    for tgt in targets {
        if is_dir(tgt) {
            var listing: u8[>..] = [];
            if fs::walk_dir(tgt, listing) {
                each_split(listing[..], '\n') { p_raw =>
                    let p = trim(p_raw);
                    if ends_with(p, ".goose") {
                        if scan_one_file(gbin_s, p, scan_sim, sim_mirages, str_pool, fns, fn_map, edge_src, edge_dst) {
                            scanned_files += 1;
                        } else {
                            failed_explicit += 1;
                        }
                    }
                };
            } else {
                failed_explicit += 1;
            }
        } else if file_exists(tgt) {
            if scan_one_file(gbin_s, tgt, scan_sim, sim_mirages, str_pool, fns, fn_map, edge_src, edge_dst) {
                scanned_files += 1;
            } else {
                failed_explicit += 1;
            }
        } else {
            eprint("conformance_scan: path not found: ", tgt);
            failed_explicit += 1;
        }
    }

    // `53B-CSR-VERIFY-BLAME`: Transitive dead-cycle & test-only-chain (`test -> A -> B`) detection
    // over the unified call graph via canonical `stdlib/csr.goose` (`csr_tarjan_scc` + `csr_bfs_cone`).
    let nfns = fns.len;
    var prod_reach: u8[>..] = [];
    var test_reach: u8[>..] = [];
    var in_dead_cyc: u8[>..] = [];
    prod_reach.resize(nfns, 0);
    test_reach.resize(nfns, 0);
    in_dead_cyc.resize(nfns, 0);
    var has_prod_roots = false;
    var has_test_roots = false;
    if nfns > 0 {
        var cg = csr::CsrSlice<u32> {};
        var cgs = csr::GraphScratch {};
        if csr::csr_build_directed(cg, cgs, nfns, edge_src[..], edge_dst[..]) {
            var prod_seeds: u32[>..] = [];
            var test_seeds: u32[>..] = [];
            for fi in 0..nfns {
                let ff = fn_file(str_pool[..], fns[fi]);
                let fnm = fn_name(str_pool[..], fns[fi]);
                let is_t = is_test_path(ff);
                if is_t {
                    test_seeds.push(fi as! u32);
                } else if fnm == "main" || (fns[fi].flags & 2) != 0 || !is_pkg_or_stdlib(ff) {
                    prod_seeds.push(fi as! u32);
                }
            }
            let empty_stop: u8[>..] = [];
            var vis_out: u32[>..] = [];
            if prod_seeds.len > 0 {
                has_prod_roots = true;
                csr::csr_bfs_cone(cg, cgs, prod_seeds[..], empty_stop[..], vis_out);
                for v in vis_out { prod_reach[v] = 1; }
            }
            if test_seeds.len > 0 {
                has_test_roots = true;
                csr::csr_bfs_cone(cg, cgs, test_seeds[..], empty_stop[..], vis_out);
                for v in vis_out { test_reach[v] = 1; }
            }
            // Dead-cycle detection: non-trivial SCC (`comp_sizes[c] > 1`) unreachable from any
            // prod/test entrypoint (also catches dead wrapper -> dead cycle); falls back to 0
            // external incoming edges when no prod/test roots exist in the scanned set.
            var comp_id: u32[>..] = [];
            var comp_sz: u32[>..] = [];
            let nscc = csr::csr_tarjan_scc(cg, cgs, comp_id, comp_sz);
            if nscc > 0 {
                if has_prod_roots || has_test_roots {
                    for fi in 0..nfns {
                        let c = comp_id[fi];
                        if comp_sz[c] > 1 && prod_reach[fi] == 0 && test_reach[fi] == 0 {
                            in_dead_cyc[fi] = 1;
                        }
                    }
                } else {
                    var scc_ext_in: u8[>..] = [];
                    scc_ext_in.resize(nscc, 0);
                    for e in 0..edge_src.len {
                        let cu = comp_id[edge_src[e]];
                        let cv = comp_id[edge_dst[e]];
                        if cu != cv { scc_ext_in[cv] = 1; }
                    }
                    for fi in 0..nfns {
                        let c = comp_id[fi];
                        let fnm = fn_name(str_pool[..], fns[fi]);
                        if fnm == "main" || (fns[fi].flags & 2) != 0 { scc_ext_in[c] = 1; }
                    }
                    for fi in 0..nfns {
                        let c = comp_id[fi];
                        if comp_sz[c] > 1 && scc_ext_in[c] == 0 { in_dead_cyc[fi] = 1; }
                    }
                }
            }
        }
    }

    var dead_idx:       i64[>..] = [];
    var dead_cycle_idx: i64[>..] = [];
    var test_only_idx:  i64[>..] = [];
    var stub_idx:       i64[>..] = [];
    for fi in 0..nfns {
        let f = fns[fi];
        let ff = fn_file(str_pool[..], f);
        let fnm = fn_name(str_pool[..], f);
        if filter_pkg.len > 0 && find(ff, filter_pkg[..]) < 0 { continue; }
        if fnm == "main" || starts_with(fnm, "__") { continue; }
        if (f.flags & 1) != 0 { continue; } // skip `extern fn` declarations
        if f.has_todo { stub_idx.push(fi); }
        if !is_pkg_or_stdlib(ff) && filter_pkg.len == 0 { continue; }
        let trans_test_only = has_test_roots && test_reach[fi] != 0 && prod_reach[fi] == 0;
        if (f.prod_callers == 0 && f.test_callers > 0) || trans_test_only {
            test_only_idx.push(fi);
        } else if in_dead_cyc[fi] != 0 {
            dead_cycle_idx.push(fi);
            dead_idx.push(fi);
        } else if f.prod_callers == 0 && f.test_callers == 0 {
            dead_idx.push(fi);
        }
    }

    let n_sim = csr::csr_len(sim_mirages);
    let ok_all = failed_explicit == 0;
    var rcpt_pay: u8[>..] = [];
    format(rcpt_pay, "{\"schema\":\"gfork.conformance.v1\",\"scanned_files\":", scanned_files,
           ",\"failed_files\":", failed_explicit, ",\"total_fns\":", fns.len,
           ",\"dead_count\":", dead_idx.len, ",\"dead_cycle_count\":", dead_cycle_idx.len,
           ",\"test_only_count\":", test_only_idx.len,
           ",\"stub_count\":", stub_idx.len, ",\"sim_mirage_count\":", n_sim, "}");
    var rkey: u8[>..] = [];
    cas::key_hex("conformance_scan1", rcpt_pay[..], rkey);
    let _ = cas::put_receipt(rkey[..], "conformance_scan", ok_all, rcpt_pay[..]);
    var out: u8[>..] = [];
    if as_json {
        format(out, "{\"schema\":\"gfork.conformance.v1\",\"ok\":", if ok_all { "true" } else { "false" },
               ",\"scanned_files\":", scanned_files,
               ",\"failed_files\":", failed_explicit,
               ",\"total_fns\":", fns.len,
               ",\"dead_count\":", dead_idx.len,
               ",\"dead_cycle_count\":", dead_cycle_idx.len,
               ",\"test_only_count\":", test_only_idx.len,
               ",\"stub_count\":", stub_idx.len,
               ",\"sim_mirage_count\":", n_sim,
               ",\"test_only\":[");
        for k in 0..test_only_idx.len {
            if k > 0 { out.push(','); }
            let f = fns[test_only_idx[k]];
            out.append("{\"fn\":"); json::format_string(out, fn_name(str_pool[..], f));
            out.append(",\"file\":"); json::format_string(out, fn_file(str_pool[..], f));
            format(out, ",\"line\":", f.line, ",\"test_callers\":", f.test_callers, "}");
        }
        out.append("],\"dead\":[");
        let dlim = min(dead_idx.len, 64);
        for k in 0..dlim {
            if k > 0 { out.push(','); }
            let f = fns[dead_idx[k]];
            out.append("{\"fn\":"); json::format_string(out, fn_name(str_pool[..], f));
            out.append(",\"file\":"); json::format_string(out, fn_file(str_pool[..], f));
            format(out, ",\"line\":", f.line, "}");
        }
        out.append("],\"stubs\":[");
        for k in 0..stub_idx.len {
            if k > 0 { out.push(','); }
            let f = fns[stub_idx[k]];
            out.append("{\"fn\":"); json::format_string(out, fn_name(str_pool[..], f));
            out.append(",\"file\":"); json::format_string(out, fn_file(str_pool[..], f));
            format(out, ",\"line\":", f.line, "}");
        }
        out.append("],\"sim_mirages\":[");
        for k in 0..n_sim {
            if k > 0 { out.push(','); }
            json::format_string(out, csr::csr_get(sim_mirages, k));
        }
        out.append("]}\n");
    } else {
        format(out, "conformance_scan: files=", scanned_files, " failed=", failed_explicit,
               " fns=", fns.len, " dead=", dead_idx.len, " dead_cycles=", dead_cycle_idx.len,
               " test_only=", test_only_idx.len,
               " stubs=", stub_idx.len, " sim_mirages=", n_sim, "\n");
        for k in 0..min(test_only_idx.len, 25) {
            let f = fns[test_only_idx[k]];
            format(out, "  [TEST-ONLY] ", fn_file(str_pool[..], f), ":", f.line, " ",
                   fn_name(str_pool[..], f), " (test_callers=", f.test_callers, ")\n");
        }
        for k in 0..min(dead_idx.len, 25) {
            let f = fns[dead_idx[k]];
            format(out, "  [DEAD-0-CALLER] ", fn_file(str_pool[..], f), ":", f.line, " ",
                   fn_name(str_pool[..], f), "\n");
        }
        for k in 0..stub_idx.len {
            let f = fns[stub_idx[k]];
            format(out, "  [STUB-TODO] ", fn_file(str_pool[..], f), ":", f.line, " ",
                   fn_name(str_pool[..], f), "\n");
        }
        for k in 0..n_sim {
            format(out, "  [SIM-MIRAGE] ", csr::csr_get(sim_mirages, k), "\n");
        }
    }
    write_stdout(out[..]);
    if !ok_all { exit(1); }
}
