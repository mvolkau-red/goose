// Stage 49A Comprehensive Verification Gate (`CP-160` + `CP-171` + `CP-182` + `CP-218` + `packages/gfork_mem/`):
//   1. Compile-time `checks::import_cone` pins (`code_features.goose` & `gfork_mem/sketch.goose`)
//   2. `CP-182` `vsimd::{match_byte64,classify_ascii64,skip_pair64}` exact edge-parity + 7-lang `#run` keyword LUTs
//   3. `CP-171a/b` `fs::walk_subtree_with` (prune + early stop) + `fs::InodeSet` dedup + `tools/store.goose`
//   4. `CP-171c` live CLI power flags: `ggrep --matrix / --cas-spill / --scrub`, `gfd --map`, `gjq --schema`, `gdu`
//   5. `gfork_mem::mem_49a_self_test()` + live `WorkspaceIndex` zero-spawn `index_sync` + warm stat-cache hit
//   6. Warm fuzzy path+symbol search p50 `<= 1.5 ms` + `Teddy`/`FatTeddy` warm multi-grep + `BinaryFuse8` filter
//   7. `>= 99%` precision@5 on "find def + callers + effects" (`index_ingest_goose_query_json` + comment/string immunity)
//   8. `Sketch256` ablation gate: `<= 5 ns/sketch` Hamming AND `>= 30%` near-dup reduction
import std, math, os, fs, proc, csr, bits, search, vsimd, json, cas, checks;
import gfork_search.code_features;
import gfork_mem from "../packages/gfork_mem";

#check #run checks::import_cone("packages/gfork_search/code_features.goose", "stdlib/std.goose,stdlib/math.goose,stdlib/csr.goose,stdlib/vsimd.goose");
#check #run checks::import_cone("packages/gfork_mem/sketch.goose", "stdlib/std.goose");

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("goose.exe");
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
        out.append("goose");
    }
}

fn run_cmd(argv: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    return proc::run_args(argv, out, err);
}

fn main() {
    var passed: i64 = 0;

    // ---- Test 1: `CP-182` `vsimd` 64-byte scanners exact edge parity (lengths 0..140, shifts, tails) ----
    var buf: u8[>..] = [];
    for n in 0..140 {
        buf.clear();
        for i in 0..n { buf.push('a' + ((i % 23) as! u8)); }
        if n >= 2 {
            let target_pos = n - 2;
            buf[target_pos] = '*';
            buf[target_pos + 1] = '/';
            let got = vsimd::skip_pair64(buf[..], 0, '*', '/');
            assert(got == target_pos);
            // Unclosed when starting past `target_pos`
            assert(vsimd::skip_pair64(buf[..], target_pos + 1, '*', '/') == n);
        } else {
            assert(vsimd::skip_pair64(buf[..], 0, '*', '/') == n);
        }
        if n >= 10 {
            buf[n / 2] = '\n';
            let m = vsimd::match_byte64(buf[..], 0, '\n');
            if n / 2 < 64 {
                assert(((m >> ((n / 2) as! u64)) & 1) == 1);
            } else {
                assert(m == 0);
            }
        }
    }
    // Check `classify_ascii64` against nibble-LUT for `'0'..'9'` across 70 bytes.
    let dig_lut = search::build_nibble_lut("0123456789");
    var lo32 = vsimd::u8x32 { v: [0; 32] };
    var hi32 = vsimd::u8x32 { v: [0; 32] };
    for i in 0..16 {
        lo32.v[i] = dig_lut.lo[i]; lo32.v[16 + i] = dig_lut.lo[i];
        hi32.v[i] = dig_lut.hi[i]; hi32.v[16 + i] = dig_lut.hi[i];
    }
    let sample70 = "abc123def456ghi789jkl012mno345pqr678stu901vwx234yz0123456789abcdefghij";
    let cm = vsimd::classify_ascii64(sample70, 0, lo32, hi32, 0xFF);
    for k in 0..64 {
        let is_d = sample70[k] >= '0' && sample70[k] <= '9';
        assert((((cm >> (k as! u64)) & 1) != 0) == is_d);
    }
    // Negative offset safety guards (`P0 #5`)
    assert(vsimd::match_byte64(sample70, -1, 'a') == 0);
    assert(vsimd::classify_ascii64(sample70, -5, lo32, hi32, 0xFF) == 0);
    // TLA+ `LOCAL Op ==` outlining (`P1 #3`)
    var tla_nb: u8[>..] = [];
    var tla_sy: code_features::OutlineSym[>..] = [];
    code_features::outline_symbols("LOCAL Helper(x) == x + 1\nMain == Helper(2)\n", code_features::LANG_TLA, tla_nb, tla_sy);
    assert(tla_sy.len == 2 && tla_nb[tla_sy[0].name_off..tla_sy[0].name_off + tla_sy[0].name_len] == "Helper");
    // Check 7-lang `#run` keyword LUT parity.
    assert(code_features::is_keyword("checkfree", code_features::LANG_GOOSE) == false);
    assert(code_features::is_keyword("pure", code_features::LANG_GOOSE) == true);
    assert(code_features::is_keyword("interface", code_features::LANG_TS) == true);
    assert(code_features::is_keyword("interface", code_features::LANG_JS) == false);
    assert(code_features::is_keyword("UNCHANGED", code_features::LANG_TLA) == true);
    assert(code_features::is_keyword("yield", code_features::LANG_PY) == true);
    assert(code_features::is_keyword("trait", code_features::LANG_RUST) == true);
    assert(code_features::is_keyword("typedef", code_features::LANG_C) == true);
    // Block comment + alpha-renaming invariance in `encode_code_vec`.
    var v1: f32[256] = [0.0; 256];
    var v2: f32[256] = [0.0; 256];
    code_features::encode_code_vec("fn foo(x: i64) -> i64 { /* long comment 1234567890123456789012345678901234567890123456789012345678901234567890 */ return x + 1; }", code_features::LANG_GOOSE, v1);
    code_features::encode_code_vec("fn bar(y: i64) -> i64 { return y + 1; }", code_features::LANG_GOOSE, v2);
    assert(code_features::cosine_sim256(v1, v2) > 0.999);
    passed += 1;
    print("[49A 1/8] vsimd 64B scanners & CP-182 7-lang LUTs PASS\n");

    // ---- Test 2: `CP-171a/b` `fs::walk_subtree_with` (prune + early stop) & `fs::InodeSet` ----
    var iset = fs::InodeSet { .. };
    assert(fs::inode_insert(iset, 1, 100) == true);
    assert(fs::inode_insert(iset, 1, 100) == false);
    assert(fs::inode_insert(iset, 2, 100) == true);
    for k in 0..400 {
        assert(fs::inode_insert(iset, 7, 1000 + (k as! u64)) == true);
    }
    assert(fs::inode_insert(iset, 7, 1234) == false);

    var tmp_root: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_p49a", tmp_root));
    defer { let _ = fs::remove_tree(tmp_root[..]); };
    assert(fs::make_dirs(str(tmp_root[..], "/keep")[..]));
    assert(fs::make_dirs(str(tmp_root[..], "/skip")[..]));
    assert(write_file(str(tmp_root[..], "/keep/a.goose")[..], "pure fn alpha(x: i64) -> i64 { return x + 1; }\n"));
    assert(write_file(str(tmp_root[..], "/keep/b.ts")[..], "export function betaHandler(n: number) { return n * 2; }\n"));
    assert(write_file(str(tmp_root[..], "/skip/c.goose")[..], "fn skipped_fn() {}\n"));

    let gi0 = fs::GitIgnore { .. };
    let wopts = fs::WalkOpts { respect_gitignore: false, include_hidden: false, strip_dot_prefix: true, .. };
    var seen_files: i64 = 0;
    var saw_skip = false;
    assert(fs::walk_subtree_with(tmp_root[..], "", 0, gi0, wopts) { kind, _full, _rel, name, _fd, _d =>
        if kind == 'd' {
            name != "skip"
        } else {
            if kind == 'f' {
                seen_files += 1;
                if name == "c.goose" { saw_skip = true; }
            }
            true
        }
    });
    assert(seen_files == 2 && !saw_skip);
    // Early stop after 1 file
    var stopped_at: i64 = 0;
    assert(fs::walk_subtree_with(tmp_root[..], "", 0, gi0, wopts) { kind, _full, _rel, _name, _fd, _d =>
        if kind == 'f' {
            stopped_at += 1;
            false
        } else { true }
    });
    assert(stopped_at == 1);
    passed += 1;
    print("[49A 2/8] fs::walk_subtree_with (prune+early-stop) & fs::InodeSet PASS\n");

    // ---- Test 3: `gfork_mem::mem_49a_self_test()` (`CP-218`) ----
    assert(gfork_mem::mem_49a_self_test());
    passed += 1;
    print("[49A 3/8] gfork_mem::mem_49a_self_test() PASS\n");

    // ---- Test 4: Live zero-spawn `WorkspaceIndex` sync on `stdlib/` + warm stat-cache hit ----
    var idx = gfork_mem::WorkspaceIndex { .. };
    let t_cold0 = clock_ns();
    let n_live = gfork_mem::index_sync(idx, "stdlib");
    let cold_ms = ((clock_ns() - t_cold0) as f64) / 1e6;
    assert(n_live >= 20 && idx.last_scan_read == n_live && idx.sym_file.len >= 100);

    let t_warm0 = clock_ns();
    let n_warm = gfork_mem::index_sync(idx, "stdlib");
    let warm_ms = ((clock_ns() - t_warm0) as f64) / 1e6;
    assert(n_warm == n_live && idx.last_scan_read == 0 && idx.last_scan_hits == n_live);
    passed += 1;
    print("[49A 4/8] WorkspaceIndex sync stdlib (", n_live, " files, ", idx.sym_file.len,
          " syms, cold=", cold_ms, "ms, warm=", warm_ms, "ms, stat_hits=", idx.last_scan_hits, ") PASS\n");

    // ---- Test 5: Warm Fuzzy Path+Symbol Search p50 <= 1.5 ms + Frecency/Dirty/1-Typo Ranking ----
    var fhits: gfork_mem::FuzzyHit[>..] = [];
    gfork_mem::index_fuzzy_search(idx, "egraph", 5, fhits);
    assert(fhits.len > 0);
    let top_path = gfork_mem::index_rel_path(idx, fhits[0].file_id);
    assert(find_bytes(top_path, "egraph") >= 0);

    // 1-typo query `"egrph"` still finds `egraph.goose` in top-3!
    gfork_mem::index_fuzzy_search(idx, "egrph", 5, fhits);
    var found_typo = false;
    for h in fhits {
        if find_bytes(gfork_mem::index_rel_path(idx, h.file_id), "egraph") >= 0 { found_typo = true; }
    }
    assert(found_typo);

    // Measure p50 fuzzy search latency over 25 warm queries.
    var times_us: f64[25] = [0.0; 25];
    let queries: (const u8[:])[5] = ["egraph", "blake3", "vsimd", "BinaryFuse", "walk_subtree"];
    for q in 0..25 {
        let t0 = clock_ns();
        gfork_mem::index_fuzzy_search(idx, queries[q % 5], 10, fhits);
        times_us[q] = (clock_ns() - t0) / 1000.0;
        assert(fhits.len > 0);
    }
    sort(times_us[..]) { a, b => a < b };
    let p50_ms = times_us[12] / 1000.0;
    assert(p50_ms <= 1.5);
    passed += 1;
    print("[49A 5/8] Warm fuzzy search p50=", p50_ms, " ms (<= 1.5 ms) + 1-typo PASS\n");

    // ---- Test 6: Warm Multi-Pattern `Teddy` Grep + `BinaryFuse8` + `>= 99%` Def/Callers/Effects Precision ----
    var mg_hits: gfork_mem::MultiGrepHit[>..] = [];
    let mpats: (const u8[:])[4] = ["walk_subtree_with", "skip_pair64", "bf8_build", "teddy_build"];
    let t_mg0 = clock_ns();
    let n_mg = gfork_mem::index_multi_grep(idx, mpats[..], 256, mg_hits);
    let mg_ms = ((clock_ns() - t_mg0) as f64) / 1e6;
    assert(n_mg >= 4);
    var seen_pat: u8[4] = [0; 4];
    for h in mg_hits { seen_pat[h.pat_id] = 1; }
    assert(seen_pat[0] == 1 && seen_pat[1] == 1 && seen_pat[2] == 1 && seen_pat[3] == 1);

    // Precision@5 test on synthetic noisy corpus with comments, string literals, and partial-name distractors!
    var pidx = gfork_mem::WorkspaceIndex { .. };
    let _ = gfork_mem::index_put_memory_file(pidx, "core/consensus.goose",
        "pure checkfree fn commit_quorum(term: i64) -> bool {\n    return term > 0;\n}\n");
    let _ = gfork_mem::index_put_memory_file(pidx, "core/replica.goose",
        "// commit_quorum is documented here\nfn step_a() -> bool {\n    let s = \"commit_quorum\";\n    return commit_quorum(42);\n}\n");
    let _ = gfork_mem::index_put_memory_file(pidx, "core/driver.goose",
        "fn step_b() -> bool {\n    let x = commit_quorum_helper(1);\n    return commit_quorum(7);\n}\n");
    let _ = gfork_mem::index_put_memory_file(pidx, "core/audit.goose",
        "/* commit_quorum */\nfn step_c() -> bool { return commit_quorum(9); }\n");
    let _ = gfork_mem::index_put_memory_file(pidx, "core/verify.goose",
        "fn step_d() -> bool { return commit_quorum(11); }\n");
    gfork_mem::index_rebuild_trigrams(pidx);
    // Attach compiler query JSON effects/ast_hash
    let qjson = "{\"name\":\"commit_quorum\",\"ast_hash\":\"9f8e7d6c5b4a\",\"pure\":true,\"checkfree\":true}\n";
    assert(gfork_mem::index_ingest_goose_query_json(pidx, qjson) == 1);

    var dch: gfork_mem::DefCallerHit[>..] = [];
    let ndc = gfork_mem::index_find_def_and_callers(pidx, "commit_quorum", 5, dch);
    assert(ndc == 5);
    assert(dch[0].is_def && (dch[0].effects & gfork_mem::EFF_PURE) != 0 && (dch[0].effects & gfork_mem::EFF_CHECKFREE) != 0);
    // All top-5 hits must be true def (1) + true call sites (4): 5/5 = 100.0% precision@5 (>= 99%)!
    var true_pos: i64 = 0;
    for h in dch {
        let fpath = gfork_mem::index_rel_path(pidx, h.file_id);
        if h.is_def && fpath == "core/consensus.goose" && h.line == 1 { true_pos += 1; }
        else if !h.is_def && fpath == "core/replica.goose" && h.line == 4 { true_pos += 1; }
        else if !h.is_def && fpath == "core/driver.goose" && h.line == 3 { true_pos += 1; }
        else if !h.is_def && fpath == "core/audit.goose" && h.line == 2 { true_pos += 1; }
        else if !h.is_def && fpath == "core/verify.goose" && h.line == 1 { true_pos += 1; }
    }
    assert(true_pos == 5);
    // File-update symbol tombstoning (`P0 #1`), >64 KiB + tab trigram grep (`P0 #2`), & URL-before-call (`P1 #1`)
    let _ = gfork_mem::index_put_memory_file(pidx, "core/consensus.goose",
        "pure fn commit_quorum_v2(term: i64) -> bool {\n    return term > 1;\n}\n");
    var big_src: u8[>..] = [];
    for _ in 0..70000 { big_src.push(' '); }
    big_src.append("fn deep_tail_marker() -> i64 {\treturn 42; }\n");
    let _ = gfork_mem::index_put_memory_file(pidx, "core/big_file.goose", big_src[..]);
    let _ = gfork_mem::index_put_memory_file(pidx, "core/url_call.goose",
        "fn with_url() -> bool {\n    let u = \"https://example.com\";\n    return commit_quorum_v2(9);\n}\n");
    gfork_mem::index_rebuild_trigrams(pidx);
    var dch2: gfork_mem::DefCallerHit[>..] = [];
    let ndc2 = gfork_mem::index_find_def_and_callers(pidx, "commit_quorum", 16, dch2);
    for h in dch2 { assert(!h.is_def); } // Old tombstoned def MUST NOT resurface!
    assert(ndc2 >= 1);
    var dch_url: gfork_mem::DefCallerHit[>..] = [];
    assert(gfork_mem::index_find_def_and_callers(pidx, "commit_quorum_v2", 16, dch_url) == 2);
    var mg_big: gfork_mem::MultiGrepHit[>..] = [];
    let big_pats: (const u8[:])[2] = ["deep_tail_marker", "\treturn 42"];
    assert(gfork_mem::index_multi_grep(pidx, big_pats[..], 16, mg_big) == 2);

    passed += 1;
    print("[49A 6/8] Warm multi-grep (", n_mg, " hits in ", mg_ms, "ms) & def+callers+effects P@5=100% PASS\n");

    // ---- Test 7: `Sketch256` Ablation Gate (`<= 5 ns/sketch` AND `>= 30%` near-dup reduction) ----
    let ska = gfork_mem::sketch256_from_bytes("fn apply_wal_batch(wal: WalLog&, ops: const Op[:]) -> bool { return true; }");
    let skb = gfork_mem::sketch256_from_bytes("fn apply_wal_batch(wal: WalLog&, ops: const Op[:]) -> bool { return false; }");
    var acc_h: i64 = 0;
    let iters: i64 = 200000;
    let t_sk0 = clock_ns();
    for k in 0..iters {
        let t = gfork_mem::Sketch256 { w0: skb.w0 ^ (k as! u64), w1: skb.w1, w2: skb.w2, w3: skb.w3 };
        acc_h += gfork_mem::sketch256_hamming(ska, t);
    }
    let ns_per_sketch = ((clock_ns() - t_sk0) as f64) / iters;
    assert(acc_h > 0 && ns_per_sketch <= 5.0);

    var dedup = gfork_mem::SketchDedup { max_dist: 24, .. };
    let snippets: (const u8[:])[10] = [
        "fn parse_header(buf: const u8[:]) -> i64 { if buf.len < 8 { return -1; } return load_le64(buf, 0) as i64; }",
        "fn parse_header(buf: const u8[:]) -> i64 { if buf.len < 8 { return -1; } return load_le64(buf, 0) as i64; } ",
        "fn parse_header(buf: const u8[:]) -> i64 { if buf.len < 8 { return -2; } return load_le64(buf, 0) as i64; }",
        "fn commit_raft_entry(term: u64, idx: u64) -> bool { return term > 0 && idx > 0; }",
        "fn commit_raft_entry(term: u64, idx: u64) -> bool { return term > 0 && idx > 0; }\n",
        "SELECT tenant_id, SUM(bytes) FROM storage_usage GROUP BY tenant_id ORDER BY 2 DESC;",
        "SELECT tenant_id, SUM(bytes) FROM storage_usage GROUP BY tenant_id ORDER BY 2 DESC; ",
        "export async function fetchUserProfile(id: string) { return await api.get('/users/' + id); }",
        "export async function fetchUserProfile(id: string) { return await api.get('/users/' + id); } // v2",
        "MODULE TwoPhase EXTENDS Naturals VARIABLES rmState, tmState, msgs",
    ];
    for sn in snippets {
        let _, _, _ = gfork_mem::sketch_dedup_admit(dedup, gfork_mem::sketch256_from_bytes(sn));
    }
    let dup_ratio = gfork_mem::sketch_dedup_ratio(dedup);
    assert(dup_ratio >= 0.30);
    // Exact 4-word Hamming sensitivity (kills any dropped-word mutant in `sketch256_hamming`!)
    let sk_z = gfork_mem::Sketch256 { w0: 0, w1: 0, w2: 0, w3: 0 };
    assert(gfork_mem::sketch256_hamming(sk_z, gfork_mem::Sketch256 { w0: 1, w1: 0, w2: 0, w3: 0 }) == 1);
    assert(gfork_mem::sketch256_hamming(sk_z, gfork_mem::Sketch256 { w0: 0, w1: 3, w2: 0, w3: 0 }) == 2);
    assert(gfork_mem::sketch256_hamming(sk_z, gfork_mem::Sketch256 { w0: 0, w1: 0, w2: 15, w3: 0 }) == 4);
    assert(gfork_mem::sketch256_hamming(sk_z, gfork_mem::Sketch256 { w0: 0, w1: 0, w2: 0, w3: 0xFFFFFFFFFFFFFFFF }) == 64);

    // Short whitespace-padded strings must NOT collapse to all-1s (`P1 #2`)
    let sk_short_a = gfork_mem::sketch256_from_bytes("  ab");
    let sk_short_b = gfork_mem::sketch256_from_bytes("  xy");
    assert(gfork_mem::sketch256_hamming(sk_short_a, sk_short_b) > 20);
    passed += 1;
    print("[49A 7/8] Sketch256 ablation: ", ns_per_sketch, " ns/sketch (<=5.0), dup_reduction=",
          dup_ratio * 100.0, "% (>=30%) PASS\n");

    // ---- Test 8: Live CLI Build & Smoke of `CP-171` Power Flags (`ggrep`, `gfd`, `gjq`, `gdu`, `store`) ----
    var gbin: u8[>..] = [];
    find_goose_bin(gbin);
    let exe_sfx = if TARGET_OS == "windows" { ".exe" } else { "" };
    let b_ggrep = str(tmp_root[..], "/ggrep", exe_sfx);
    let b_gfd   = str(tmp_root[..], "/gfd", exe_sfx);
    let b_gjq   = str(tmp_root[..], "/gjq", exe_sfx);
    let b_gdu   = str(tmp_root[..], "/gdu", exe_sfx);
    let b_store = str(tmp_root[..], "/store", exe_sfx);
    let gbin_s:  const u8[:] = gbin[..];
    let b_ggrep_s: const u8[:] = b_ggrep[..];
    let b_gfd_s:   const u8[:] = b_gfd[..];
    let b_gjq_s:   const u8[:] = b_gjq[..];
    let b_gdu_s:   const u8[:] = b_gdu[..];
    let b_store_s: const u8[:] = b_store[..];
    let keep_dir = str(tmp_root[..], "/keep");
    let keep_s: const u8[:] = keep_dir[..];
    let root_s: const u8[:] = tmp_root[..];
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    assert(run_cmd([gbin_s, "build", "-o", b_ggrep_s, "tools/cli/ggrep.goose"], out, err) == 0);
    assert(run_cmd([gbin_s, "build", "-o", b_gfd_s,   "tools/cli/gfd.goose"], out, err) == 0);
    assert(run_cmd([gbin_s, "build", "-o", b_gjq_s,   "tools/cli/gjq.goose"], out, err) == 0);
    assert(run_cmd([gbin_s, "build", "-o", b_gdu_s,   "tools/cli/gdu.goose"], out, err) == 0);
    assert(run_cmd([gbin_s, "build", "-o", b_store_s, "tools/store.goose"], out, err) == 0);

    // 8a. `ggrep --matrix` (including literal regex metachars `alpha(x` — `P0 #4`)
    assert(run_cmd([b_ggrep_s, "--matrix", "-e", "alpha(x", "-e", "betaHandler", keep_s], out, err) == 0);
    assert(find_bytes(out[..], "alpha(x=1") >= 0 && find_bytes(out[..], "betaHandler=1") >= 0);

    // 8b. `ggrep --scrub` redacts secrets/PII incl. `db.password=` & `auth_token=` (`P0 #3`)
    let sec_file = str(tmp_root[..], "/secrets.log");
    let sec_s: const u8[:] = sec_file[..];
    assert(write_file(sec_s,
        "AUTH db.password=MySuperSecret99 auth_token=TokVal8888 user=alice@example.com ssn=123-45-6789 tok=sk-live1234567890abcdef\n"));
    assert(run_cmd([b_ggrep_s, "--scrub", "AUTH", sec_s], out, err) == 0);
    assert(find_bytes(out[..], "MySuperSecret99") < 0);
    assert(find_bytes(out[..], "TokVal8888") < 0);
    assert(find_bytes(out[..], "alice@example.com") < 0);
    assert(find_bytes(out[..], "123-45-6789") < 0);
    assert(find_bytes(out[..], "sk-live1234567890abcdef") < 0);
    assert(find_bytes(out[..], "[REDACTED:SECRET:") >= 0 && find_bytes(out[..], "[REDACTED:PII:") >= 0);

    // 8c. `ggrep -C 1 --cas-spill=120` produces lossless `cas:<hex64>:L1-...` handle with ZERO control-tag bytes (`P0 #4`)!
    let big_file = str(tmp_root[..], "/many.log");
    let big_s: const u8[:] = big_file[..];
    var big_txt: u8[>..] = [];
    for li in 0..40 { format(big_txt, "MATCH_LINE_", li, " payload_value_for_cas_spill_verification\n"); }
    assert(write_file(big_s, big_txt[..]));
    assert(run_cmd([b_ggrep_s, "-C", "1", "--cas-spill=120", "MATCH_LINE_", big_s], out, err) == 0);
    let sp_pos = find_bytes(out[..], "[cas-spill: cas:");
    assert(sp_pos >= 0);
    let hex_s = sp_pos + 16;
    assert(hex_s + 64 <= out.len);
    let spill_hex = out[hex_s..hex_s + 64];
    var cas_dir: u8[>..] = [];
    cas::base_dir(cas_dir);
    var restored: u8[>..] = [];
    assert(cas::get(spill_hex, "txt", restored, cas_dir[..]));
    assert(restored.len == big_txt.len && find_bytes(restored[..], "MATCH_LINE_39") >= 0);
    assert(find_byte(restored[..], 1) < 0 && find_byte(restored[..], 2) < 0 && find_byte(restored[..], 3) < 0);

    // 8d. `gfd --map` emits polyglot symbol map
    assert(run_cmd([b_gfd_s, "--map", keep_s], out, err) == 0);
    assert(find_bytes(out[..], "fn:alpha@1") >= 0 && find_bytes(out[..], "fn:betaHandler@1") >= 0);

    // 8e. `gjq --schema` emits 1-pass schema + types + cardinality + exemplar
    let nd_file = str(tmp_root[..], "/events.ndjson");
    let nd_s: const u8[:] = nd_file[..];
    assert(write_file(nd_s,
        "{\"id\":1,\"kind\":\"ok\",\"meta\":{\"host\":\"a\"}}\n{\"id\":2,\"kind\":\"err\",\"meta\":{\"host\":\"b\"}}\n{\"id\":3,\"kind\":\"ok\",\"meta\":{\"host\":\"a\"}}\n"));
    assert(run_cmd([b_gjq_s, "--schema", nd_s], out, err) == 0);
    assert(find_bytes(out[..], "\"schema\":\"gfork.gjq.schema.v1\"") >= 0);
    assert(find_bytes(out[..], "\"records\":3") >= 0);
    assert(find_bytes(out[..], "\"path\":\"kind\"") >= 0 && find_bytes(out[..], "\"cardinality\":2") >= 0);
    assert(find_bytes(out[..], "\"path\":\"meta.host\"") >= 0);

    // 8f. `gdu -s` & `store init/status` (using lifted `fs::InodeSet` + `fs::walk_subtree_with`)
    assert(run_cmd([b_gdu_s, "-s", keep_s], out, err) == 0);
    assert(out.len > 0);
    assert(run_cmd([b_store_s, "init", root_s, "--json"], out, err) == 0);
    assert(run_cmd([b_store_s, "status", root_s, "--json"], out, err) == 0);
    assert(find_bytes(out[..], "\"schema\":\"gfork.store.status.v1\"") >= 0);

    passed += 1;
    print("[49A 8/8] Live CLI CP-171 (--matrix/--scrub/--cas-spill/--map/--schema/gdu/store) PASS\n");
    print("=== Stage 49A Verify: ", passed, "/8 PASS ===\n");
}
