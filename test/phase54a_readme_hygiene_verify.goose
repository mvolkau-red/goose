// Phase 54A (`54A-README-VISUAL-SHOWCASE`) Verification Suite:
//   T1. Live `README.md` diet (`<= 22 KiB`), required sections (`Where Rivals Win`, `10-Second Verify`,
//       `<!-- gfork:live-snapshot:start/end -->`), MT-vs-1T disclosure, H1 loss honesty, 0 `games-pilot-p3` links.
//   T2. All 4 showcase WebPs exist (`docs/assets/{forky_goose,creamy_farm,sector09,ravine_97_3}_showcase.webp`),
//       valid `RIFF....WEBP` magic, each `<= 450 KiB`, combined `<= 1.70 MiB`.
//   T3. Live repo `tools/sdlc_verify.goose --check-readme` PASS (`drifts=0`, `0` writes).
//   T4. Fail-closed `check_readme_drift` negative anti-vacuity fixtures (isolated temp dirs):
//       (a) `README_BLOAT` (`> 24576 B`),
//       (b) `README_ASSET_BLOAT` (`docs/assets/big.webp` = `513 KiB`),
//       (c) `README_BROKEN_IMG` (missing HTML `<img src="...">`, Markdown `![](...)`, & `..` traversal),
//       (d) `README_STATUS_CONTRADICTION`: `MERGED` ticket ID in `Planned`/`Contracted` span FAILS,
//           while SAME `MERGED` ticket ID in `✅ Live` span (even on same line!) PASSES (`0` FP!).
//   T5. `run_mutate_batch` Z3 baseline anti-vacuity gate: a `use_z3: true` mutant on an unmutated file whose
//       baseline ALREADY fails Z3 MUST fail closed as `BAD_SPEC`, never registering a vacuous `KILLED`!
import std, os, fs, proc, test;

fn get_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    p.clear();
    resolve_goose_bin(p);
    return p;
}

fn run_sdlc_tool(gbin: const u8[:], sub_args: (const u8[:])[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var cwd_now: u8[>..] = [];
    assert(cwd(cwd_now));
    var tool_p: u8[>..] = [];
    fs::join(tool_p, cwd_now[..], "tools/sdlc_verify.goose");
    var env_nul: u8[>..] = [];
    var sb:      u8[>..] = [];
    fs::join(sb, cwd_now[..], "stdlib");
    format(env_nul, "GOOSE_STDLIB=", sb[..], "\0GOOSE_BIN=", gbin, "\0");
    var gh: u8[>..] = [];
    if env("GOOSE_HOME", gh) && gh.len > 0 { format(env_nul, "GOOSE_HOME=", gh[..], "\0"); }
    var av: (const u8[:])[>..] = [gbin, "run", "--no-z3", tool_p[..], "--"];
    for a in sub_args { av.push(a); }
    let r = proc::run(av[..], "", env_nul[..], 90000);
    out_all.append(r.out[..]);
    out_all.append(r.err[..]);
    return r.code;
}

fn main() {
    var st = test::begin();
    let gbin = get_goose_bin();

    // ---- T1: Live `README.md` anti-hype diet, fences & honesty disclosures ----
    {
        var rm: u8[>..] = [];
        assert(read_file("README.md", rm));
        test::check(st, "README.md <= 22 KiB", rm.len > 4096 && rm.len <= 22528);
        test::check(st, "README live-snapshot fence intact",
                    rm[..].contains("<!-- gfork:live-snapshot:start -->") &&
                    rm[..].contains("<!-- gfork:live-snapshot:end -->"));
        test::check(st, "README has Where Rivals Win section", rm[..].contains("Where Rivals Win"));
        test::check(st, "README has 10-Second Verify section", rm[..].contains("10-Second Verify"));
        test::check(st, "README discloses H1 loss (185.5k vs 247.2k)", rm[..].contains("185.5k") && rm[..].contains("247.2k"));
        test::check(st, "README discloses MT vs 1T gjq/gawk", rm[..].contains("nw=6") && rm[..].contains("1T"));
        test::check(st, "README drops $12 Server 1.45x extrapolation", !rm[..].contains("$12 Server"));
        test::check(st, "README has 0 games-pilot-p3 links", !rm[..].contains("games-pilot-p3"));
        test::check(st, "README references all 4 showcase WebPs",
                    rm[..].contains("docs/assets/forky_goose_showcase.webp") &&
                    rm[..].contains("docs/assets/creamy_farm_showcase.webp") &&
                    rm[..].contains("docs/assets/sector09_showcase.webp") &&
                    rm[..].contains("docs/assets/ravine_97_3_showcase.webp"));
    }

    // ---- T2: 4 Showcase WebPs exist, valid RIFF/WEBP header, <=450 KiB each, <=1.70 MiB total ----
    {
        let clips: (const u8[:])[4] = [
            "docs/assets/forky_goose_showcase.webp",
            "docs/assets/creamy_farm_showcase.webp",
            "docs/assets/sector09_showcase.webp",
            "docs/assets/ravine_97_3_showcase.webp",
        ];
        var tot_b: i64 = 0;
        var all_ok = true;
        for cp in clips {
            var buf: u8[>..] = [];
            let ok_r = read_file(cp, buf);
            let magic_ok = buf.len >= 12 && buf[0..4] == "RIFF" && buf[8..12] == "WEBP";
            let cap_ok = buf.len > 1024 && buf.len <= 460800; // <= 450 KiB
            if !ok_r || !magic_ok || !cap_ok {
                print("CLIP_FAIL ", cp, " len=", buf.len, " magic=", magic_ok, "\n");
                all_ok = false;
            }
            tot_b += buf.len;
        }
        test::check(st, "4 showcase WebPs valid & <=450 KiB each", all_ok);
        test::check(st, "4 showcase WebPs total <= 1.70 MiB", tot_b > 0 && tot_b <= 1782579);
    }

    // ---- T3: Live repo `tools/sdlc_verify.goose --check-readme` PASS ----
    {
        var out: u8[>..] = [];
        let args_live: (const u8[:])[2] = ["--check-readme", "--format=json"];
        let rc = run_sdlc_tool(gbin[..], args_live[..], out);
        test::check(st, "live repo --check-readme PASS (drifts=0)",
                    rc == 0 && out[..].contains("\"ok\":true") && out[..].contains("\"drifts\":0"));
        if rc != 0 { print("LIVE_README_FAIL: ", out[..], "\n"); }
    }

    // ---- T4: Negative anti-vacuity fixtures for `check_readme_drift` ----
    {
        var ok_clean = false;
        var ok_bloat = false;
        var ok_asset = false;
        var ok_img = false;
        var ok_contr = false;
        var ok_multi = false;
        // Extract real cryptographically signed `ev_hash` records for `52-0` (MERGED) from live `.gfork/sdlc.jsonl`!
        var live_log: u8[>..] = [];
        assert(read_file(".gfork/sdlc.jsonl", live_log));
        var mini_ledger: u8[>..] = [];
        each_line(live_log[..]) { ln =>
            if ln.contains("\"id\":\"52-0\"") {
                mini_ledger.append(ln);
                mini_ledger.push('\n');
            }
        };
        assert(mini_ledger.len > 0);
        let td_ok = fs::with_temp_dir("gfork_54a_rmhyg") { root =>
            assert(fs::make_dirs(fs::join(root, ".gfork")[..]));
            assert(fs::make_dirs(fs::join(root, "docs/assets")[..]));
            assert(fs::make_dirs(fs::join(root, "docs/design")[..]));
            assert(write_file(fs::join(root, ".gfork/sdlc.jsonl")[..], mini_ledger[..]));
            assert(write_file(fs::join(root, "docs/assets/ok.webp")[..], "RIFF1234WEBPxxxx"));
            let rm_path = fs::join(root, "README.md");
            var out: u8[>..] = [];
            let a_chk: (const u8[:])[3] = ["--check-readme", "--format=json", root];

            // 4.0 Clean baseline with `data-src` BEFORE `src` (kills M7 whitespace-boundary mutant!),
            // MERGED `52-0` in `✅ Live`, & prefix `52-0-EXTRA` in `Planned` -> 0 FP PASS!
            let clean_rm = str(
                "# Demo\n<!-- gfork:live-snapshot:start -->\n`1 DONE`\n<!-- gfork:live-snapshot:end -->\n",
                "<img data-src=\"docs/assets/ignored_data_src.webp\" src=\"docs/assets/ok.webp\">\n",
                "<IMG alt='x' src='docs/assets/ok.webp'>\n![ok](docs/assets/ok.webp)\n",
                "| Track 52 | ✅ Live: `52-0` · 🟡 Contracted: `52-0-EXTRA` |\n",
                "| Prefix check | 🗺️ Planned: `52-0-EXTRA` |\n",
            );
            assert(write_file(rm_path[..], clean_rm[..]));
            let rc0 = run_sdlc_tool(gbin[..], a_chk[..], out);
            ok_clean = rc0 == 0 && out[..].contains("\"ok\":true") && out[..].contains("\"drifts\":0");
            if !ok_clean { print("T4_CLEAN_FAIL: ", out[..], "\n"); }

            // 4a. README bloat (> 24576 B) MUST fail closed
            var big_rm: u8[>..] = [];
            big_rm.append(clean_rm[..]);
            for _ in 0..25000 { big_rm.push('x'); }
            assert(write_file(rm_path[..], big_rm[..]));
            let rc_b = run_sdlc_tool(gbin[..], a_chk[..], out);
            ok_bloat = rc_b != 0 && out[..].contains("readme_bloat");

            // 4b. Oversize asset (> 512 KiB) MUST fail closed
            assert(write_file(rm_path[..], clean_rm[..]));
            var big_asset: u8[>..] = [];
            big_asset.resize(525312, 65); // 513 KiB
            let big_ap = fs::join(root, "docs/assets/oversize.webp");
            assert(write_file(big_ap[..], big_asset[..]));
            let rc_a = run_sdlc_tool(gbin[..], a_chk[..], out);
            ok_asset = rc_a != 0 && out[..].contains("asset_bloat");
            let _ = delete_file(big_ap[..]);

            // 4c. Broken local image links (HTML `<img src="...">`, `<IMG src='...'>`, Markdown, & `..` traversal) MUST fail closed
            let bad_img_rm = str(
                clean_rm[..],
                "<img src=\"docs/assets/missing_html.webp\">\n",
                "<IMG src='docs/assets/missing_sq.webp'>\n",
                "![m](docs/assets/missing_md.webp)\n![](../escape.webp)\n",
            );
            assert(write_file(rm_path[..], bad_img_rm[..]));
            let rc_i = run_sdlc_tool(gbin[..], a_chk[..], out);
            ok_img = rc_i != 0
                  && out[..].contains("missing_html.webp")
                  && out[..].contains("missing_sq.webp")
                  && out[..].contains("missing_md.webp")
                  && out[..].contains("traversal");

            // 4d. MERGED ID placed inside Planned / Contracted span (even alongside `[Roadmap](#roadmap)` anchor!) MUST fail closed
            let bad_contr_rm = str(clean_rm[..], "| [Roadmap](#roadmap) | 🗺️ Planned: `52-0` |\n");
            assert(write_file(rm_path[..], bad_contr_rm[..]));
            let rc_c = run_sdlc_tool(gbin[..], a_chk[..], out);
            ok_contr = rc_c != 0 && out[..].contains("status_contradiction") && out[..].contains("52-0");

            // 4e. Multi-span line (`Planned: ok | ✅ Live: ok | Contracted: 52-0`) MUST still catch second span!
            let bad_multi_rm = str(clean_rm[..], "| Multi | 🗺️ Planned: `X-1` | ✅ Live: `Y-1` | 🟡 Contracted: `52-0` |\n");
            assert(write_file(rm_path[..], bad_multi_rm[..]));
            let rc_m2 = run_sdlc_tool(gbin[..], a_chk[..], out);
            ok_multi = rc_m2 != 0 && out[..].contains("status_contradiction") && out[..].contains("52-0");
        };
        test::check(st, "T4 clean baseline & Live/prefix/data-src 0-FP PASS", td_ok && ok_clean);
        test::check(st, "T4a README_BLOAT (>24 KiB) rejected", td_ok && ok_bloat);
        test::check(st, "T4b README_ASSET_BLOAT (>512 KiB) rejected", td_ok && ok_asset);
        test::check(st, "T4c README_BROKEN_IMG (HTML+IMG/sq+MD+traversal) rejected", td_ok && ok_img);
        test::check(st, "T4d README_STATUS_CONTRADICTION (incl. anchor link) rejected", td_ok && ok_contr);
        test::check(st, "T4e README_STATUS_CONTRADICTION multi-span line rejected", td_ok && ok_multi);
    }

    // ---- T5: `run_mutate_batch` Z3 baseline & worker flag parity (`sdlc_verify:1013` + `:881` fix!) ----
    {
        var ok_z3_bad = false;
        var ok_noz3_parity = false;
        var ok_mixed_cache = false;
        let td_ok = fs::with_temp_dir("gfork_54a_z3base") { root =>
            // File whose UNMUTATED baseline PASSES `--no-z3` runtime (`bad_op(5, 2) == 3`),
            // BUT FAILS Z3 (`@associative` law refuted on non-associative `u64` subtraction)!
            let bad_src = fs::join(root, "bad_z3_base.goose");
            assert(write_file(bad_src[..], """
@associative
fn bad_op(a: u64, b: u64) -> u64 {
    return a - b;
}
fn main() {
    assert(bad_op(5, 2) == 3);
}
"""));
            var norm_p: u8[>..] = [];
            for b in bad_src { if b == '\\' { norm_p.push('/'); } else { norm_p.push(b); } }

            // 5a. `use_z3: true` MUST run Z3 baseline and fail closed with `bad_spec: 1, killed: 0` (NOT vacuous `killed: 1`)!
            let spec_z3 = fs::join(root, "muts_z3.json");
            let sj1 = str("[{\"id\":\"MZ1\",\"file\":\"", norm_p[..], "\",\"find\":\"return a - b;\",\"replace\":\"return a + b;\",\"use_z3\":true}]");
            assert(write_file(spec_z3[..], sj1[..]));
            var out: u8[>..] = [];
            let spec_arg1 = str("--spec=", spec_z3[..]);
            let a_mut1: (const u8[:])[4] = ["mutate", spec_arg1[..], "--jobs=1", "--format=json"];
            let rc_m1 = run_sdlc_tool(gbin[..], a_mut1[..], out);
            ok_z3_bad = rc_m1 != 0 && out[..].contains("\"bad_spec\":1") && out[..].contains("\"killed\":0");
            if !ok_z3_bad { print("T5a_Z3BASE_FAIL rc=", rc_m1, " out=", out[..], "\n"); }

            // 5b. `use_z3: false` MUST pass `--no-z3` to BOTH baseline AND worker, so a no-op mutant
            // on the broken-Z3 file is NOT vacuously killed by Z3 (`survivors: 1, killed: 0, bad_spec: 0`)!
            let spec_nz = fs::join(root, "muts_noz3.json");
            let sj2 = str("[{\"id\":\"MN1\",\"file\":\"", norm_p[..], "\",\"find\":\"return a - b;\",\"replace\":\"return a - b + 0;\",\"use_z3\":false}]");
            assert(write_file(spec_nz[..], sj2[..]));
            let spec_arg2 = str("--spec=", spec_nz[..]);
            let a_mut2: (const u8[:])[4] = ["mutate", spec_arg2[..], "--jobs=1", "--format=json"];
            let rc_m2 = run_sdlc_tool(gbin[..], a_mut2[..], out);
            ok_noz3_parity = rc_m2 != 0 && out[..].contains("\"survivors\":1") && out[..].contains("\"killed\":0") && out[..].contains("\"bad_spec\":0");
            if !ok_noz3_parity { print("T5b_NOZ3_PARITY_FAIL rc=", rc_m2, " out=", out[..], "\n"); }

            // 5c. Mixed single batch `[MN1 (use_z3:false), MZ1 (use_z3:true)]` on same target MUST NOT
            // reuse `use_z3:false` baseline cache entry for `use_z3:true` (kills M3 cache-key mutant)!
            let spec_mix = fs::join(root, "muts_mix.json");
            let sj3 = str(
                "[{\"id\":\"MN1\",\"file\":\"", norm_p[..], "\",\"find\":\"return a - b;\",\"replace\":\"return a - b + 0;\",\"use_z3\":false},",
                "{\"id\":\"MZ1\",\"file\":\"", norm_p[..], "\",\"find\":\"return a - b;\",\"replace\":\"return a + b;\",\"use_z3\":true}]",
            );
            assert(write_file(spec_mix[..], sj3[..]));
            let spec_arg3 = str("--spec=", spec_mix[..]);
            let a_mut3: (const u8[:])[4] = ["mutate", spec_arg3[..], "--jobs=1", "--format=json"];
            let rc_m3 = run_sdlc_tool(gbin[..], a_mut3[..], out);
            ok_mixed_cache = rc_m3 != 0
                          && out[..].contains("\"bad_spec\":1")
                          && out[..].contains("\"survivors\":1")
                          && out[..].contains("\"killed\":0");
            if !ok_mixed_cache { print("T5c_MIXED_CACHE_FAIL rc=", rc_m3, " out=", out[..], "\n"); }
        };
        test::check(st, "T5a Z3-mutant fails closed BAD_SPEC on broken Z3 baseline (no vacuous kill)", td_ok && ok_z3_bad);
        test::check(st, "T5b non-Z3 mutant runs --no-z3 in worker too (no vacuous Z3 kill)", td_ok && ok_noz3_parity);
        test::check(st, "T5c mixed batch keys baseline cache by (target, use_z3)", td_ok && ok_mixed_cache);
    }

    let rc = test::finish(st, "54A-README-VISUAL-SHOWCASE");
    exit(rc);
}
