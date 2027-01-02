// Stage 54A (`54A-CLI-DOGFOOD-FAST-IGNORE-GJQ`):
// Verifies `.gitignore` UTF-8 BOM stripping (>100x cure), ancestor `.gitignore` walk,
// `gfd . <dir>` fix, `ggrep -r/-R` & `--flag=val`, `gjq` PowerShell 5.1 `'...'` literals,
// `O(1)` `--schema` <=256 cap, seeded dedup hash, `strip_utf8_bom` reuse, and fail-closed bypasses.
import os;
import fs;
import proc;
import test;

fn main() {
    var st = test::Suite { start_ns: clock_ns() };
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);

    // ---- T1: Direct stdlib `fs::ignore_add_content` (UTF-8 BOM) & `fs::ignore_load_ancestors` ----
    {
        var gi = fs::GitIgnore { .. };
        var bom_gi: u8[>..] = [0xEF, 0xBB, 0xBF];
        bom_gi.append("build/\r\n*.tmp\r\n!keep.tmp\r\n");
        fs::ignore_add_content(gi, "", bom_gi[..]);
        var gi_f = fs::GitIgnore { .. };
        var bom_f: u8[>..] = [0xEF, 0xBB, 0xBF];
        bom_f.append("first_rule.bin\r\n");
        fs::ignore_add_content(gi_f, "", bom_f[..]);
        test::check(st, "T1a ignore_add_content strips UTF-8 BOM+CRLF on rule #1 (build/ & file)",
                    fs::is_ignored_norm(gi, "build", true)
                    && !fs::is_ignored_norm(gi, "build", false)
                    && fs::is_ignored_norm(gi, "x.tmp", false)
                    && !fs::is_ignored_norm(gi, "keep.tmp", false)
                    && fs::is_ignored_norm(gi_f, "first_rule.bin", false));

        var ok_anc = false;
        let td1 = fs::with_temp_dir("gfork_54a_anc") { root =>
            // Outer parent above `.git` has a decoy `.gitignore` (`secret_outer.txt`) -> MUST NOT leak across `.git`!
            assert(write_file(fs::join(root, ".gitignore")[..], "secret_outer.txt\n"));
            let repo = fs::join(root, "repo");
            let sub = fs::join(repo[..], "packages/mod_a");
            assert(fs::make_dirs(fs::join(repo[..], ".git")[..]));
            assert(fs::make_dirs(fs::join(sub[..], "gen")[..]));
            var repo_gi: u8[>..] = [0xEF, 0xBB, 0xBF];
            repo_gi.append("build/\npackages/mod_a/gen/\npackages/mod_b/only_b.txt\n**/deep_skip.log\n");
            assert(write_file(fs::join(repo[..], ".gitignore")[..], repo_gi[..]));
            assert(write_file(fs::join(sub[..], ".gitignore")[..], "!gen/keep.txt\n"));

            var agi = fs::GitIgnore { .. };
            var sc: u8[>..] = [];
            fs::ignore_load_ancestors(agi, sub[..], sc);
            fs::ignore_load_dir(agi, "", sub[..], sc);
            ok_anc = fs::is_ignored_norm(agi, "build", true)
                  && fs::is_ignored_norm(agi, "gen", true)
                  && !fs::is_ignored_norm(agi, "nested/gen", true)
                  && !fs::is_ignored_norm(agi, "gen/keep.txt", false)
                  && !fs::is_ignored_norm(agi, "only_b.txt", false)
                  && fs::is_ignored_norm(agi, "a/b/deep_skip.log", false)
                  && !fs::is_ignored_norm(agi, "secret_outer.txt", false);
        };
        test::check(st, "T1b ignore_load_ancestors honors BOM, rebased paths, !neg, & .git stop", td1 && ok_anc);
    }

    // ---- Build `ggrep`, `gfd`, `gjq` once into temp dir and test ALL live CLI dogfood fixes! ----
    var ok_t2_bom = false;
    var ok_t2_anc = false;
    var ok_t2_flags = false;
    var ok_t3_dot_dir = false;
    var ok_t3_bom_ign = false;
    var ok_t3_flags = false;
    var ok_t4_sq = false;
    var ok_t4_nointerp = false;
    var ok_t4_unterm = false;
    var ok_t4_schema = false;
    var ok_t4_dedup = false;

    let td2 = fs::with_temp_dir("gfork_54a_cli") { root =>
        let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
        let ggrep_b = fs::join(root, str("ggrep_t", ext)[..]);
        let gfd_b = fs::join(root, str("gfd_t", ext)[..]);
        let gjq_b = fs::join(root, str("gjq_t", ext)[..]);

        let b1 = proc::run([gbin[..], "build", "-O1", "--no-z3", "-o", ggrep_b[..], "tools/cli/ggrep.goose"], "", "", 120000);
        let b2 = proc::run([gbin[..], "build", "-O1", "--no-z3", "-o", gfd_b[..], "tools/cli/gfd.goose"], "", "", 120000);
        let b3 = proc::run([gbin[..], "build", "-O1", "--no-z3", "-o", gjq_b[..], "tools/cli/gjq.goose"], "", "", 120000);
        assert(b1.code == 0 && b2.code == 0 && b3.code == 0);

        // Create mini repo fixture with UTF-8 BOM `.gitignore` (`build/` as rule #1!) + subdir `subpkg/`
        let repo = fs::join(root, "ws");
        assert(fs::make_dirs(fs::join(repo[..], ".git")[..]));
        assert(fs::make_dirs(fs::join(repo[..], "build")[..]));
        assert(fs::make_dirs(fs::join(repo[..], "subpkg/nested")[..]));
        var gi_bom: u8[>..] = [0xEF, 0xBB, 0xBF];
        gi_bom.append("build/\n*.ign\n");
        assert(write_file(fs::join(repo[..], ".gitignore")[..], gi_bom[..]));
        assert(write_file(fs::join(repo[..], "build/leak.txt")[..], "BOM_NEEDLE_ONLY_IN_BUILD\n"));
        assert(write_file(fs::join(repo[..], "subpkg/alpha.goose")[..], "LIVE_NEEDLE_ALPHA\n"));
        assert(write_file(fs::join(repo[..], "subpkg/skip.ign")[..], "ANCESTOR_IGNORED_NEEDLE\n"));
        assert(write_file(fs::join(repo[..], "subpkg/nested/beta.txt")[..], "LIVE_NEEDLE_BETA\n"));

        // T2a: `ggrep` skips UTF-8 BOM `build/` by default, finds it ONLY with `-u`!
        let g_def = proc::run([ggrep_b[..], "-F", "BOM_NEEDLE_ONLY_IN_BUILD", repo[..]], "", "", 30000);
        let g_u = proc::run([ggrep_b[..], "-u", "-F", "BOM_NEEDLE_ONLY_IN_BUILD", repo[..]], "", "", 30000);
        ok_t2_bom = g_def.code == 1 && g_def.out.len == 0
                 && g_u.code == 0 && g_u.out[..].contains("BOM_NEEDLE_ONLY_IN_BUILD");

        // T2b: `ggrep` (both normal & `--matrix`) invoked directly on subdir `subpkg` honors ancestor BOM `.gitignore` (`*.ign`), bypassed by `-u`!
        let subp = fs::join(repo[..], "subpkg");
        let g_anc = proc::run([ggrep_b[..], "-F", "ANCESTOR_IGNORED_NEEDLE", subp[..]], "", "", 30000);
        let g_anc_u = proc::run([ggrep_b[..], "-u", "-F", "ANCESTOR_IGNORED_NEEDLE", subp[..]], "", "", 30000);
        let g_mat = proc::run([ggrep_b[..], "--matrix", "-e", "ANCESTOR_IGNORED_NEEDLE", subp[..]], "", "", 30000);
        let g_mat_u = proc::run([ggrep_b[..], "--matrix", "-u", "-e", "ANCESTOR_IGNORED_NEEDLE", subp[..]], "", "", 30000);
        ok_t2_anc = g_anc.code == 1 && g_anc.out.len == 0
                 && g_anc_u.code == 0 && g_anc_u.out[..].contains("ANCESTOR_IGNORED_NEEDLE")
                 && g_mat.code == 1 && !g_mat.out[..].contains("skip.ign")
                 && g_mat_u.code == 0 && g_mat_u.out[..].contains("skip.ign");

        // T2c: `ggrep -r` / `-R` compat + `--flag=val` + fail-closed empty `--max-depth=` exit 2!
        let g_r = proc::run([ggrep_b[..], "-r", "--glob=*.goose", "--max-total=1", "LIVE_NEEDLE", subp[..]], "", "", 30000);
        let g_R = proc::run([ggrep_b[..], "-R", "--max-depth=1", "LIVE_NEEDLE", subp[..]], "", "", 30000);
        let g_empty_eq = proc::run([ggrep_b[..], "--max-depth=", "LIVE_NEEDLE", subp[..]], "", "", 30000);
        ok_t2_flags = g_r.code == 0 && g_r.out[..].contains("alpha.goose") && !g_r.out[..].contains("beta.txt")
                   && g_R.code == 0 && g_R.out[..].contains("alpha.goose") && !g_R.out[..].contains("beta.txt")
                   && g_empty_eq.code == 2 && g_empty_eq.err[..].contains("requires a value");

        // T3a: `gfd . subpkg` MUST list files inside `subpkg` (NOT treat `subpkg` as regex pattern!),
        // sole `gfd .` & `gfd . -e goose` keep `.` as dir target!
        let fd_dot = proc::run([gfd_b[..], ".", "subpkg"], repo[..], "", 30000);
        let fd_sole = proc::run([gfd_b[..], "."], repo[..], "", 30000);
        let fd_dot_flag = proc::run([gfd_b[..], ".", "-e", "goose"], repo[..], "", 30000);
        ok_t3_dot_dir = fd_dot.code == 0
                     && fd_dot.out[..].contains("alpha.goose")
                     && fd_dot.out[..].contains("beta.txt")
                     && !fd_dot.out[..].contains("skip.ign")
                     && fd_sole.code == 0
                     && fd_sole.out[..].contains("alpha.goose")
                     && !fd_sole.out[..].contains("leak.txt")
                     && fd_dot_flag.code == 0
                     && fd_dot_flag.out[..].contains("alpha.goose")
                     && !fd_dot_flag.out[..].contains("beta.txt");

        // T3b: `gfd` honors BOM `.gitignore` + ancestor ignore and bypasses with `-I`!
        let fd_i = proc::run([gfd_b[..], "-I", ".", "build"], repo[..], "", 30000);
        let fd_sub_i = proc::run([gfd_b[..], "-I", ".", subp[..]], "", "", 30000);
        ok_t3_bom_ign = fd_i.code == 0 && fd_i.out[..].contains("leak.txt")
                     && fd_sub_i.code == 0 && fd_sub_i.out[..].contains("skip.ign");

        // T3c: `gfd` `--flag=val` (`--extension=goose`, `--max-depth=2`, `--max-results=5`) & empty `--max-depth=` exit 2!
        let fd_eq = proc::run([gfd_b[..], "--extension=goose", "--max-depth=2", "--max-results=5", ".", "subpkg"], repo[..], "", 30000);
        let fd_empty_eq = proc::run([gfd_b[..], "--max-depth=", ".", "subpkg"], repo[..], "", 30000);
        ok_t3_flags = fd_eq.code == 0 && fd_eq.out[..].contains("alpha.goose") && !fd_eq.out[..].contains("beta.txt")
                   && fd_empty_eq.code == 2 && fd_empty_eq.err[..].contains("requires a value");

        // T4a: `gjq` PowerShell 5.1 single-quoted `'...'` literals (`select`, dot-field, bracket, obj ctor) + BOM NDJSON!
        let nd_p = fs::join(root, "events.ndjson");
        var nd_bom: u8[>..] = [0xEF, 0xBB, 0xBF];
        nd_bom.append("{\"id\":\"52-0\",\"a-b\":7,\"msg\":\"ok\"}\n{\"id\":\"other\",\"a-b\":9,\"msg\":\"no\"}\n");
        assert(write_file(nd_p[..], nd_bom[..]));
        let jq_sq = proc::run([gjq_b[..], "-c", "select(.id == '52-0') | {'k': .'a-b', 'v': .['msg']}", nd_p[..]], "", "", 30000);
        ok_t4_sq = jq_sq.code == 0 && trim(jq_sq.out[..]) == "{\"k\":7,\"v\":\"ok\"}";

        // T4b: `'...'` is STRICTLY non-interpolating (`\(...)` stays literal!)
        let jq_ni = proc::run([gjq_b[..], "-r", "'hi \\(.id)'", nd_p[..]], "", "", 30000);
        ok_t4_nointerp = jq_ni.code == 0 && jq_ni.out[..].contains("hi \\(.id)") && !jq_ni.out[..].contains("hi 52-0");

        // T4c: Unterminated `'...` fails closed with parse error exit 3!
        let jq_ut = proc::run([gjq_b[..], "'unterminated", nd_p[..]], "", "", 30000);
        ok_t4_unterm = jq_ut.code == 3;

        // T4d: `gjq --schema` on BOM JSON with 270 distinct keys enforces fail-closed `<= 256` cap via O(1) hash table!
        let wide_p = fs::join(root, "wide.json");
        var wb: u8[>..] = [0xEF, 0xBB, 0xBF];
        wb.push('{');
        for ki in 0..270 {
            if ki > 0 { wb.push(','); }
            format(wb, "\"k", ki, "\":", ki);
        }
        wb.append("}\n");
        assert(write_file(wide_p[..], wb[..]));
        let jq_sc = proc::run([gjq_b[..], "--schema", wide_p[..]], "", "", 30000);
        ok_t4_schema = jq_sc.code == 0
                    && jq_sc.out[..].contains("\"k0\"")
                    && jq_sc.out[..].contains("\"k255\"")
                    && !jq_sc.out[..].contains("\"k256\"");

        // T4e: Seeded `dedup_obj_scratch` (`> 16` duplicate keys) keeps last value cleanly!
        let dup_p = fs::join(root, "dup.json");
        var db: u8[>..] = ['{'];
        for ki in 0..32 {
            if ki > 0 { db.push(','); }
            format(db, "\"f", ki, "\":", ki);
        }
        db.append(",\"f0\":999,\"f31\":888}\n");
        assert(write_file(dup_p[..], db[..]));
        let jq_dd = proc::run([gjq_b[..], "-c", "[.f0, .f31]", dup_p[..]], "", "", 30000);
        ok_t4_dedup = jq_dd.code == 0 && trim(jq_dd.out[..]) == "[999,888]";
    };

    test::check(st, "T2a ggrep skips UTF-8 BOM build/ by default & finds with -u", td2 && ok_t2_bom);
    test::check(st, "T2b ggrep subdir honors ancestor BOM .gitignore & -u bypasses", td2 && ok_t2_anc);
    test::check(st, "T2c ggrep supports -r/-R and --flag=val options", td2 && ok_t2_flags);
    test::check(st, "T3a gfd . <dir> lists dir (not regex) & sole gfd . skips BOM build/", td2 && ok_t3_dot_dir);
    test::check(st, "T3b gfd -I bypasses BOM & ancestor .gitignore", td2 && ok_t3_bom_ign);
    test::check(st, "T3c gfd supports --flag=val (--extension/--max-depth/--max-results)", td2 && ok_t3_flags);
    test::check(st, "T4a gjq PS5.1 single-quoted '...' literals + BOM NDJSON", td2 && ok_t4_sq);
    test::check(st, "T4b gjq '...' is strictly non-interpolating (fail-closed)", td2 && ok_t4_nointerp);
    test::check(st, "T4c gjq unterminated '...' fails closed with exit 3", td2 && ok_t4_unterm);
    test::check(st, "T4d gjq --schema O(1) hash caps fields fail-closed at <=256 on BOM input", td2 && ok_t4_schema);
    test::check(st, "T4e gjq seeded dedup_obj_scratch preserves last duplicate key", td2 && ok_t4_dedup);

    let rc = test::finish(st, "54A-CLI-DOGFOOD-FAST-IGNORE-GJQ");
    exit(rc);
}
