// Stage 50C (`CP-198`) + Stage 53A (`CP-210b`) + Stage 53C (`53C-DAY1-DX-AND-REPO-DIET`):
// Zero-ceremony `goose init` (Z3 contract + `#platform test;` + `@spec::scenario` + `#platform build;`)
// + additive `--agentic` (with `rev=1` CHARTER seed) & `--agentic-only` for existing repos!
import std, os, fs, cli, cas, blake3, json;

#import_file "../.agents/skills/gfork-cli/SKILL.md" as EMBED_SKILL_GFORK_CLI;
#import_file "../.agents/skills/tla-review/SKILL.md" as EMBED_SKILL_TLA_REVIEW;

fn print_usage() {
    print("usage: goose init [dir] [--name NAME] [--force] [--agentic | --agentic-only] [--ide antigravity|claude] [--skills] [--global-skills]\n\n",
          "Scaffolds lib.goose (with Z3 contract), main.goose, test/main_test.goose (`#platform test;` + `@spec::scenario`),\n",
          "and build.goose (`#platform build;` with test|run|check|build|fmt) in `dir` (default `.`).\n",
          "With `--agentic`, ADDS minimalist agentic scaffold alongside the project scaffold: AGENTS.md sentinel, .mcp.json,\n",
          "self-contained .gfork/{.gitignore,.gitattributes,store.v1,sdlc.jsonl (rev=1 CHARTER)}, and portable pure-Goose wake hooks\n",
          "(`.agents/hooks.json` for Antigravity or `.claude/settings.json` with `--ide claude`).\n",
          "Use `--agentic-only` to add only the agentic scaffold to an existing repository.\n");
}

fn feed_i64_le(h: blake3::Hasher&, v: i64) {
    var b: u8[8] = [0; 8];
    var u = v as! u64;
    for i in 0..8 { b[i] = (u & 255) as! u8; u >>= 8; }
    blake3::update(h, b[..]);
}

// Emits a valid, BLAKE3 `ev_hash`-verified 1-line `rev=1` `CHARTER` event matching `packages/gfork_mem/sdlc.goose`
// so `gmem wake --role=implementor --next` works immediately on Day 1!
fn format_seed_charter_jsonl(name: const u8[:], out: u8[>..]&) {
    out.clear();
    let kind: const u8[:] = "CHARTER";
    let id: const u8[:] = "charter:main";
    let status: const u8[:] = "CONTRACTED";
    let actor: const u8[:] = "human";
    let tier: const u8[:] = "user";
    var title: u8[>..] = [];
    format(title, name, " Project Charter");
    let summary: const u8[:] = "DX 95/5 default + clean unblock; 98/2 compiler/test verified; smallest complete change; run queue cleanly.";

    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "gfork.sdlc.ev.v1");
    feed_i64_le(h, 1);
    cas::feed_len_prefixed(h, kind);
    cas::feed_len_prefixed(h, id);
    feed_i64_le(h, 1);
    cas::feed_len_prefixed(h, status);
    cas::feed_len_prefixed(h, "");
    cas::feed_len_prefixed(h, "");
    cas::feed_len_prefixed(h, actor);
    cas::feed_len_prefixed(h, tier);
    feed_i64_le(h, 1);
    cas::feed_len_prefixed(h, "");
    cas::feed_len_prefixed(h, title[..]);
    cas::feed_len_prefixed(h, summary);
    cas::feed_len_prefixed(h, "");
    cas::feed_len_prefixed(h, "");
    cas::feed_len_prefixed(h, "");
    feed_i64_le(h, 0);
    cas::feed_len_prefixed(h, "");
    feed_i64_le(h, 1); // inc_charter
    feed_i64_le(h, 250);
    feed_i64_le(h, 250);
    feed_i64_le(h, 250);
    feed_i64_le(h, 150);
    feed_i64_le(h, 100);
    feed_i64_le(h, 2); // max_wip
    feed_i64_le(h, 2); // max_vq
    feed_i64_le(h, 1); // auto_continue
    feed_i64_le(h, 1); // phase_close_sync
    var eh: u8[>..] = [];
    cas::finish_hex(h, eh);

    out.append("{\"v\":1,\"kind\":\"CHARTER\",\"id\":\"charter:main\",\"rev\":1,\"status\":\"CONTRACTED\",\"actor\":\"human\",\"tier\":\"user\",\"hlc\":1,\"title\":");
    json::format_string(out, title[..]);
    out.append(",\"summary\":");
    json::format_string(out, summary);
    out.append(",\"weights\":[0.25,0.25,0.25,0.15,0.1],\"wip\":[2,2],\"auto_continue\":true,\"phase_close_sync\":true,\"ev_hash\":");
    json::format_string(out, eh[..]);
    out.append("}\n");
}

fn write_if_new(path: const u8[:], content: const u8[:], force: bool) -> bool, bool {
    if !force && file_exists(path) { return false, true; }
    return true, write_file(path, content);
}

// Structural sentinel merge into `AGENTS.md` (preserves user prose outside sentinel markers!).
fn merge_agents_sentinel(path: const u8[:]) -> bool {
    let sentinel_block: const u8[:] = "<!-- gfork:agentic:start v1 -->\n- Wake first: `gmem wake --role=implementor --next` (loads active CHARTER, kills, lessons & top ticket).\n- Verify diffs: `goose sdlc verify --diff-base=HEAD` (Bidi + format + conformance + capability diff).\n- Zero-overwrite memory: update `.gfork/sdlc.jsonl` strictly via `gmem sdlc`.\n<!-- gfork:agentic:end -->\n";
    var cur: u8[>..] = [];
    if read_file(path, cur) {
        let s = find_bytes(cur[..], "<!-- gfork:agentic:start");
        let e = find_bytes(cur[..], "<!-- gfork:agentic:end -->");
        if s >= 0 && e > s {
            var next: u8[>..] = [];
            next.append(cur[..s]);
            next.append(sentinel_block);
            let after = e + 26;
            if after < cur.len {
                var rest = after;
                if cur[rest] == '\r' && rest + 1 < cur.len && cur[rest + 1] == '\n' { rest += 2; }
                else if cur[rest] == '\n' { rest += 1; }
                if rest < cur.len { next.append(cur[rest..]); }
            }
            return write_file(path, next[..]);
        }
        cur.append("\n");
        cur.append(sentinel_block);
        return write_file(path, cur[..]);
    }
    var fresh: u8[>..] = [];
    fresh.append("# Project Agent Front Door\n\n");
    fresh.append(sentinel_block);
    return write_file(path, fresh[..]);
}

// Structural merge of `gmem` MCP server entry into `.mcp.json` (NEVER overwrites existing user keys!).
fn merge_mcp_json(path: const u8[:], force: bool) -> bool {
    let entry: const u8[:] = "\"gmem\":{\"command\":\"gmem\",\"args\":[\"serve\",\"--mcp\"]}";
    var cur: u8[>..] = [];
    if file_exists(path) && read_file(path, cur) && cur.len > 0 {
        if find_bytes(cur[..], "\"gmem\"") >= 0 { return true; }
        let p = find_bytes(cur[..], "\"mcpServers\"");
        if p >= 0 {
            var q = p + 12;
            while q < cur.len && (cur[q] == ' ' || cur[q] == '\t' || cur[q] == '\n' || cur[q] == '\r') { q += 1; }
            if q < cur.len && cur[q] == ':' {
                q += 1;
                while q < cur.len && (cur[q] == ' ' || cur[q] == '\t' || cur[q] == '\n' || cur[q] == '\r') { q += 1; }
                if q < cur.len && cur[q] == '{' {
                    let ins = q + 1;
                    var next: u8[>..] = [];
                    next.append(cur[..ins]);
                    next.append(entry);
                    var r = ins;
                    while r < cur.len && (cur[r] == ' ' || cur[r] == '\t' || cur[r] == '\n' || cur[r] == '\r') { r += 1; }
                    if r < cur.len && cur[r] != '}' { next.push(','); }
                    next.append(cur[ins..]);
                    return write_file(path, next[..]);
                }
            }
            if !force {
                eprint("goose init: existing ", path, " has non-object \"mcpServers\"; pass --force to overwrite");
                return false;
            }
        } else {
            // Existing JSON object without `"mcpServers"` (e.g. `{}` or `{"servers":...}`): insert before final `}`!
            var last_cb: i64 = cur.len - 1;
            while last_cb >= 0 && (cur[last_cb] == ' ' || cur[last_cb] == '\t' || cur[last_cb] == '\n' || cur[last_cb] == '\r') { last_cb -= 1; }
            var first_ob: i64 = 0;
            while first_ob < cur.len && (cur[first_ob] == ' ' || cur[first_ob] == '\t' || cur[first_ob] == '\n' || cur[first_ob] == '\r') { first_ob += 1; }
            if first_ob < last_cb && cur[first_ob] == '{' && cur[last_cb] == '}' {
                var prev = last_cb - 1;
                while prev > first_ob && (cur[prev] == ' ' || cur[prev] == '\t' || cur[prev] == '\n' || cur[prev] == '\r') { prev -= 1; }
                let has_keys = prev > first_ob;
                var next: u8[>..] = [];
                next.append(cur[..last_cb]);
                if has_keys { next.append(",\n  "); }
                format(next, "\"mcpServers\":{", entry, "}");
                next.append(cur[last_cb..]);
                return write_file(path, next[..]);
            }
            if !force {
                eprint("goose init: existing ", path, " is not a JSON object; pass --force to overwrite");
                return false;
            }
        }
    }
    var fresh: u8[>..] = [];
    format(fresh, "{\n  \"mcpServers\": {\n    ", entry, "\n  }\n}\n");
    return write_file(path, fresh[..]);
}

const HOOKS_ANTIGRAVITY_JSON: const u8[:] = "{\n  \"gmem-auto-wake\": {\n    \"SessionStart\": [{\"type\": \"command\", \"command\": \"gmem sdlc hook\", \"timeout\": 10}],\n    \"PreInvocation\": [{\"type\": \"command\", \"command\": \"gmem sdlc hook\", \"timeout\": 10}]\n  }\n}\n";
const HOOKS_CLAUDE_JSON: const u8[:] = "{\n  \"hooks\": {\n    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"gmem sdlc hook\", \"timeout\": 10}]}],\n    \"PostCompact\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"gmem sdlc hook\", \"timeout\": 10}]}]\n  }\n}\n";

fn init_agentic_scaffold(dir: const u8[:], name: const u8[:], ide: const u8[:], with_skills: bool, global_skills: bool, force: bool) -> i64, bool {
    var created: i64 = 0;
    var gdir: u8[>..] = []; fs::join(gdir, dir, ".gfork");
    if !fs::make_dirs(gdir[..]) { return 0, false; }
    var sid: u8[>..] = [];
    // Single source of truth: `cas::ensure_gfork_store` creates `store.v1` + `.gfork/.gitignore`!
    let _, ok_st = cas::ensure_gfork_store(gdir[..], true, sid);
    if !ok_st { return 0, false; }
    created += 1;

    var p_ga: u8[>..] = []; fs::join(p_ga, gdir[..], ".gitattributes");
    var p_sd: u8[>..] = []; fs::join(p_sd, gdir[..], "sdlc.jsonl");
    let w_ga, ok_ga = write_if_new(p_ga[..], "sdlc.jsonl merge=union eol=lf\nepisodes.roots.jsonl merge=union eol=lf\n", force);
    var seed_sd: u8[>..] = [];
    format_seed_charter_jsonl(name, seed_sd);
    // Append-only ledger safety: NEVER clobber an existing non-empty `.gfork/sdlc.jsonl` even under `--force`!
    var need_sd_write = !file_exists(p_sd[..]);
    if !need_sd_write {
        var cur_sd: u8[>..] = [];
        if read_file(p_sd[..], cur_sd) && trim(cur_sd[..]).len == 0 { need_sd_write = true; }
    }
    var w_sd = false;
    var ok_sd = true;
    if need_sd_write {
        w_sd = true;
        ok_sd = write_file(p_sd[..], seed_sd[..]);
    }
    if !ok_ga || !ok_sd { return created, false; }
    if w_ga { created += 1; } if w_sd { created += 1; }

    var p_ag: u8[>..] = []; fs::join(p_ag, dir, "AGENTS.md");
    var p_mc: u8[>..] = []; fs::join(p_mc, dir, ".mcp.json");
    if !merge_agents_sentinel(p_ag[..]) || !merge_mcp_json(p_mc[..], force) { return created, false; }
    created += 2;

    // `53A-WAKE-HOOK`: Portable pure-Goose auto-wake hooks (zero PowerShell/Python required in consumer repos!).
    if ide == "claude" {
        var cdir: u8[>..] = []; fs::join(cdir, dir, ".claude");
        if !fs::make_dirs(cdir[..]) { return created, false; }
        var p_cs: u8[>..] = []; fs::join(p_cs, cdir[..], "settings.json");
        let w_cs, ok_cs = write_if_new(p_cs[..], HOOKS_CLAUDE_JSON, force);
        if !ok_cs { return created, false; }
        if w_cs { created += 1; }
    } else {
        var adir: u8[>..] = []; fs::join(adir, dir, ".agents");
        if !fs::make_dirs(adir[..]) { return created, false; }
        var p_hj: u8[>..] = []; fs::join(p_hj, adir[..], "hooks.json");
        let w_hj, ok_hj = write_if_new(p_hj[..], HOOKS_ANTIGRAVITY_JSON, force);
        if !ok_hj { return created, false; }
        if w_hj { created += 1; }
    }

    // Opt-in portable skills (`--skills` local or `--global-skills` `~/.agents/skills`): embeds ONLY the 2 portable skills!
    if with_skills || global_skills {
        var sroot: u8[>..] = [];
        if global_skills {
            var hm: u8[>..] = [];
            if env("HOME", hm) || env("USERPROFILE", hm) {
                fs::join(sroot, hm[..], ".agents/skills");
            }
        }
        if sroot.len == 0 { fs::join(sroot, dir, ".agents/skills"); }
        var d1: u8[>..] = []; fs::join(d1, sroot[..], "gfork-cli");
        var d2: u8[>..] = []; fs::join(d2, sroot[..], "tla-review");
        if !fs::make_dirs(d1[..]) || !fs::make_dirs(d2[..]) { return created, false; }
        var f1: u8[>..] = []; fs::join(f1, d1[..], "SKILL.md");
        var f2: u8[>..] = []; fs::join(f2, d2[..], "SKILL.md");
        let wk1, ok1 = write_if_new(f1[..], EMBED_SKILL_GFORK_CLI, force);
        let wk2, ok2 = write_if_new(f2[..], EMBED_SKILL_TLA_REVIEW, force);
        if !ok1 || !ok2 { return created, false; }
        if wk1 { created += 1; } if wk2 { created += 1; }
    }
    return created, true;
}

fn main() {
    let av = args();
    var dir: u8[>..] = [];
    dir.append(".");
    var name: u8[>..] = [];
    var ide: u8[>..] = [];
    ide.append("antigravity");
    var force = false;
    var agentic = false;
    var agentic_only = false;
    var with_skills = false;
    var global_skills = false;
    var has_dir = false;
    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help { print_usage(); return; }
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { as_json = false; i += 1; continue; }
        if a == "--force" || a == "-f" { force = true; i += 1; continue; }
        if a == "--agentic" { agentic = true; i += 1; continue; }
        if a == "--agentic-only" { agentic = true; agentic_only = true; i += 1; continue; }
        if a == "--skills" { agentic = true; with_skills = true; i += 1; continue; }
        if a == "--global-skills" { agentic = true; global_skills = true; i += 1; continue; }
        if a == "--ide" {
            if i + 1 >= av.len { eprint("goose init: --ide requires antigravity|claude"); exit(2); }
            ide.clear(); ide.append(av[i + 1]); agentic = true; i += 2; continue;
        }
        if starts_with(a, "--ide=") { ide.clear(); ide.append(a[6..]); agentic = true; i += 1; continue; }
        if a == "--name" {
            if i + 1 >= av.len { eprint("goose init: --name requires a project name"); exit(2); }
            name.clear(); name.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--name=") { name.clear(); name.append(a[7..]); i += 1; continue; }
        if starts_with(a, "-") { eprint("goose init: unknown option: ", a); exit(2); }
        if !has_dir { dir.clear(); dir.append(a); has_dir = true; i += 1; continue; }
        eprint("goose init: unexpected extra argument: ", a); exit(2);
    }
    if agentic && ide[..] != "antigravity" && ide[..] != "claude" {
        eprint("goose init: unknown --ide `", ide[..], "` (expected antigravity|claude)");
        exit(2);
    }
    if name.len == 0 {
        let base = fs::base(dir[..]);
        if base.len > 0 && base != "." && base != "/" { name.append(base); }
        else { name.append("hello_goose"); }
    }
    if !fs::make_dirs(dir[..]) { eprint("goose init: failed to create directory: ", dir[..]); exit(1); }
    var created: i64 = 0;
    if !agentic_only {
        var tdir: u8[>..] = [];
        fs::join(tdir, dir[..], "test");
        if !fs::make_dirs(tdir[..]) { eprint("goose init: failed to create test directory: ", tdir[..]); exit(1); }

        var p_lib:  u8[>..] = []; fs::join(p_lib,  dir[..], "lib.goose");
        var p_main: u8[>..] = []; fs::join(p_main, dir[..], "main.goose");
        var p_test: u8[>..] = []; fs::join(p_test, tdir[..], "main_test.goose");
        var p_bld:  u8[>..] = []; fs::join(p_bld,  dir[..], "build.goose");

        var esc_name: u8[>..] = [];
        for c in name[..] {
            if c == '\\' { esc_name.append("\\\\"); }
            else if c == '"' { esc_name.append("\\\""); }
            else if c == '\n' { esc_name.append("\\n"); }
            else if c == '\r' { esc_name.append("\\r"); }
            else if c == '\t' { esc_name.append("\\t"); }
            else if c == '$' { esc_name.append("$$"); }
            else { esc_name.push(c); }
        }
        let s_lib: const u8[:] = "namespace lib;\n\npure fn add(a: i64, b: i64) -> i64\n    requires a >= 0 && b >= 0 && a <= 1000000000 && b <= 1000000000\n    ensures result == a + b && result >= a\n{\n    return a + b;\n}\n";
        var s_main: u8[>..] = [];
        format(s_main, "import std, lib;\n\nfn main() {\n    print(\"hello from ", esc_name[..], ": 2 + 3 = \", lib::add(2, 3));\n}\n");
        let s_test: const u8[:] = "#platform test;\nimport spec;\nimport lib from \"..\";\n\nexpect lib::add(2, 3) == 5;\n\nfn test_add() {\n    assert(lib::add(20, 22) == 42);\n}\n\n@spec::scenario(\"add_basic\", \"sim\", 4)\nfn scen_add(ctx: spec::ScenarioCtx&) {\n    spec::scenario_then(ctx, \"sum_ok\", lib::add(20, 22) == 42);\n}\n";
        let s_bld: const u8[:] = "#platform build;\n\nfn run_step(argv: const (const u8[:])[:]) -> i64 {\n    let r = proc::run(argv);\n    write_stdout(r.out[..]); write_stderr(r.err[..]);\n    return r.code;\n}\n\nlet task: const u8[:] = if step_arg == \"default\" { \"test\" } else { step_arg };\nvar gbin: u8[>..] = [];\nresolve_goose_bin(gbin);\nlet gbin_s: const u8[:] = gbin[..];\nif task == \"test\" { return run_step([gbin_s, \"test\", \"test/main_test.goose\"]); }\nif task == \"run\" { return run_step([gbin_s, \"run\", \"main.goose\"]); }\nif task == \"check\" { return run_step([gbin_s, \"check\", \"main.goose\"]); }\nif task == \"build\" { return run_step([gbin_s, \"build\", \"--release\", \"main.goose\"]); }\nif task == \"fmt\" { return run_step([gbin_s, \"format\", \"lib.goose\", \"main.goose\", \"test/main_test.goose\", \"build.goose\"]); }\neprint(\"usage: goose do <test|run|check|build|fmt>\");\nreturn 2;\n";

        let w0, ok0 = write_if_new(p_lib[..],  s_lib,     force);
        let w1, ok1 = write_if_new(p_main[..], s_main[..], force);
        let w2, ok2 = write_if_new(p_test[..], s_test,    force);
        let w3, ok3 = write_if_new(p_bld[..],  s_bld,     force);
        if !ok0 || !ok1 || !ok2 || !ok3 { eprint("goose init: failed writing scaffold files"); exit(1); }
        if w0 { created += 1; } if w1 { created += 1; } if w2 { created += 1; } if w3 { created += 1; }
    }
    if agentic {
        let ac, ok_a = init_agentic_scaffold(dir[..], name[..], ide[..], with_skills, global_skills, force);
        if !ok_a { eprint("goose init --agentic: failed writing agentic scaffold"); exit(1); }
        created += ac;
    }
    if as_json {
        var jo: u8[>..] = [];
        jo.append("{\"ok\":true,\"tool\":\"init\",\"name\":");
        json::format_string(jo, name[..]);
        jo.append(",\"dir\":");
        json::format_string(jo, dir[..]);
        format(jo, ",\"created\":", created, "}");
        print(jo[..]);
    } else {
        print("goose init: initialized `", name[..], "` in `", dir[..], "` (", created, " file(s) written)");
    }
}
