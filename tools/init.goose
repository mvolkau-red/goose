// Stage 50C (`CP-198`) + Stage 53A (`CP-210b`): Zero-ceremony `goose init` + minimalist 3-root-entry `--agentic`!
import std, os, fs, cli, cas, json;

#import_file "../.agents/skills/gfork-cli/SKILL.md" as EMBED_SKILL_GFORK_CLI;
#import_file "../.agents/skills/tla-review/SKILL.md" as EMBED_SKILL_TLA_REVIEW;

fn print_usage() {
    print("usage: goose init [dir] [--name NAME] [--force] [--agentic] [--ide antigravity|claude] [--skills] [--global-skills]\n\n",
          "Scaffolds lib.goose, main.goose, test/main_test.goose, and build.goose in `dir` (default `.`).\n",
          "With `--agentic`, adds minimalist agentic scaffold: AGENTS.md sentinel, .mcp.json,\n",
          "self-contained .gfork/{.gitignore,.gitattributes,store.v1,sdlc.jsonl}, and portable pure-Goose wake hooks\n",
          "(`.agents/hooks.json` for Antigravity or `.claude/settings.json` with `--ide claude`).\n");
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

fn init_agentic_scaffold(dir: const u8[:], ide: const u8[:], with_skills: bool, global_skills: bool, force: bool) -> i64, bool {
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
    let w_sd, ok_sd = write_if_new(p_sd[..], "", false);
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
    if name.len == 0 {
        let base = fs::base(dir[..]);
        if base.len > 0 && base != "." && base != "/" { name.append(base); }
        else { name.append("hello_goose"); }
    }
    if !fs::make_dirs(dir[..]) { eprint("goose init: failed to create directory: ", dir[..]); exit(1); }
    var created: i64 = 0;
    if !agentic {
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
        let s_lib: const u8[:] = "namespace lib;\n\npure fn add(a: i64, b: i64) -> i64 { return a + b; }\n";
        var s_main: u8[>..] = [];
        format(s_main, "import std, lib;\n\nfn main() {\n    print(\"hello from ", esc_name[..], ": 2 + 3 = \", lib::add(2, 3));\n}\n");
        let s_test: const u8[:] = "import std;\nimport lib from \"..\";\n\nexpect lib::add(2, 3) == 5;\n\nfn main() {\n    assert(lib::add(20, 22) == 42);\n    print(\"PASS: main_test\");\n}\n";
        let s_bld: const u8[:] = "import std, os, proc;\n\nfn main() {\n    let av = args();\n    let task: const u8[:] = if av.len >= 2 { av[1] } else { \"test\" };\n    var gbin: u8[>..] = [];\n    resolve_goose_bin(gbin);\n    if task == \"test\" {\n        let r = proc::run([gbin[..], \"test\", \"test/main_test.goose\"]);\n        write_stdout(r.out[..]); write_stderr(r.err[..]);\n        if r.code != 0 { exit(r.code); }\n        return;\n    }\n    if task == \"run\" {\n        let r = proc::run([gbin[..], \"run\", \"main.goose\"]);\n        write_stdout(r.out[..]); write_stderr(r.err[..]);\n        if r.code != 0 { exit(r.code); }\n        return;\n    }\n    eprint(\"usage: goose do <test|run>\");\n    exit(2);\n}\n";

        let w0, ok0 = write_if_new(p_lib[..],  s_lib,     force);
        let w1, ok1 = write_if_new(p_main[..], s_main[..], force);
        let w2, ok2 = write_if_new(p_test[..], s_test,    force);
        let w3, ok3 = write_if_new(p_bld[..],  s_bld,     force);
        if !ok0 || !ok1 || !ok2 || !ok3 { eprint("goose init: failed writing scaffold files"); exit(1); }
        if w0 { created += 1; } if w1 { created += 1; } if w2 { created += 1; } if w3 { created += 1; }
    } else {
        if ide[..] != "antigravity" && ide[..] != "claude" {
            eprint("goose init: unknown --ide `", ide[..], "` (expected antigravity|claude)");
            exit(2);
        }
        let ac, ok_a = init_agentic_scaffold(dir[..], ide[..], with_skills, global_skills, force);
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
