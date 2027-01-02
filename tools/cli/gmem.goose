// Stage 49C + Step 52-0 (`CP-210a`): Unified 9-Verb Agent Memory, Verified SDLC Ledger & Search CLI / MCP / UDS
//
// 9-Verb Singular DX (~340-tok LLM schema):
//   gmem wake   [--dir <root>] [--query <q>] [--budget <tok>] [--role=researcher|implementor|verifier] [--next] [--tenant <id>] [--format=text|json]
//   gmem find   <query> [--dir <root>] [--top <k>] [--mode=all|files|grep|mem] [--format=text|json]
//   gmem zoom   <node_id> [--level=0|1|2|3] [--dir <root>] [--tenant <id>]
//   gmem note   <title> <summary> [--raw <t>] [--tier=draft|user|untrusted] [--essential] [--supersedes <id>] [--ast-file <f>] [--dir <root>] [--tenant <id>]
//   gmem link   <src_id> <dst_id> [--kind=call|field|import|rel] [--dir <root>]
//   gmem nap    [--mode=fast] [--keep-head <n>] [--keep-tail <n>] [--dir <root>]
//   gmem sync   <fork|merge|conflicts|export|import> [arg] [--dir <root>]
//   gmem verify [--dir <root>] [--file <f.goose>] [--format=text|json]
//   gmem sdlc   <status|add|claim|submit|verify|merge|friction|resolve|flush|conflicts|charter|fold|plan> [...]
// Plus setup & zero-spawn servers:
//   gmem init   [--dir <root>]
//   gmem serve  --mcp [--dir <root>]
//   gmem serve  --uds <sock> [--dir <root>] [--max-reqs <N>]
//   gmem ping   --uds <sock>
import std, os, fs, proc, json, blake3, binary, cas, gfork_pack.pac, secret;
import gfork_search.code_features;
import gfork_mem;
import sidecar;
import tcp;

// `53A-ZEDC-HARDEN` #5: version-pinned offline embedded agent guide (`gmem help --agent`)!
#import_file "../../docs/agents.md" as EMBED_AGENTS_MD;

// Portable store key derived from `.gfork/store.v1` `"store_id"` (identical across Win11/WSL2/Hetzner/worktrees!).
fn derive_store_key(root_dir: const u8[:]) -> u8[32] {
    return gfork_mem::derive_portable_store_key(root_dir);
}

fn now_ms_u64() -> u64 {
    return gfork_mem::sdlc_now_ms();
}

fn mem_bundle_path(root_dir: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) { return false; }
    fs::join(out, sroot[..], ".gfork/mem/store.gfmem");
    return true;
}

fn mem_edges_path(root_dir: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) { return false; }
    fs::join(out, sroot[..], ".gfork/mem/edges.jsonl");
    return true;
}

fn load_store(root_dir: const u8[:], st: gfork_mem::MemStore&) -> bool {
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) { return false; }
    gfork_mem::mem_store_init(st, sroot[..]);
    var p: u8[>..] = [];
    if !mem_bundle_path(sroot[..], p) { return false; }
    if !file_exists(p[..]) { return true; }
    var raw: u8[>..] = [];
    if !read_file(p[..], raw) || raw.len == 0 { return false; }
    let key = derive_store_key(sroot[..]);
    let _, ok = gfork_mem::gfmem_import(raw[..], key, st, now_ms_u64());
    return ok;
}

fn save_store(root_dir: const u8[:], st: const gfork_mem::MemStore&) -> bool {
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var sid: u8[>..] = [];
    if !gfork_mem::ensure_store_v1(sroot[..], sid) { return false; }
    var mem_dir: u8[>..] = [];
    fs::join(mem_dir, sroot[..], ".gfork/mem");
    let _ = fs::make_dirs(mem_dir[..]);
    var p: u8[>..] = [];
    if !mem_bundle_path(sroot[..], p) { return false; }
    var raw: u8[>..] = [];
    let key = derive_store_key(sroot[..]);
    if !gfork_mem::gfmem_export(st, key, raw) { return false; }
    return write_file_atomic(p[..], raw[..]);
}

pure fn is_safe_branch_name(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 64 { return false; }
    if s == "." || s == ".." { return false; }
    for i in 0..s.len {
        let c = s[i];
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if !ok { return false; }
        if c == '.' && i + 1 < s.len && s[i + 1] == '.' { return false; }
    }
    return true;
}

// Strict `[A-Za-z0-9_-]` sanitizer (`<= 64 B`, fallback `"default"`) preventing path traversal in hook state files!
fn sanitize_hook_cid(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    let lim = min(raw.len, 64);
    for i in 0..lim {
        let c = raw[i];
        if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' {
            out.push(c);
        }
    }
    if out.len == 0 { out.append("default"); }
}

// Case-insensitive word-boundary prefix match (`"/compact"`, `"/btw"`, `"btw"`, `"research"`).
pure fn has_cmd_prefix_ci(s: const u8[:], kw: const u8[:]) -> bool {
    if s.len < kw.len { return false; }
    if !eq_ignore_ascii_case(s[..kw.len], kw) { return false; }
    if s.len == kw.len { return true; }
    let nx = s[kw.len];
    return nx == ' ' || nx == '\t' || nx == '\r' || nx == '\n' || nx == ':';
}

// `53C-AGENT-GUARD-HYGIENE`: Deterministic PreToolUse helpers & CMU compaction-thrash digest helpers.
pure fn is_hook_write_tool(nm: const u8[:]) -> bool {
    return eq_ignore_ascii_case(nm, "write_file") || eq_ignore_ascii_case(nm, "edit_file") ||
           eq_ignore_ascii_case(nm, "replace_file_content") || eq_ignore_ascii_case(nm, "multi_replace_file_content") ||
           eq_ignore_ascii_case(nm, "write_to_file") || eq_ignore_ascii_case(nm, "write") ||
           eq_ignore_ascii_case(nm, "edit") || eq_ignore_ascii_case(nm, "multiedit") ||
           eq_ignore_ascii_case(nm, "notebookedit") || eq_ignore_ascii_case(nm, "create_file") ||
           eq_ignore_ascii_case(nm, "apply_patch") || eq_ignore_ascii_case(nm, "str_replace_editor") ||
           eq_ignore_ascii_case(nm, "delete_file") || eq_ignore_ascii_case(nm, "remove_file") ||
           eq_ignore_ascii_case(nm, "rename_file") || eq_ignore_ascii_case(nm, "move_file");
}

// Strips Win32 NTFS ADS `:stream` (preserving 2-char drive roots `C:`) and trailing `.`/` ` on a path segment.
pure fn normalize_hook_segment(seg: const u8[:]) -> const u8[:] {
    var e = seg.len;
    if !(e == 2 && seg[1] == ':') {
        let colon = find_byte(seg, ':');
        if colon >= 0 { e = colon; }
    }
    while e > 0 && (seg[e - 1] == '.' || seg[e - 1] == ' ') { e -= 1; }
    return seg[..e];
}

// Single-pass O(N) zero-syscall / zero-dir-walk forbidden-path guard covering:
//   - Win32/NT/macOS device & magic roots (`\\?\`, `\\.\`, `//?/`, `//./`, `\??\`, `/??/`, `///?/`, `/.vol/`, `/System/Volumes/Data`)
//   - Sensitive user credential dirs & rc files (`.ssh`, `.gnupg`, `.kube`, `.docker`, `.bashrc`, `.zshrc`,
//     `.bash_profile`, `.zprofile`, `.gitconfig`, `.netrc`, `.npmrc`, `.pypirc`, `.aws/{credentials,config}`,
//     `/etc/{shadow,sudoers,master.passwd}`), resilient to Win32 trailing `.`/` ` and NTFS `:$DATA` ADS!
pure fn is_forbidden_hook_path(p: const u8[:]) -> bool {
    if secret::is_forbidden_secret_filename(p) { return true; }
    // Device / NT object-manager namespace prefixes: `\\?\`, `\\.\`, `//?/`, `//./`, `\??\`, `/??/`, `\\??\`, `//??/`, `///+/?.`.
    if p.len >= 4 && (p[0] == '\\' || p[0] == '/') {
        var sl: i64 = 0;
        while sl < p.len && (p[sl] == '\\' || p[sl] == '/') { sl += 1; }
        if sl >= 1 && sl + 2 < p.len && p[sl] == '?' && p[sl + 1] == '?' &&
           (p[sl + 2] == '\\' || p[sl + 2] == '/') {
            return true;
        }
        if sl >= 2 && sl + 1 < p.len && (p[sl] == '?' || p[sl] == '.') &&
           (p[sl + 1] == '\\' || p[sl + 1] == '/') {
            return true;
        }
    }
    // 1-register FSM over normalized segments: 0=other, 1=.aws, 2=etc, 3=system, 4=system/volumes.
    var prev_kind: i64 = 0;
    var i:         i64 = 0;
    // Strip leading ASCII drive prefix once so drive-relative paths (`C:.ssh\config`, `C:.env`) tokenize cleanly!
    if p.len >= 2 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' {
        i = 2;
    }
    while i < p.len {
        while i < p.len && (p[i] == '/' || p[i] == '\\') { i += 1; }
        let s = i;
        while i < p.len && p[i] != '/' && p[i] != '\\' { i += 1; }
        if i <= s { continue; }
        let seg = normalize_hook_segment(p[s..i]);
        if seg.len == 0 { continue; }
        if secret::is_forbidden_secret_filename(seg) { return true; }
        if eq_ignore_ascii_case(seg, ".vol") || eq_ignore_ascii_case(seg, ".ssh") ||
           eq_ignore_ascii_case(seg, ".gnupg") || eq_ignore_ascii_case(seg, ".kube") ||
           eq_ignore_ascii_case(seg, ".docker") || eq_ignore_ascii_case(seg, ".bashrc") ||
           eq_ignore_ascii_case(seg, ".zshrc") || eq_ignore_ascii_case(seg, ".bash_profile") ||
           eq_ignore_ascii_case(seg, ".zprofile") || eq_ignore_ascii_case(seg, ".gitconfig") ||
           eq_ignore_ascii_case(seg, ".netrc") || eq_ignore_ascii_case(seg, ".npmrc") ||
           eq_ignore_ascii_case(seg, ".pypirc") {
            return true;
        }
        if prev_kind == 1 && (eq_ignore_ascii_case(seg, "credentials") || eq_ignore_ascii_case(seg, "config")) {
            return true;
        }
        if prev_kind == 2 && (eq_ignore_ascii_case(seg, "shadow") || eq_ignore_ascii_case(seg, "sudoers") ||
                              eq_ignore_ascii_case(seg, "master.passwd")) {
            return true;
        }
        if prev_kind == 4 && eq_ignore_ascii_case(seg, "data") { return true; }
        prev_kind = if eq_ignore_ascii_case(seg, ".aws") { 1 }
                    else if eq_ignore_ascii_case(seg, "etc") { 2 }
                    else if eq_ignore_ascii_case(seg, "system") { 3 }
                    else if prev_kind == 3 && eq_ignore_ascii_case(seg, "volumes") { 4 }
                    else { 0 };
    }
    return false;
}

// Tokenizes a single unquoted shell command segment into up to 32 unquoted word spans and checks
// destructive verbs/flags (`rm -rf`, `git reset --hard`, `git clean -fd/-fx`, `del/rmdir/rd /s /q`,
// `Remove-Item/ri -Recurse -Force`). Zero false positives on `git commit -m "rm -rf"` or `ggrep "rm -rf"`.
pure fn is_destructive_shell_segment(seg: const u8[:]) -> bool {
    var ts: i64[32] = [0; 32];
    var te: i64[32] = [0; 32];
    var tq: u8[32]  = [0; 32];
    var nt: i64     = 0;
    var i:  i64     = 0;
    while i < seg.len && nt < 32 {
        while i < seg.len && (seg[i] == ' ' || seg[i] == '\t' || seg[i] == '\r') { i += 1; }
        if i >= seg.len { break; }
        let s0 = i;
        var quoted: u8 = 0;
        if seg[i] == '"' || seg[i] == '\'' {
            let q = seg[i];
            quoted = 1;
            i += 1;
            let qs = i;
            while i < seg.len && seg[i] != q {
                if seg[i] == '\\' && q == '"' && i + 1 < seg.len { i += 2; continue; }
                i += 1;
            }
            ts[nt] = qs; te[nt] = i; tq[nt] = quoted; nt += 1;
            if i < seg.len { i += 1; }
        } else {
            while i < seg.len && seg[i] != ' ' && seg[i] != '\t' && seg[i] != '\r' { i += 1; }
            ts[nt] = s0; te[nt] = i; tq[nt] = 0; nt += 1;
        }
    }
    if nt == 0 { return false; }
    // Skip leading env assignments (`FOO=1`) or `sudo`/`env`/`command`/`&`.
    var vi: i64 = 0;
    while vi < nt {
        let w = seg[ts[vi]..te[vi]];
        if eq_ignore_ascii_case(w, "sudo") || eq_ignore_ascii_case(w, "env") ||
           eq_ignore_ascii_case(w, "command") || w == "&" || find_byte(w, '=') > 0 {
            vi += 1;
        } else { break; }
    }
    if vi >= nt { return false; }
    let verb_raw = seg[ts[vi]..te[vi]];
    // Strip path prefix (`/bin/rm` -> `rm`).
    var vstart: i64 = 0;
    for k in 0..verb_raw.len {
        if verb_raw[k] == '/' || verb_raw[k] == '\\' { vstart = k + 1; }
    }
    let verb = verb_raw[vstart..];

    if eq_ignore_ascii_case(verb, "rm") {
        var has_r = false;
        var has_f = false;
        for k in (vi + 1)..nt {
            if tq[k] != 0 { continue; }
            let a = seg[ts[k]..te[k]];
            if a == "--" { break; }
            if eq_ignore_ascii_case(a, "--recursive") || eq_ignore_ascii_case(a, "-recurse") { has_r = true; }
            else if eq_ignore_ascii_case(a, "--force") || eq_ignore_ascii_case(a, "-force") || eq_ignore_ascii_case(a, "-fo") { has_f = true; }
            else if a.len >= 2 && a[0] == '-' && a[1] != '-' {
                for j in 1..a.len {
                    let c = a[j];
                    if c == 'r' || c == 'R' { has_r = true; }
                    if c == 'f' { has_f = true; }
                }
            }
        }
        return has_r && has_f;
    }
    if eq_ignore_ascii_case(verb, "git") || eq_ignore_ascii_case(verb, "git.exe") {
        // Skip global git flags (`-C <dir>`, `-c k=v`, `--git-dir=...`, `--no-pager`, etc.)
        var si = vi + 1;
        while si < nt {
            let a = seg[ts[si]..te[si]];
            if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" { si += 2; continue; }
            if a.len > 0 && a[0] == '-' { si += 1; continue; }
            break;
        }
        if si >= nt { return false; }
        let sub = seg[ts[si]..te[si]];
        if eq_ignore_ascii_case(sub, "reset") {
            for k in (si + 1)..nt {
                if tq[k] == 0 && eq_ignore_ascii_case(seg[ts[k]..te[k]], "--hard") { return true; }
            }
        } else if eq_ignore_ascii_case(sub, "clean") {
            var has_f = false;
            var has_dx = false;
            for k in (si + 1)..nt {
                if tq[k] != 0 { continue; }
                let a = seg[ts[k]..te[k]];
                if eq_ignore_ascii_case(a, "--force") { has_f = true; }
                else if a.len >= 2 && a[0] == '-' && a[1] != '-' {
                    for j in 1..a.len {
                        let c = a[j];
                        if c == 'f' { has_f = true; }
                        if c == 'd' || c == 'x' || c == 'X' { has_dx = true; }
                    }
                }
            }
            return has_f && has_dx;
        }
        return false;
    }
    if eq_ignore_ascii_case(verb, "del") || eq_ignore_ascii_case(verb, "erase") ||
       eq_ignore_ascii_case(verb, "rmdir") || eq_ignore_ascii_case(verb, "rd") {
        var has_s = false;
        var has_q = false;
        for k in (vi + 1)..nt {
            if tq[k] != 0 { continue; }
            let a = seg[ts[k]..te[k]];
            if eq_ignore_ascii_case(a, "/s") { has_s = true; }
            else if eq_ignore_ascii_case(a, "/q") { has_q = true; }
        }
        if has_s && has_q { return true; }
    }
    if eq_ignore_ascii_case(verb, "remove-item") || eq_ignore_ascii_case(verb, "ri") ||
       eq_ignore_ascii_case(verb, "del") || eq_ignore_ascii_case(verb, "erase") ||
       eq_ignore_ascii_case(verb, "rd") || eq_ignore_ascii_case(verb, "rmdir") {
        var has_r = false;
        var has_f = false;
        for k in (vi + 1)..nt {
            if tq[k] != 0 { continue; }
            let a = seg[ts[k]..te[k]];
            if eq_ignore_ascii_case(a, "-recurse") || eq_ignore_ascii_case(a, "-r") { has_r = true; }
            else if eq_ignore_ascii_case(a, "-force") || eq_ignore_ascii_case(a, "-fo") { has_f = true; }
        }
        return has_r && has_f;
    }
    return false;
}

pure fn is_destructive_shell_cmd(cmd: const u8[:]) -> bool {
    if cmd.len < 4 { return false; }
    var in_sq = false;
    var in_dq = false;
    var seg_s: i64 = 0;
    var i:     i64 = 0;
    while i <= cmd.len {
        var is_sep = i == cmd.len;
        if i < cmd.len {
            let c = cmd[i];
            if in_sq {
                if c == '\'' { in_sq = false; }
            } else if in_dq {
                if c == '\\' && i + 1 < cmd.len { i += 2; continue; }
                if c == '"' { in_dq = false; }
            } else {
                if c == '\'' { in_sq = true; }
                else if c == '"' { in_dq = true; }
                else if c == ';' || c == '|' || c == '&' || c == '\n' { is_sep = true; }
            }
        }
        if is_sep {
            if i > seg_s && is_destructive_shell_segment(cmd[seg_s..i]) { return true; }
            seg_s = i + 1;
        }
        i += 1;
    }
    return false;
}

// Canonicalizes `\` -> `/`, collapses `//`, resolves `.` and `..` segments cleanly (preserving drive/leading `/`).
fn canonicalize_slash_path(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    if raw.len == 0 { return; }
    var norm: u8[>..] = [];
    for b in raw { norm.push(if b == '\\' { '/' } else { b }); }
    var prefix_len: i64 = 0;
    var is_abs = false;
    if norm.len >= 2 && norm[1] == ':' && ((norm[0] >= 'A' && norm[0] <= 'Z') || (norm[0] >= 'a' && norm[0] <= 'z')) {
        out.push(norm[0]);
        out.push(':');
        prefix_len = 2;
        if norm.len >= 3 && norm[2] == '/' {
            out.push('/');
            prefix_len = 3;
            is_abs = true;
        }
    } else if norm[0] == '/' {
        out.push('/');
        prefix_len = 1;
        is_abs = true;
    }
    var seg_s: i64[>..] = [];
    var seg_e: i64[>..] = [];
    var pos = prefix_len;
    while pos < norm.len {
        while pos < norm.len && norm[pos] == '/' { pos += 1; }
        if pos >= norm.len { break; }
        let s = pos;
        while pos < norm.len && norm[pos] != '/' { pos += 1; }
        let seg = norm[s..pos];
        if seg == "." { continue; }
        if seg == ".." {
            if seg_s.len > 0 {
                let last_seg = norm[seg_s[seg_s.len - 1]..seg_e[seg_e.len - 1]];
                if last_seg != ".." {
                    let _ = seg_s.pop();
                    let _ = seg_e.pop();
                    continue;
                }
            }
            if is_abs { continue; }
        }
        seg_s.push(s);
        seg_e.push(pos);
    }
    for k in 0..seg_s.len {
        if k > 0 { out.push('/'); }
        out.append(norm[seg_s[k]..seg_e[k]]);
    }
}

fn normalize_hook_rel_path(repo_r: const u8[:], raw_p: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if raw_p.len == 0 { return false; }
    var r_abs_raw: u8[>..] = [];
    if !fs::abs(r_abs_raw, repo_r) { r_abs_raw.append(repo_r); }
    var r_can: u8[>..] = [];
    canonicalize_slash_path(r_abs_raw[..], r_can);
    while r_can.len > 1 && r_can[r_can.len - 1] == '/' { let _ = r_can.pop(); }
    var p_joined: u8[>..] = [];
    if fs::is_abs_path(raw_p) {
        p_joined.append(raw_p);
    } else {
        fs::join(p_joined, r_can[..], raw_p);
    }
    var p_can: u8[>..] = [];
    canonicalize_slash_path(p_joined[..], p_can);
    if p_can.len > r_can.len && eq_ignore_ascii_case(p_can[..r_can.len], r_can[..]) && p_can[r_can.len] == '/' {
        out.append(p_can[r_can.len + 1..]);
    } else if eq_ignore_ascii_case(p_can[..], r_can[..]) {
        return false;
    } else {
        out.append(p_can[..]);
    }
    return out.len > 0;
}

// Cross-worktree-safe path normalizer for `PreToolUse`: strips `repo_r`, shared `sroot` (main repo),
// OR any sibling linked worktree belonging to the same `sroot`, preventing absolute-path lock bypasses!
fn normalize_hook_path_any_wt(repo_r: const u8[:], sroot: const u8[:], raw_p: const u8[:],
                              out: u8[>..]&) -> bool {
    if !normalize_hook_rel_path(repo_r, raw_p, out) { return false; }
    if !fs::is_abs_path(out[..]) { return true; }
    // Use already-resolved canonical absolute `abs_p` (NOT `raw_p`!) so relative `../` escapes
    // from `repo_r` into `sroot` or a sibling worktree cannot re-climb above the repo root!
    var abs_p: u8[>..] = [];
    abs_p.append(out[..]);
    var tmp: u8[>..] = [];
    if sroot.len > 0 && normalize_hook_rel_path(sroot, abs_p[..], tmp) && !fs::is_abs_path(tmp[..]) {
        out.clear(); out.append(tmp[..]);
        return true;
    }
    if sroot.len == 0 { return true; }
    var sr_abs: u8[>..] = [];
    if !fs::abs(sr_abs, sroot) { sr_abs.append(sroot); }
    var sr_can: u8[>..] = [];
    canonicalize_slash_path(sr_abs[..], sr_can);
    while sr_can.len > 1 && sr_can[sr_can.len - 1] == '/' { let _ = sr_can.pop(); }
    var sr_sid: u8[>..] = [];
    let has_sr_sid = gfork_mem::read_store_id(sroot, sr_sid) && sr_sid.len > 0;
    var cur: u8[>..] = [];
    cur.append(fs::dir(abs_p[..]));
    var probe_sr:  u8[>..] = [];
    var probe_abs: u8[>..] = [];
    var probe_can: u8[>..] = [];
    var probe_sid: u8[>..] = [];
    for _ in 0..16 {
        if cur.len == 0 { break; }
        var dg: u8[>..] = [];
        fs::join(dg, cur[..], ".git");
        if file_exists(dg[..]) || is_dir(dg[..]) {
            if gfork_mem::sdlc_resolve_state_root(cur[..], probe_sr) {
                probe_abs.clear();
                if !fs::abs(probe_abs, probe_sr[..]) { probe_abs.append(probe_sr[..]); }
                canonicalize_slash_path(probe_abs[..], probe_can);
                while probe_can.len > 1 && probe_can[probe_can.len - 1] == '/' { let _ = probe_can.pop(); }
                var same_repo = eq_ignore_ascii_case(probe_can[..], sr_can[..]);
                if !same_repo && has_sr_sid {
                    probe_sid.clear();
                    if gfork_mem::read_store_id(probe_sr[..], probe_sid) && probe_sid[..] == sr_sid[..] {
                        same_repo = true;
                    }
                }
                if same_repo {
                    tmp.clear();
                    if normalize_hook_rel_path(cur[..], abs_p[..], tmp) && !fs::is_abs_path(tmp[..]) {
                        out.clear(); out.append(tmp[..]);
                        return true;
                    }
                }
            }
            break;
        }
        let parent = fs::dir(cur[..]);
        if parent.len == 0 || parent == cur[..] { break; }
        var next_c: u8[>..] = []; next_c.append(parent);
        cur.clear(); cur.append(next_c[..]);
    }
    return true;
}

// Unified `.gmem_wake_<cid>.json` state (`mmr` reserved for CMU compaction-thrash; `delta_mmr` for `PreInvocation`!).
root struct HookWakeState {
    ckpt:      i64     = -1,
    rev:       i64     = -1,
    tp_off:    i64     = -1,
    thrash:    i64     = 0,
    mmr:       u8[>..] = [],
    delta_mmr: u8[>..] = [],
    gdiff:     u8[>..] = [],
}

fn hook_wake_paths(h_art: const u8[:], sroot: const u8[:], h_cid: const u8[:],
                   sc_dir: u8[>..]&, st_p: u8[>..]&) -> bool {
    sc_dir.clear(); st_p.clear();
    if h_art.len > 0 {
        fs::join(sc_dir, h_art, "scratch");
    } else if sroot.len > 0 {
        var gf_dir: u8[>..] = [];
        fs::join(gf_dir, sroot, ".gfork");
        if is_dir(gf_dir[..]) { fs::join(sc_dir, gf_dir[..], "scratch"); }
    }
    if sc_dir.len == 0 { return false; }
    var safe_cid: u8[>..] = [];
    sanitize_hook_cid(h_cid, safe_cid);
    var fname: u8[>..] = [];
    format(fname, ".gmem_wake_", safe_cid[..], ".json");
    fs::join(st_p, sc_dir[..], fname[..]);
    return true;
}

fn hook_wake_load(st_p: const u8[:], ws: HookWakeState&) -> bool {
    ws.ckpt = -1; ws.rev = -1; ws.tp_off = -1; ws.thrash = 0;
    ws.mmr.clear(); ws.delta_mmr.clear(); ws.gdiff.clear();
    var raw: u8[>..] = [];
    if st_p.len == 0 || !file_exists(st_p) || !read_file(st_p, raw) { return false; }
    var sr = json::reader(trim(raw[..]));
    var tmp: u8[>..] = [];
    json::each_member(sr) { sk =>
        let spk = json::peek(sr);
        if sk == "ckpt" && (spk == '-' || (spk >= '0' && spk <= '9')) { ws.ckpt = json::read_int(sr); }
        else if sk == "rev" && (spk == '-' || (spk >= '0' && spk <= '9')) { ws.rev = json::read_int(sr); }
        else if sk == "tp_off" && (spk == '-' || (spk >= '0' && spk <= '9')) { ws.tp_off = json::read_int(sr); }
        else if sk == "thrash" && (spk == '-' || (spk >= '0' && spk <= '9')) { ws.thrash = json::read_int(sr); }
        else if sk == "mmr" && spk == '"' { tmp.clear(); ws.mmr.clear(); ws.mmr.append(json::read_string(sr, tmp)); }
        else if sk == "delta_mmr" && spk == '"' { tmp.clear(); ws.delta_mmr.clear(); ws.delta_mmr.append(json::read_string(sr, tmp)); }
        else if sk == "gdiff" && spk == '"' { tmp.clear(); ws.gdiff.clear(); ws.gdiff.append(json::read_string(sr, tmp)); }
        else { json::skip(sr); }
    };
    return json::finish(sr);
}

fn hook_wake_save(sc_dir: const u8[:], st_p: const u8[:], ws: const HookWakeState&) {
    if sc_dir.len == 0 || st_p.len == 0 { return; }
    let _ = fs::make_dirs(sc_dir);
    var nw: u8[>..] = [];
    format(nw, "{\"ckpt\":", ws.ckpt, ",\"rev\":", ws.rev, ",\"tp_off\":", ws.tp_off,
           ",\"thrash\":", ws.thrash, ",\"mmr\":");
    json::format_string(nw, ws.mmr[..]);
    nw.append(",\"delta_mmr\":");
    json::format_string(nw, if ws.delta_mmr.len > 0 { ws.delta_mmr[..] } else { ws.mmr[..] });
    nw.append(",\"gdiff\":");
    json::format_string(nw, ws.gdiff[..]);
    nw.append("}\n");
    let _ = write_file_atomic(st_p, nw[..]);
}

fn cone_matches_path(cone_csv: const u8[:], rel_p: const u8[:]) -> bool {
    if cone_csv.len == 0 || rel_p.len == 0 { return false; }
    var seg_can: u8[>..] = [];
    var pos:     i64     = 0;
    while pos <= cone_csv.len {
        var end = pos;
        while end < cone_csv.len && cone_csv[end] != ',' { end += 1; }
        let seg_raw = trim(cone_csv[pos..end]);
        pos = end + 1;
        if seg_raw.len == 0 { continue; }
        canonicalize_slash_path(seg_raw, seg_can);
        while seg_can.len > 1 && seg_can[seg_can.len - 1] == '/' { let _ = seg_can.pop(); }
        if seg_can.len == 0 { continue; }
        if eq_ignore_ascii_case(rel_p, seg_can[..]) { return true; }
        if rel_p.len > seg_can.len && eq_ignore_ascii_case(rel_p[..seg_can.len], seg_can[..]) && rel_p[seg_can.len] == '/' {
            return true;
        }
    }
    return false;
}

fn hex16_of_bytes(b: const u8[:], out_hex: u8[>..]&) {
    out_hex.clear();
    let digs: const u8[:] = "0123456789abcdef";
    let n = min(b.len, 8);
    for i in 0..n {
        let v = b[i] as i64;
        out_hex.push(digs[(v >> 4) & 15]);
        out_hex.push(digs[v & 15]);
    }
}

fn compute_git_diff_hex16(repo_r: const u8[:], out_hex: u8[>..]&) {
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "gmem.hook.gdiff.v2");
    var oid: u8[>..] = [];
    if read_git_head_oid(repo_r, oid) { blake3::update(h, oid[..]); }
    blake3::update(h, "|");
    var dirty: u8[>..] = [];
    if fs::git_dirty_paths(repo_r, dirty, true) {
        blake3::update(h, dirty[..]);
        // Also fold `(size, mtime_ns)` of each dirty file so in-place edits to an already-dirty file
        // register as real progress and never falsely trigger `COMPACTION_THRASH_HALT`!
        var pos: i64     = 0;
        var fp:  u8[>..] = [];
        var sb:  u8[16]  = [0; 16];
        while pos < dirty.len {
            let z = find_byte(dirty[pos..], 0);
            let end = if z < 0 { dirty.len } else { pos + z };
            if end > pos {
                fp.clear();
                fs::join(fp, repo_r, dirty[pos..end]);
                var fsz: i64 = 0; var fmt: i64 = 0; var fk: u8 = 0;
                if stat_raw(fp[..], fsz, fmt, fk) {
                    store_le64(sb[..], 0, fsz as! u64);
                    store_le64(sb[..], 8, fmt as! u64);
                    blake3::update(h, sb[..]);
                }
            }
            pos = if z < 0 { dirty.len } else { end + 1 };
        }
    }
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    hex16_of_bytes(dig[..], out_hex);
}

pure fn jit_is_stopword(t: const u8[:]) -> bool {
    return t.len < 4 ||
           eq_ignore_ascii_case(t, "this") || eq_ignore_ascii_case(t, "that") ||
           eq_ignore_ascii_case(t, "with") || eq_ignore_ascii_case(t, "from") ||
           eq_ignore_ascii_case(t, "have") || eq_ignore_ascii_case(t, "will") ||
           eq_ignore_ascii_case(t, "into") || eq_ignore_ascii_case(t, "only") ||
           eq_ignore_ascii_case(t, "when") || eq_ignore_ascii_case(t, "then") ||
           eq_ignore_ascii_case(t, "else") || eq_ignore_ascii_case(t, "code") ||
           eq_ignore_ascii_case(t, "file") || eq_ignore_ascii_case(t, "files") ||
           eq_ignore_ascii_case(t, "line") || eq_ignore_ascii_case(t, "make") ||
           eq_ignore_ascii_case(t, "rename") || eq_ignore_ascii_case(t, "variable") ||
           eq_ignore_ascii_case(t, "update") || eq_ignore_ascii_case(t, "change") ||
           eq_ignore_ascii_case(t, "please") || eq_ignore_ascii_case(t, "check") ||
           eq_ignore_ascii_case(t, "goose") || eq_ignore_ascii_case(t, "stdlib") ||
           eq_ignore_ascii_case(t, "packages") || eq_ignore_ascii_case(t, "tools") ||
           eq_ignore_ascii_case(t, "test");
}

pure fn wake_ascii_ci_word(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || needle.len > hay.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        if i > 0 && !wake_is_sep(hay[i - 1]) { continue; }
        let e = i + needle.len;
        if e < hay.len && !wake_is_sep(hay[e]) { continue; }
        var eq = true;
        for j in 0..needle.len {
            var a = hay[i + j];
            var b = needle[j];
            if a >= 'A' && a <= 'Z' { a += 32; }
            if b >= 'A' && b <= 'Z' { b += 32; }
            if a != b { eq = false; break; }
        }
        if eq { return true; }
    }
    return false;
}

// Word-boundary, stopword-filtered JIT relevance scorer so unrelated prompts emit strictly 0 tokens!
pure fn jit_rule_score(prompt_s: const u8[:], id_s: const u8[:], cone_s: const u8[:],
                       title_s: const u8[:], sum_s: const u8[:]) -> i64 {
    if prompt_s.len == 0 { return 0; }
    var score: i64 = 0;
    var i:     i64 = 0;
    while i < prompt_s.len {
        while i < prompt_s.len && wake_is_sep(prompt_s[i]) { i += 1; }
        let s = i;
        while i < prompt_s.len && !wake_is_sep(prompt_s[i]) { i += 1; }
        let tok = prompt_s[s..i];
        if jit_is_stopword(tok) { continue; }
        if wake_ascii_ci_word(cone_s, tok) { score += 5; }
        if wake_ascii_ci_word(id_s, tok) { score += 4; }
        if wake_ascii_ci_word(title_s, tok) { score += 3; }
        if wake_ascii_ci_word(sum_s, tok) { score += 2; }
    }
    return score;
}

fn emit_pretool_deny(reason: const u8[:], out_s: u8[>..]&) {
    out_s.clear();
    out_s.append("{\"decision\":\"block\",\"reason\":");
    json::format_string(out_s, reason);
    out_s.append(",\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":");
    json::format_string(out_s, reason);
    out_s.append("}}\n");
}

fn cmd_init(root_dir: const u8[:], as_json: bool) -> i64 {
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) {
        eprint("gmem init: invalid or malformed worktree .git pointer in ", root_dir);
        return 1;
    }
    var gdir: u8[>..] = [];
    fs::join(gdir, sroot[..], ".gfork");
    var mdir: u8[>..] = [];
    fs::join(mdir, gdir[..], "mem");
    var cdir: u8[>..] = [];
    fs::join(cdir, gdir[..], "cas");
    let _ = fs::make_dirs(mdir[..]);
    let _ = fs::make_dirs(cdir[..]);
    var sid: u8[>..] = [];
    let _ = gfork_mem::ensure_store_v1(sroot[..], sid);
    var st = gfork_mem::MemStore { .. };
    gfork_mem::mem_store_init(st, sroot[..]);
    var bp: u8[>..] = [];
    if !mem_bundle_path(sroot[..], bp) { return 1; }
    if !file_exists(bp[..]) {
        if !save_store(sroot[..], st) {
            eprint("gmem init: failed to write ", bp[..]);
            return 1;
        }
    }
    if as_json {
        var o: u8[>..] = [];
        o.append("{\"ok\":true,\"verb\":\"init\",\"root\":");
        json::format_string(o, sroot[..]);
        o.append(",\"store\":\".gfork/mem/store.gfmem\"}\n");
        write_stdout(o[..]);
    } else {
        print("Initialized gmem store at ", sroot[..], "/.gfork/mem/store.gfmem");
        print("  next: gmem wake | gmem find <query> | gmem note <title> <summary> | gmem verify");
    }
    return 0;
}

pure fn wake_is_sep(c: u8) -> bool {
    return c == ' ' || c == ',' || c == '/' || c == '\\' || c == ':' || c == '_' ||
           c == '-' || c == '.' || c == ';' || c == '(' || c == ')' || c == '[' || c == ']';
}

pure fn wake_ascii_ci_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || needle.len > hay.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        var eq = true;
        for j in 0..needle.len {
            var a = hay[i + j];
            var b = needle[j];
            if a >= 'A' && a <= 'Z' { a += 32; }
            if b >= 'A' && b <= 'Z' { b += 32; }
            if a != b { eq = false; break; }
        }
        if eq { return true; }
    }
    return false;
}

// `53C-REGIMES-EPOCH-IMMUNE`: Cone-filtered wake relevance scorer over active ticket cone + query tokens.
pure fn wake_cone_score(filter_s: const u8[:], id_s: const u8[:], cone_s: const u8[:],
                        title_s: const u8[:], sum_s: const u8[:]) -> i64 {
    if filter_s.len == 0 { return 0; }
    var score: i64 = 0;
    var i:     i64 = 0;
    while i < filter_s.len {
        while i < filter_s.len && wake_is_sep(filter_s[i]) { i += 1; }
        let s = i;
        while i < filter_s.len && !wake_is_sep(filter_s[i]) { i += 1; }
        let tok = filter_s[s..i];
        if tok.len < 3 || tok == "goose" || tok == "stdlib" || tok == "packages" || tok == "tools" || tok == "test" {
            continue;
        }
        if wake_ascii_ci_contains(cone_s, tok) { score += 5; }
        if wake_ascii_ci_contains(id_s, tok) { score += 4; }
        if wake_ascii_ci_contains(title_s, tok) { score += 3; }
        if wake_ascii_ci_contains(sum_s, tok) { score += 1; }
    }
    return score;
}

// `53C-REGIMES-EPOCH-IMMUNE`: Selects top-`cap` indices by `(priority_boost + cone_score)` preserving ledger order on ties.
fn wake_select_top(idxs: const i64[:], scores: const i64[:], cap: i64, out: i64[>..]&) {
    out.clear();
    if idxs.len == 0 || cap <= 0 { return; }
    var used: u8[>..] = [];
    used.resize(idxs.len, 0);
    let take = min(cap, idxs.len);
    for _ in 0..take {
        var best_k:  i64 = -1;
        var best_sc: i64 = -1;
        for k in 0..idxs.len {
            if used[k] != 0 { continue; }
            if best_k < 0 || scores[k] > best_sc {
                best_k = k;
                best_sc = scores[k];
            }
        }
        if best_k < 0 { break; }
        used[best_k] = 1;
        out.push(idxs[best_k]);
    }
}

fn cmd_wake(root_dir: const u8[:], query: const u8[:], budget_tok: i64, tenant: u32,
            role: const u8[:], want_next: bool, as_json: bool, out_s: u8[>..]&) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) {
        eprint("gmem wake: corrupt or tampered .gfork/mem/store.gfmem (fail-closed)");
        return 1;
    }
    var sdlc_st = gfork_mem::SdlcState {};
    if !gfork_mem::sdlc_load_state(root_dir, sdlc_st) {
        eprint("gmem wake: corrupt or tampered .gfork/sdlc.jsonl (fail-closed)");
        return 1;
    }
    let has_sdlc = sdlc_st.events_total > 0;
    var charter_txt: u8[>..] = [];
    var charter_tok: i64     = 0;
    var agents_hx:   u8[>..] = [];
    let _ = gfork_mem::sdlc_agents_prose_hash(root_dir, agents_hx);
    if role.len > 0 && has_sdlc {
        charter_tok = gfork_mem::sdlc_format_charter_slice(sdlc_st, role, agents_hx[..], charter_txt);
    }
    let next_i = if has_sdlc && (want_next || role == "implementor") {
        gfork_mem::sdlc_pick_next_contracted(sdlc_st)
    } else { -1 };

    var nids:   u32[>..] = [];
    var scores: f64[>..] = [];
    if query.len > 0 {
        var hits: gfork_mem::MemRecallHit[>..] = [];
        let _ = gfork_mem::mem_lexical_recall(st, tenant, query, gfork_mem::TrustTier.SessionDraft, 16, hits);
        for h in hits { nids.push(h.node_id); scores.push(h.score); }
    } else {
        for i in 0..st.spans.len {
            let sp = st.spans[i];
            if st.chunk_live[i] == 0 || st.chunk_tenants[i] != tenant { continue; }
            if (sp.flags & gfork_mem::MEM_FLAG_STALE_AST) != 0 || sp.valid_to_lsn != 0 { continue; }
            if sp.trust < 1 { continue; } // OWASP ASI06: UntrustedTool NEVER enters wake pack!
            nids.push(sp.node_id);
            let boost: f64 = if (sp.flags & gfork_mem::MEM_FLAG_ESSENTIAL) != 0 { 2.0 } else { 1.0 };
            scores.push(boost + sp.trust * 0.5);
        }
    }
    var wake_radar: u8[>..] = [];
    var radar_tok:  i64     = 0;
    if has_sdlc && (role == "researcher" || role == "implementor" || next_i >= 0) {
        let rt = gfork_mem::sdlc_format_wake_radar(root_dir, sdlc_st, role, next_i, wake_radar);
        if charter_tok + rt <= budget_tok {
            radar_tok = rt;
        } else {
            wake_radar.clear();
        }
    }
    let mem_budget = max(budget_tok - charter_tok - radar_tok, 0);
    var packed: gfork_mem::ZoomPick[>..] = [];
    var evicted_pac = pac::Pac {};
    var spill = gfork_mem::PackSpillReport {};
    let used_tok = gfork_mem::pack_zoom_budget_checked(st, tenant, nids[..], scores[..], mem_budget,
                                                       gfork_mem::TrustTier.SessionDraft, packed, evicted_pac, spill);
    // `53A-SPILL-GUARD` + `53C-REGIMES-EPOCH-IMMUNE` + `54A-0-META-SIGNAL`:
    // Cone-ranked relevance selection for kills/lessons (exact `sdlc_cones_overlap` +50 bonus + recency tiebreak!).
    var filter_s:     u8[>..] = [];
    var target_cones: u8[>..] = [];
    if query.len > 0 { filter_s.append(query); filter_s.push(' '); }
    if next_i >= 0 {
        let ne = sdlc_st.entities[next_i];
        let ncone = gfork_mem::sdlc_str(sdlc_st, ne.cone);
        if ncone.len > 0 { target_cones.append(ncone); }
        filter_s.append(gfork_mem::sdlc_str(sdlc_st, ne.id)); filter_s.push(' ');
        filter_s.append(ncone); filter_s.push(' ');
        filter_s.append(gfork_mem::sdlc_str(sdlc_st, ne.title)); filter_s.push(' ');
        filter_s.append(gfork_mem::sdlc_str(sdlc_st, ne.summary)); filter_s.push(' ');
    }
    if has_sdlc {
        for ei in 0..sdlc_st.entities.len {
            let e = sdlc_st.entities[ei];
            if gfork_mem::sdlc_str(sdlc_st, e.kind) != "REQ" { continue; }
            let es = gfork_mem::sdlc_str(sdlc_st, e.status);
            if es == "CLAIMED" || (role == "researcher" && query.len == 0 && es == "CONTRACTED" && target_cones.len < 512) {
                let ec = gfork_mem::sdlc_str(sdlc_st, e.cone);
                if ec.len > 0 {
                    if target_cones.len > 0 { target_cones.push(','); }
                    target_cones.append(ec);
                }
                filter_s.append(gfork_mem::sdlc_str(sdlc_st, e.id)); filter_s.push(' ');
                filter_s.append(ec); filter_s.push(' ');
                filter_s.append(gfork_mem::sdlc_str(sdlc_st, e.title)); filter_s.push(' ');
            }
        }
    }
    var kill_idxs:     i64[>..] = [];
    var kill_scores:   i64[>..] = [];
    var lesson_idxs:   i64[>..] = [];
    var lesson_scores: i64[>..] = [];
    if has_sdlc && role.len > 0 {
        for ei in 0..sdlc_st.entities.len {
            let e = sdlc_st.entities[ei];
            let ek = gfork_mem::sdlc_str(sdlc_st, e.kind);
            let es = gfork_mem::sdlc_str(sdlc_st, e.status);
            let econe = gfork_mem::sdlc_str(sdlc_st, e.cone);
            if ek == "KILL" || es == "KILLED" || es == "DROPPED" {
                var cs = wake_cone_score(filter_s[..], gfork_mem::sdlc_str(sdlc_st, e.id),
                                         econe,
                                         gfork_mem::sdlc_str(sdlc_st, e.title),
                                         gfork_mem::sdlc_str(sdlc_st, e.summary));
                if target_cones.len > 0 && econe.len > 0 && gfork_mem::sdlc_cones_overlap(target_cones[..], econe) {
                    cs += 50;
                }
                let drop_boost: i64 = if role == "researcher" && es == "DROPPED" { 100000000 } else { 0 };
                kill_idxs.push(ei);
                kill_scores.push(drop_boost + cs * 100000 + ei);
            }
            if ek == "LESSON" {
                var cs = wake_cone_score(filter_s[..], gfork_mem::sdlc_str(sdlc_st, e.id),
                                         econe,
                                         gfork_mem::sdlc_str(sdlc_st, e.title),
                                         gfork_mem::sdlc_str(sdlc_st, e.summary));
                if target_cones.len > 0 && econe.len > 0 && gfork_mem::sdlc_cones_overlap(target_cones[..], econe) {
                    cs += 50;
                }
                lesson_idxs.push(ei);
                lesson_scores.push(cs * 100000 + ei);
            }
        }
    }
    // `54A-SPEC-HYGIENE-PULSE`: On `wake --role=researcher`, swap up to 2 stale `[DROPPED]`/`[KILL]` slots
    // for the Top-2 most recent `FRICTION`s (`<= 80` ch each -> `<= 0` net wake tokens, strictly `<= 512` tok!).
    var sel_frics: i64[>..] = [];
    if has_sdlc && role == "researcher" {
        var f_i0: i64 = -1; var f_h0: u64 = 0;
        var f_i1: i64 = -1; var f_h1: u64 = 0;
        for ei in 0..sdlc_st.entities.len {
            let e = sdlc_st.entities[ei];
            if gfork_mem::sdlc_str(sdlc_st, e.kind) != "FRICTION" { continue; }
            let fes = gfork_mem::sdlc_str(sdlc_st, e.status);
            if fes == "MERGED" || fes == "KILLED" || fes == "DROPPED" { continue; }
            let h = e.hlc;
            if f_i0 < 0 || h > f_h0 || (h == f_h0 && ei > f_i0) {
                f_i1 = f_i0; f_h1 = f_h0;
                f_i0 = ei; f_h0 = h;
            } else if f_i1 < 0 || h > f_h1 || (h == f_h1 && ei > f_i1) {
                f_i1 = ei; f_h1 = h;
            }
        }
        if f_i0 >= 0 { sel_frics.push(f_i0); }
        if f_i1 >= 0 { sel_frics.push(f_i1); }
    }
    let total_kills = kill_idxs.len;
    let total_lessons = lesson_idxs.len;
    let base_kill_cap: i64 = if as_json { 8 } else { 6 };
    let kill_cap:      i64 = max(base_kill_cap - sel_frics.len, 0);
    let lesson_cap:    i64 = if as_json { 6 } else { 4 };
    var sel_kills:   i64[>..] = [];
    var sel_lessons: i64[>..] = [];
    wake_select_top(kill_idxs[..], kill_scores[..], kill_cap, sel_kills);
    wake_select_top(lesson_idxs[..], lesson_scores[..], lesson_cap, sel_lessons);
    let trunc_kills: i64 = if (role == "researcher" || role == "implementor" || as_json) && total_kills > kill_cap {
        total_kills - kill_cap
    } else { 0 };
    let trunc_lessons: i64 = if (role == "researcher" || role == "implementor" || as_json) && total_lessons > lesson_cap {
        total_lessons - lesson_cap
    } else { 0 };
    let cap_exceeded = trunc_kills > 0 || trunc_lessons > 0 || spill.evicted_essential > 0 || spill.evicted_total > 0;
    var next_adv: u8[>..] = [];
    if next_i >= 0 {
        let ne = sdlc_st.entities[next_i];
        var cw_adv = gfork_mem::ConsultantWeights {};
        let _ = gfork_mem::sdlc_meta_load_weights(root_dir, cw_adv);
        gfork_mem::sdlc_meta_format_advisory(cw_adv, gfork_mem::sdlc_str(sdlc_st, ne.id),
            gfork_mem::sdlc_str(sdlc_st, ne.cone), ne.rework, sdlc_st.open_c0_friction, next_adv);
    }
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"wake\",\"capacity_state\":\"",
               if cap_exceeded { "CAPACITY_EXCEEDED" } else { "WITHIN_CAPACITY" },
               "\",\"truncated_kills\":", trunc_kills, ",\"truncated_lessons\":", trunc_lessons,
               ",\"evicted_essential\":", spill.evicted_essential, ",\"evicted_total\":", spill.evicted_total,
               ",\"spill_bloom_saturated\":", if spill.spill_bloom.saturated { "true" } else { "false" },
               ",\"nodes\":", packed.len,
               ",\"used_tok\":", used_tok + charter_tok + radar_tok, ",\"budget_tok\":", budget_tok,
               ",\"charter_tok\":", charter_tok);
        if wake_radar.len > 0 {
            out_s.append(",\"radar\":"); json::format_string(out_s, wake_radar[..]);
        }
        if role.len > 0 {
            out_s.append(",\"role\":"); json::format_string(out_s, role);
        }
        if charter_txt.len > 0 {
            out_s.append(",\"charter\":"); json::format_string(out_s, charter_txt[..]);
            format(out_s, ",\"charter_rev\":", sdlc_st.active_charter.rev);
        }
        if agents_hx.len > 0 {
            out_s.append(",\"agents_hash\":"); json::format_string(out_s, agents_hx[..]);
        }
        if next_i >= 0 {
            let ne = sdlc_st.entities[next_i];
            out_s.append(",\"next_ticket\":{\"id\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, ne.id));
            out_s.append(",\"stage\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, ne.stage));
            out_s.append(",\"cone\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, ne.cone));
            out_s.append(",\"status\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, ne.status));
            out_s.append(",\"title\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, ne.title));
            out_s.append(",\"summary\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, ne.summary));
            out_s.append(",\"advisory\":"); json::format_string(out_s, next_adv[..]);
            out_s.push('}');
        }
        if role.len > 0 && has_sdlc {
            out_s.append(",\"kills\":[");
            for kc in 0..sel_kills.len {
                if kc > 0 { out_s.push(','); }
                json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, sdlc_st.entities[sel_kills[kc]].id));
            }
            out_s.append("],\"lessons\":[");
            for lc in 0..sel_lessons.len {
                if lc > 0 { out_s.push(','); }
                json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, sdlc_st.entities[sel_lessons[lc]].title));
            }
            out_s.push(']');
            if sel_frics.len > 0 {
                out_s.append(",\"frictions\":[");
                for fc in 0..sel_frics.len {
                    if fc > 0 { out_s.push(','); }
                    let fe = sdlc_st.entities[sel_frics[fc]];
                    let fraw = gfork_mem::sdlc_str(sdlc_st, fe.summary);
                    let fsum: const u8[:] = if fraw.len > 0 { fraw } else { gfork_mem::sdlc_str(sdlc_st, fe.title) };
                    let fcap = gfork_mem::utf8_floor_cut(fsum, 80);
                    out_s.append("{\"id\":"); json::format_string(out_s, gfork_mem::sdlc_str(sdlc_st, fe.id));
                    out_s.append(",\"summary\":"); json::format_string(out_s, fsum[..fcap]);
                    out_s.push('}');
                }
                out_s.push(']');
            }
        }
        out_s.append(",\"items\":[");
        for i in 0..packed.len {
            if i > 0 { out_s.push(','); }
            let it = packed[i];
            let l0 = gfork_mem::mem_node_l0(st, it.node_id);
            let l1 = gfork_mem::mem_node_l1(st, it.node_id);
            format(out_s, "{\"id\":", it.node_id, ",\"level\":", it.zoom_level, ",\"tok\":", it.tok_est, ",\"title\":");
            json::format_string(out_s, l0);
            out_s.append(",\"summary\":");
            json::format_string(out_s, l1);
            out_s.push('}');
        }
        out_s.append("]");
        let av_j = args();
        if av_j.len > 0 {
            var sb_j: u8[>..] = [];
            if gfork_mem::sdlc_check_stale_bin(root_dir, av_j[0], sb_j) {
                out_s.append(",\"stale_bin\":");
                json::format_string(out_s, sb_j[..]);
            }
        }
        out_s.append("}\n");
    } else {
        format(out_s, "gmem wake: ", packed.len, " item(s), ", used_tok + charter_tok + radar_tok, "/", budget_tok, " tok");
        if role.len > 0 { format(out_s, " [role=", role, ", charter_tok=", charter_tok, "]"); }
        out_s.push('\n');
        let av0 = args();
        if av0.len > 0 {
            var sb_msg: u8[>..] = [];
            if gfork_mem::sdlc_check_stale_bin(root_dir, av0[0], sb_msg) {
                format(out_s, sb_msg[..], "\n");
            }
        }
        // `WITHIN_CAPACITY` emits ZERO extra wake tokens; `CAPACITY_EXCEEDED` surfaces exact truncation counts!
        if cap_exceeded {
            format(out_s, "CAPACITY_EXCEEDED truncated_kills=", trunc_kills,
                   " truncated_lessons=", trunc_lessons,
                   " evicted_essential=", spill.evicted_essential,
                   " evicted_total=", spill.evicted_total, "\n");
        }
        if charter_txt.len > 0 { out_s.append(charter_txt[..]); }
        if wake_radar.len > 0 { out_s.append(wake_radar[..]); }
        if next_i >= 0 {
            let ne = sdlc_st.entities[next_i];
            format(out_s, "NEXT TICKET: [", gfork_mem::sdlc_str(sdlc_st, ne.id), "] (",
                   gfork_mem::sdlc_str(sdlc_st, ne.stage), ", cone=", gfork_mem::sdlc_str(sdlc_st, ne.cone),
                   ", status=", gfork_mem::sdlc_str(sdlc_st, ne.status), ") ", gfork_mem::sdlc_str(sdlc_st, ne.title), "\n",
                   "  advisory: ", next_adv[..], "\n");
            let nsum = gfork_mem::sdlc_str(sdlc_st, ne.summary);
            if nsum.len > 0 { format(out_s, "  scope: ", nsum, "\n"); }
        }
        if (role == "researcher" || role == "implementor") && has_sdlc {
            for fi in sel_frics {
                let fe = sdlc_st.entities[fi];
                let fraw = gfork_mem::sdlc_str(sdlc_st, fe.summary);
                let fsum: const u8[:] = if fraw.len > 0 { fraw } else { gfork_mem::sdlc_str(sdlc_st, fe.title) };
                let fcap = gfork_mem::utf8_floor_cut(fsum, 80);
                format(out_s, "  [FRICTION] ", gfork_mem::sdlc_str(sdlc_st, fe.id), ": ",
                       fsum[..fcap], if fcap < fsum.len { "..." } else { "" }, "\n");
            }
            for ki in sel_kills {
                let e = sdlc_st.entities[ki];
                let es = gfork_mem::sdlc_str(sdlc_st, e.status);
                let tag: const u8[:] = if es == "DROPPED" { "[DROPPED] " } else { "[KILL] " };
                let dsum = gfork_mem::sdlc_str(sdlc_st, e.summary);
                let cap_s: i64 = if role == "researcher" && dsum.len > 0 { gfork_mem::utf8_floor_cut(dsum, 96) } else { 0 };
                format(out_s, "  ", tag, gfork_mem::sdlc_str(sdlc_st, e.id), ": ",
                       gfork_mem::sdlc_str(sdlc_st, e.title),
                       if cap_s > 0 { " [why: " } else { "" }, dsum[..cap_s],
                       if cap_s > 0 { "]" } else { "" }, "\n");
            }
            for li in sel_lessons {
                let e = sdlc_st.entities[li];
                format(out_s, "  [LESSON] ", gfork_mem::sdlc_str(sdlc_st, e.title), ": ", gfork_mem::sdlc_str(sdlc_st, e.summary), "\n");
            }
        }
        if role == "verifier" && has_sdlc {
            for e in sdlc_st.entities {
                if gfork_mem::sdlc_str(sdlc_st, e.kind) == "REQ" && gfork_mem::sdlc_str(sdlc_st, e.status) == "IMPL_SUBMITTED" {
                    format(out_s, "  [AWAITING-VERIFY] ", gfork_mem::sdlc_str(sdlc_st, e.id), " (impl=",
                           gfork_mem::sdlc_str(sdlc_st, e.impl_actor), "): ", gfork_mem::sdlc_str(sdlc_st, e.title), "\n");
                }
            }
        }
        for it in packed {
            format(out_s, "  #", it.node_id, " [L", it.zoom_level, ", ", it.tok_est, "t] ",
                   gfork_mem::mem_node_l0(st, it.node_id), ": ",
                   gfork_mem::mem_node_l1(st, it.node_id), "\n");
        }
    }
    return 0;
}

// `53A-ZEDC-HARDEN` #5: `<5 ms` cached `WorkspaceIndex` typed signature+effect search (`gmem find --sig <q>`)!
fn cmd_find_sig(root_dir: const u8[:], query: const u8[:], top_k: i64, as_json: bool, out_s: u8[>..]&) -> i64 {
    var idx = gfork_mem::WorkspaceIndex { .. };
    let _ = gfork_mem::index_sync(idx, root_dir, 4096);
    return cmd_find_sig_with_idx(idx, query, top_k, as_json, out_s);
}

// `CP-210b`: `gmem wake --skeleton=<cone>` compact symbol+effect skeleton (`13x` token cut vs raw source!).
fn append_cone_skeleton(root_dir: const u8[:], cone: const u8[:], out_s: u8[>..]&) {
    if cone.len == 0 { return; }
    var idx = gfork_mem::WorkspaceIndex { .. };
    let _ = gfork_mem::index_sync(idx, root_dir, 2048);
    format(out_s, "SKELETON [", cone, "]:\n");
    var emitted: i64 = 0;
    for sid in 0..idx.sym_file.len {
        if emitted >= 64 { break; }
        let fid = idx.sym_file[sid] as i64;
        if fid < 0 || fid >= idx.alive.len || idx.alive[fid] == 0 { continue; }
        let rel = gfork_mem::index_rel_path(idx, fid);
        if find_bytes(rel, cone) < 0 { continue; }
        format(out_s, "  ", rel, ":", idx.sym_line[sid], " ", gfork_mem::index_sym_name(idx, sid),
               if (idx.sym_effects[sid] & gfork_mem::EFF_PURE) != 0 { " [pure]" } else { "" },
               if (idx.sym_effects[sid] & gfork_mem::EFF_SIMD) != 0 { " [simd]" } else { "" }, "\n");
        emitted += 1;
    }
}

fn cmd_find(root_dir: const u8[:], query: const u8[:], top_k: i64, mode: const u8[:],
            tenant: u32, as_json: bool, out_s: u8[>..]&) -> i64 {
    var idx = gfork_mem::WorkspaceIndex { .. };
    if mode == "all" || mode == "files" || mode == "grep" {
        let _ = gfork_mem::index_sync(idx, root_dir, 4096);
    }
    return cmd_find_with_idx(idx, root_dir, query, top_k, mode, tenant, as_json, out_s);
}

fn cmd_zoom(root_dir: const u8[:], id_str: const u8[:], level: u8, tenant: u32,
            as_json: bool, out_s: u8[>..]&) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) { return 1; }
    let nid, ok_p = parse_int(id_str);
    if !ok_p || nid < 0 || nid >= st.spans.len {
        eprint("gmem zoom: invalid node id: ", id_str);
        return 1;
    }
    var payload: u8[>..] = [];
    if !gfork_mem::mem_zoom_read(st, tenant, nid as! u32, level, payload) {
        eprint("gmem zoom: access denied or missing node #", nid);
        return 1;
    }
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"zoom\",\"id\":", nid, ",\"level\":", level, ",\"text\":");
        json::format_string(out_s, payload[..]);
        out_s.append("}\n");
    } else {
        out_s.append(payload[..]);
        out_s.push('\n');
    }
    return 0;
}

fn cmd_note(root_dir: const u8[:], title: const u8[:], summary: const u8[:], raw_in: const u8[:],
            tier_s: const u8[:], essential: bool, ast_file: const u8[:], tenant: u32,
            as_json: bool, out_s: u8[>..]&, supersedes_id: i64 = -1) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) { return 1; }
    var tier = gfork_mem::TrustTier.UntrustedTool;
    if tier_s == "untrusted" { tier = gfork_mem::TrustTier.UntrustedTool; }
    else if tier_s == "draft" { tier = gfork_mem::TrustTier.SessionDraft; }
    else if tier_s == "user" { tier = gfork_mem::TrustTier.UserAuthored; }
    else {
        eprint("gmem note: invalid --tier (expected untrusted|draft|user): ", tier_s);
        return 2;
    }
    let flags: u8 = if essential { gfork_mem::MEM_FLAG_ESSENTIAL } else { 0 };
    var ast_h: u64 = 0;
    if ast_file.len > 0 {
        var fsrc: u8[>..] = [];
        if !read_file(ast_file, fsrc) {
            eprint("gmem note: cannot read --ast-file: ", ast_file);
            return 1;
        }
        ast_h = code_features::ast_structural_hash(fsrc[..], code_features::detect_lang_from_ext(ast_file));
    }
    let raw_use: const u8[:] = if raw_in.len > 0 { raw_in } else { summary };
    let nid, ok = gfork_mem::mem_put_superseding(st, tenant, tier, flags, title, summary, raw_use,
                                                 ast_h, 0, now_ms_u64(), true, supersedes_id);
    if !ok {
        eprint("gmem note: rejected by OWASP ASI06 trust/drift or superseding barrier");
        return 1;
    }
    if !save_store(root_dir, st) {
        eprint("gmem note: failed to persist store");
        return 1;
    }
    let sup_v = if nid < st.supersedes.len { st.supersedes[nid] } else { gfork_mem::MEM_NO_SUPERSEDE };
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"note\",\"id\":", nid,
               ",\"ast_hash\":", ast_h, ",\"scrubbed\":", st.scrubbed_writes > 0);
        if sup_v != gfork_mem::MEM_NO_SUPERSEDE {
            format(out_s, ",\"supersedes\":", sup_v);
        }
        out_s.append("}\n");
    } else {
        format(out_s, "gmem note: saved #", nid, " (", title, ")");
        if sup_v != gfork_mem::MEM_NO_SUPERSEDE {
            format(out_s, " [supersedes #", sup_v, "]");
        }
        out_s.push('\n');
    }
    return 0;
}

fn cmd_link(root_dir: const u8[:], src_s: const u8[:], dst_s: const u8[:], kind_s: const u8[:],
            as_json: bool, out_s: u8[>..]&) -> i64 {
    let u, ok_u = parse_int(src_s);
    let v, ok_v = parse_int(dst_s);
    if !ok_u || !ok_v || u < 0 || v < 0 {
        eprint("gmem link: expected non-negative <src_id> <dst_id>");
        return 1;
    }
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) { return 1; }
    if u >= st.spans.len || v >= st.spans.len {
        eprint("gmem link: node id out of range (count=", st.spans.len, ")");
        return 1;
    }
    let firewalled = st.spans[u].trust == 0 && st.spans[v].trust > 0;
    var sroot_l: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot_l) { return 1; }
    var ep: u8[>..] = [];
    if !mem_edges_path(sroot_l[..], ep) { return 1; }
    var cur: u8[>..] = [];
    let _ = read_file(ep[..], cur);
    format(cur, "{\"src\":", u, ",\"dst\":", v, ",\"kind\":");
    json::format_string(cur, kind_s);
    format(cur, ",\"firewalled\":", if firewalled { "true" } else { "false" }, "}\n");
    var mdir_l: u8[>..] = [];
    fs::join(mdir_l, sroot_l[..], ".gfork/mem");
    let _ = fs::make_dirs(mdir_l[..]);
    if !write_file(ep[..], cur[..]) { return 1; }
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"link\",\"src\":", u, ",\"dst\":", v,
               ",\"firewalled\":", if firewalled { "true" } else { "false" }, "}\n");
    } else {
        format(out_s, "gmem link: ", u, " -> ", v, " (", kind_s,
               if firewalled { ", PPR-firewalled" } else { "" }, ")\n");
    }
    return 0;
}

fn cmd_nap(root_dir: const u8[:], kh: i64, kt: i64, do_compress: bool, as_json: bool, out_s: u8[>..]&) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) { return 1; }
    let pruned = gfork_mem::mem_nap_fast(st, kh, kt);
    if !save_store(root_dir, st) { return 1; }
    // `CP-210b` `--compress`: `Sketch256` pairwise Hamming clone cluster scan -> bounded `CompressionTicket`s!
    var c_a: i64[>..] = [];
    var c_b: i64[>..] = [];
    var c_d: i64[>..] = [];
    var idx = gfork_mem::WorkspaceIndex { .. };
    if do_compress {
        let _ = gfork_mem::index_sync(idx, root_dir, 512);
        let nf = min(idx.sizes.len, 256);
        for i in 0..nf {
            if idx.alive[i] == 0 || idx.sizes[i] < 128 { continue; }
            for j in (i + 1)..nf {
                if idx.alive[j] == 0 || idx.sizes[j] < 128 { continue; }
                let dist = gfork_mem::sketch256_hamming(idx.sketches[i], idx.sketches[j]);
                if dist <= 16 && c_a.len < 8 {
                    c_a.push(i); c_b.push(j); c_d.push(dist);
                }
            }
        }
    }
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"nap\",\"pruned\":", pruned,
               ",\"fsst_trained\":", if st.fsst_trained { "true" } else { "false" },
               ",\"compression_tickets\":[");
        for k in 0..c_a.len {
            if k > 0 { out_s.push(','); }
            out_s.append("{\"a\":"); json::format_string(out_s, gfork_mem::index_rel_path(idx, c_a[k]));
            out_s.append(",\"b\":"); json::format_string(out_s, gfork_mem::index_rel_path(idx, c_b[k]));
            format(out_s, ",\"hamming\":", c_d[k], "}");
        }
        out_s.append("]}\n");
    } else {
        format(out_s, "gmem nap: pruned=", pruned, " fsst_trained=", st.fsst_trained,
               if do_compress { " compression_tickets=" } else { "" });
        if do_compress { format(out_s, c_a.len); }
        out_s.push('\n');
        for k in 0..c_a.len {
            format(out_s, "  [COMPRESS-CANDIDATE hamming=", c_d[k], "] ",
                   gfork_mem::index_rel_path(idx, c_a[k]), " <-> ",
                   gfork_mem::index_rel_path(idx, c_b[k]), "\n");
        }
    }
    return 0;
}

fn cmd_sync(root_dir: const u8[:], sub: const u8[:], arg: const u8[:], as_json: bool, out_s: u8[>..]&) -> i64 {
    var sroot_s: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot_s) { return 1; }
    var st = gfork_mem::MemStore { .. };
    if !load_store(sroot_s[..], st) { return 1; }
    let key = derive_store_key(sroot_s[..]);
    out_s.clear();
    if sub == "export" {
        if arg.len == 0 { eprint("gmem sync export <out.gfmem>"); return 2; }
        var raw: u8[>..] = [];
        if !gfork_mem::gfmem_export(st, key, raw) || !write_file(arg, raw[..]) { return 1; }
        if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sync\",\"sub\":\"export\",\"bytes\":", raw.len, "}\n"); }
        else { format(out_s, "gmem sync export: wrote ", raw.len, " B -> ", arg, "\n"); }
        return 0;
    }
    if sub == "import" {
        if arg.len == 0 { eprint("gmem sync import <in.gfmem>"); return 2; }
        var raw: u8[>..] = [];
        if !read_file(arg, raw) { eprint("gmem sync import: cannot read ", arg); return 1; }
        let n_imp, ok = gfork_mem::gfmem_import(raw[..], key, st, now_ms_u64());
        if !ok || !save_store(root_dir, st) { eprint("gmem sync import: signature/drift verification failed"); return 1; }
        if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sync\",\"sub\":\"import\",\"imported\":", n_imp, "}\n"); }
        else { format(out_s, "gmem sync import: imported ", n_imp, " node(s)\n"); }
        return 0;
    }
    if sub == "fork" {
        if !is_safe_branch_name(arg) { eprint("gmem sync fork: invalid branch name (expected [A-Za-z0-9._-])"); return 2; }
        var mdir: u8[>..] = [];
        fs::join(mdir, sroot_s[..], ".gfork/mem");
        let _ = fs::make_dirs(mdir[..]);
        var fp: u8[>..] = [];
        format(fp, mdir[..], "/branch_", arg, ".gfmem");
        var raw: u8[>..] = [];
        if !gfork_mem::gfmem_export(st, key, raw) || !write_file_atomic(fp[..], raw[..]) { return 1; }
        if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sync\",\"sub\":\"fork\",\"branch\":"); json::format_string(out_s, arg); out_s.append("}\n"); }
        else { format(out_s, "gmem sync fork: snapshot -> ", fp[..], "\n"); }
        return 0;
    }
    if sub == "merge" || sub == "conflicts" {
        var r1 = gfork_mem::MemSyncReplica { .. };
        var r2 = gfork_mem::MemSyncReplica { .. };
        gfork_mem::sync_replica_init(r1, 1);
        for i in 0..st.spans.len {
            let sp = st.spans[i];
            if st.chunk_live[i] == 0 || (sp.flags & gfork_mem::MEM_FLAG_STALE_AST) != 0 ||
               sp.valid_to_lsn != 0 || sp.trust == 0 { continue; }
            var ek_s: u8[>..] = [];
            format(ek_s, st.provs[i].tenant_id, "|", gfork_mem::mem_node_l0(st, i as! u32));
            gfork_mem::sync_put_claim(r1, gfork_mem::claim_ledger_fnv1a64(ek_s[..]), st.provs[i].blake3_hash);
        }
        gfork_mem::sync_replica_init(r2, 2, 1);
        var imported_merge: i64 = 0;
        if arg.len > 0 {
            var fp: u8[>..] = [];
            if is_safe_branch_name(arg) {
                format(fp, sroot_s[..], "/.gfork/mem/branch_", arg, ".gfmem");
            } else {
                eprint("gmem sync ", sub, ": invalid branch name (expected [A-Za-z0-9._-])");
                return 2;
            }
            var braw: u8[>..] = [];
            if !read_file(fp[..], braw) {
                eprint("gmem sync ", sub, ": branch snapshot not found: ", fp[..]);
                return 1;
            }
            var bst = gfork_mem::MemStore { .. };
            gfork_mem::mem_store_init(bst, root_dir);
            let _, ok_b = gfork_mem::gfmem_import(braw[..], key, bst, now_ms_u64());
            if !ok_b {
                eprint("gmem sync ", sub, ": branch signature/drift verification failed (fail-closed)");
                return 1;
            }
            for i in 0..bst.spans.len {
                let sp = bst.spans[i];
                if bst.chunk_live[i] == 0 || (sp.flags & gfork_mem::MEM_FLAG_STALE_AST) != 0 ||
                   sp.valid_to_lsn != 0 || sp.trust == 0 { continue; }
                var ek_s: u8[>..] = [];
                format(ek_s, bst.provs[i].tenant_id, "|", gfork_mem::mem_node_l0(bst, i as! u32));
                gfork_mem::sync_put_claim(r2, gfork_mem::claim_ledger_fnv1a64(ek_s[..]), bst.provs[i].blake3_hash);
            }
            if sub == "merge" {
                let now_m = now_ms_u64();
                for i in 0..bst.spans.len {
                    let bsp = bst.spans[i];
                    if bst.chunk_live[i] == 0 || (bsp.flags & gfork_mem::MEM_FLAG_STALE_AST) != 0 { continue; }
                    let bpv = bst.provs[i];
                    var dup = false;
                    for j in 0..st.spans.len {
                        if st.chunk_live[j] != 0 && st.provs[j].tenant_id == bpv.tenant_id &&
                           st.provs[j].blake3_hash[..] == bpv.blake3_hash[..] {
                            dup = true;
                            break;
                        }
                    }
                    if dup { continue; }
                    let l0 = gfork_mem::mem_node_l0(bst, i as! u32);
                    let l1 = gfork_mem::mem_node_l1(bst, i as! u32);
                    let _, ok_p = gfork_mem::mem_put_node(st, bpv.tenant_id, gfork_mem::trust_from_u8(bsp.trust),
                                                          bsp.flags, l0, l1, l1, bpv.ast_hash, bpv.hlc, now_m, false);
                    if !ok_p { return 1; }
                    imported_merge += 1;
                }
                if imported_merge > 0 && !save_store(root_dir, st) { return 1; }
            }
        }
        gfork_mem::sync_merge(r1, r2);
        var conf: gfork_mem::ClaimConflict[>..] = [];
        let nc = gfork_mem::sync_list_conflicts(r1, conf);
        if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sync\",\"sub\":\"", sub, "\",\"conflicts\":", nc, ",\"merged\":", imported_merge, "}\n"); }
        else { format(out_s, "gmem sync ", sub, ": conflicts=", nc, " merged=", imported_merge, "\n"); }
        return 0;
    }
    eprint("gmem sync: expected fork|merge|conflicts|export|import");
    return 2;
}

fn cmd_verify(root_dir: const u8[:], target_file: const u8[:], as_json: bool, out_s: u8[>..]&) -> i64 {
    var st = gfork_mem::MemStore { .. };
    let ok_load = load_store(root_dir, st);
    let ok_49a = gfork_mem::mem_49a_self_test();
    var slab_rows: i64 = 0;
    var slab_ok = true;
    if target_file.len > 0 {
        var gbin: u8[>..] = [];
        resolve_goose_bin(gbin);
        var sout: u8[>..] = [];
        var serr: u8[>..] = [];
        let gbin_s: const u8[:] = gbin[..];
        let rc = proc::run_args([gbin_s, "query", "tables", target_file, "--table=fns,effects", "--format=slab"], sout, serr);
        if rc != 0 {
            slab_ok = false;
        } else {
            var idx = gfork_mem::WorkspaceIndex { .. };
            let _ = gfork_mem::index_put_memory_file(idx, target_file, "");
            let n, ok_s = gfork_mem::index_ingest_table_slab(idx, sout[..]);
            slab_rows = n;
            slab_ok = ok_s;
        }
    }
    let ok_all = ok_load && ok_49a && slab_ok;
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":", if ok_all { "true" } else { "false" },
               ",\"verb\":\"verify\",\"nodes\":", st.spans.len,
               ",\"self_test\":", if ok_49a { "true" } else { "false" },
               ",\"slab_rows\":", slab_rows, "}\n");
    } else {
        format(out_s, "gmem verify: ", if ok_all { "PASS" } else { "FAIL" },
               " (nodes=", st.spans.len, ", self_test=", ok_49a, ", slab_rows=", slab_rows, ")\n");
    }
    return if ok_all { 0 } else { 1 };
}

// ---- 9th Multiplexed Verb: `gmem sdlc` (status|add|claim|submit|verify|merge|friction|resolve|flush|conflicts|charter|fold|plan) ----

fn parse_weights_csv(csv: const u8[:], out: gfork_mem::CharterWeights&) -> bool {
    var vals: f32[5] = [0.0; 5];
    var cnt:  i64    = 0;
    var ok_all = true;
    each_split(csv, ',') { tok_raw =>
        let t = trim(tok_raw);
        if t.len == 0 || cnt >= 5 { ok_all = false; }
        else {
            var r = json::reader(t);
            let fv = json::read_number(r);
            if !json::finish(r) { ok_all = false; }
            else { vals[cnt] = fv as f32; cnt += 1; }
        }
    };
    if !ok_all || cnt != 5 { return false; }
    out = gfork_mem::CharterWeights {
        w_simplicity: vals[0], w_perf_enabler: vals[1], w_safety: vals[2],
        w_gen_reuse:  vals[3], w_dx: vals[4],
    };
    return gfork_mem::charter_weights_valid(out);
}

root struct WarmGitState {
    head_oid:   u8[>..] = [],
    prev_dirty: u8[>..] = [],
}

fn read_git_head_oid(root_dir: const u8[:], out_oid: u8[>..]&) -> bool {
    out_oid.clear();
    var argv: u8[>..] = [];
    argv.append("git\0-C\0");
    argv.append(root_dir);
    argv.append("\0rev-parse\0HEAD\0");
    var err: u8[>..] = [];
    if exec_raw(argv[..], "", "", 5000, out_oid, err) != 0 { out_oid.clear(); return false; }
    while out_oid.len > 0 && (out_oid[out_oid.len - 1] == '\n' || out_oid[out_oid.len - 1] == '\r') {
        out_oid.resize(out_oid.len - 1, 0);
    }
    return out_oid.len > 0;
}

fn mark_nul_paths_dirty(idx: gfork_mem::WorkspaceIndex&, nul_buf: const u8[:]) {
    var pos: i64 = 0;
    while pos < nul_buf.len {
        let z = find_byte(nul_buf[pos..], 0);
        let end = if z < 0 { nul_buf.len } else { pos + z };
        if end > pos {
            gfork_mem::index_mark_dirty(idx, nul_buf[pos..end], true);
        }
        pos = if z < 0 { nul_buf.len } else { end + 1 };
    }
}

fn sync_warm_index(idx: gfork_mem::WorkspaceIndex&, ready: bool&, wgs: WarmGitState&, root_dir: const u8[:]) {
    if !ready {
        let _ = gfork_mem::index_sync(idx, root_dir, 4096);
        let _ = read_git_head_oid(root_dir, wgs.head_oid);
        let _ = fs::git_dirty_paths(root_dir, wgs.prev_dirty, true);
        ready = true;
        return;
    }
    // Threshold-gated git dirty sync (`EXP-BLSD-2`): verifies HEAD unchanged, invalidates BOTH current
    // dirty paths (incl. rename `<origPath>`) AND previously-dirty paths (catches `git checkout` reverts!).
    let min_n: i64 = if TARGET_OS == "windows" { 256 } else { 1500 };
    if idx.n_files_live >= min_n {
        var cur_head:  u8[>..] = [];
        var dirty_nul: u8[>..] = [];
        if read_git_head_oid(root_dir, cur_head) && cur_head[..] == wgs.head_oid[..] &&
           fs::git_dirty_paths(root_dir, dirty_nul, true) {
            mark_nul_paths_dirty(idx, wgs.prev_dirty[..]);
            mark_nul_paths_dirty(idx, dirty_nul[..]);
            wgs.prev_dirty.clear();
            wgs.prev_dirty.append(dirty_nul[..]);
            let _, used_fast = gfork_mem::index_sync_warm_dirty(idx);
            if used_fast { return; }
        }
    }
    let _ = gfork_mem::index_sync(idx, root_dir, 4096);
    let _ = read_git_head_oid(root_dir, wgs.head_oid);
    let _ = fs::git_dirty_paths(root_dir, wgs.prev_dirty, true);
}

fn cmd_find_sig_with_idx(idx: const gfork_mem::WorkspaceIndex&, query: const u8[:], top_k: i64,
                         as_json: bool, out_s: u8[>..]&) -> i64 {
    out_s.clear();
    var want_eff: u32         = 0;
    var sym_q:    const u8[:] = trim(query);
    while true {
        if starts_with(sym_q, "pure ") { want_eff |= gfork_mem::EFF_PURE; sym_q = trim(sym_q[5..]); continue; }
        if starts_with(sym_q, "checkfree ") { want_eff |= gfork_mem::EFF_CHECKFREE; sym_q = trim(sym_q[10..]); continue; }
        if starts_with(sym_q, "simd ") { want_eff |= gfork_mem::EFF_SIMD; sym_q = trim(sym_q[5..]); continue; }
        break;
    }
    var hit_sids: i64[>..] = [];
    for sid in 0..idx.sym_file.len {
        if hit_sids.len >= top_k { break; }
        let fid = idx.sym_file[sid];
        if fid < 0 || fid >= idx.alive.len || idx.alive[fid] == 0 { continue; }
        if want_eff != 0 && (idx.sym_effects[sid] & want_eff) != want_eff { continue; }
        let sn = gfork_mem::index_sym_name(idx, sid);
        if sym_q.len == 0 || find_bytes(sn, sym_q) >= 0 { hit_sids.push(sid); }
    }
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"find\",\"mode\":\"sig\",\"query\":");
        json::format_string(out_s, query);
        out_s.append(",\"symbols\":[");
        for k in 0..hit_sids.len {
            if k > 0 { out_s.push(','); }
            let sid = hit_sids[k];
            let fid = idx.sym_file[sid] as i64;
            out_s.append("{\"sym\":"); json::format_string(out_s, gfork_mem::index_sym_name(idx, sid));
            out_s.append(",\"file\":"); json::format_string(out_s, gfork_mem::index_rel_path(idx, fid));
            format(out_s, ",\"line\":", idx.sym_line[sid], ",\"effects\":", idx.sym_effects[sid], "}");
        }
        out_s.append("]}\n");
    } else {
        format(out_s, "gmem find --sig '", query, "': ", hit_sids.len, " symbol(s)\n");
        for sid in hit_sids {
            let fid = idx.sym_file[sid] as i64;
            format(out_s, "  ", gfork_mem::index_rel_path(idx, fid), ":", idx.sym_line[sid],
                   " ", gfork_mem::index_sym_name(idx, sid), " [eff=", idx.sym_effects[sid], "]\n");
        }
    }
    return 0;
}

fn cmd_find_with_idx(idx: const gfork_mem::WorkspaceIndex&, root_dir: const u8[:], query: const u8[:],
                     top_k: i64, mode: const u8[:], tenant: u32, as_json: bool, out_s: u8[>..]&) -> i64 {
    out_s.clear();
    var fhits: gfork_mem::FuzzyHit[>..]     = [];
    var ghits: gfork_mem::MultiGrepHit[>..] = [];
    if mode == "all" || mode == "files" {
        gfork_mem::index_fuzzy_search(idx, query, top_k, fhits);
    }
    if mode == "all" || mode == "grep" {
        let pats: (const u8[:])[1] = [query];
        let _ = gfork_mem::index_multi_grep(idx, pats[..], top_k, ghits);
    }
    var st = gfork_mem::MemStore { .. };
    var mhits: gfork_mem::MemRecallHit[>..] = [];
    if (mode == "all" || mode == "mem") && load_store(root_dir, st) {
        let _ = gfork_mem::mem_lexical_recall(st, tenant, query, gfork_mem::TrustTier.SessionDraft, top_k, mhits);
    }
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"find\",\"query\":");
        json::format_string(out_s, query);
        format(out_s, ",\"files\":[");
        for i in 0..fhits.len {
            if i > 0 { out_s.push(','); }
            out_s.append("{\"path\":");
            json::format_string(out_s, gfork_mem::index_rel_path(idx, fhits[i].file_id));
            format(out_s, ",\"score\":", fhits[i].score, "}");
        }
        out_s.append("],\"grep\":[");
        for i in 0..ghits.len {
            if i > 0 { out_s.push(','); }
            out_s.append("{\"path\":");
            json::format_string(out_s, gfork_mem::index_rel_path(idx, ghits[i].file_id));
            format(out_s, ",\"line\":", ghits[i].line, "}");
        }
        out_s.append("],\"mem\":[");
        for i in 0..mhits.len {
            if i > 0 { out_s.push(','); }
            format(out_s, "{\"id\":", mhits[i].node_id, ",\"score\":", mhits[i].score, ",\"title\":");
            json::format_string(out_s, gfork_mem::mem_node_l0(st, mhits[i].node_id));
            out_s.push('}');
        }
        out_s.append("]}\n");
    } else {
        format(out_s, "gmem find '", query, "': files=", fhits.len, " grep=", ghits.len, " mem=", mhits.len, "\n");
        for h in fhits {
            format(out_s, "  [file] ", gfork_mem::index_rel_path(idx, h.file_id), " (score=", h.score, ")\n");
        }
        for g in ghits {
            format(out_s, "  [grep] ", gfork_mem::index_rel_path(idx, g.file_id), ":", g.line, "\n");
        }
        for m in mhits {
            format(out_s, "  [mem#", m.node_id, "] ", gfork_mem::mem_node_l0(st, m.node_id),
                   ": ", gfork_mem::mem_node_l1(st, m.node_id), "\n");
        }
    }
    return 0;
}

fn sdlc_next_hlc(st: const gfork_mem::SdlcState&) -> u64 {
    var max_hlc: u64 = st.active_charter.hlc;
    for oe in st.entities {
        if oe.hlc > max_hlc { max_hlc = oe.hlc; }
        if oe.verify_hlc > max_hlc { max_hlc = oe.verify_hlc; }
    }
    let now_ms = gfork_mem::sdlc_now_ms();
    return if now_ms > max_hlc { now_ms } else { max_hlc + 1 };
}

fn cmd_sdlc_core(root_dir_in: const u8[:], av: const (const u8[:])[:], as_json_in: bool, out_s: u8[>..]&) -> i64 {
    out_s.clear();
    var root_buf: u8[>..] = [];
    root_buf.append(root_dir_in);
    var as_json = as_json_in;
    if av.len == 0 {
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_buf[..], st) { eprint("gmem sdlc: corrupt .gfork/sdlc.jsonl"); return 1; }
        gfork_mem::sdlc_format_status(st, as_json, out_s);
        return 0;
    }
    let sub = av[0];
    if sub == "-h" || sub == "--help" || sub == "help" {
        out_s.append("Usage: gmem sdlc <status|stats|add|claim|submit|verify|merge|land|pr-sync|wt|doctor|charter|apply|drop|revive|fold|hook|plan|leaderboard|ask|reeval|replay-episodes> [options]\nOptions:\n  --dir PATH             Repo root (default .)\n  --json                 Emit JSON output\n  --actor NAME           Actor identity (implementor|verifier|researcher|w1|w2|w3)\n  --auto / --lane=L      Auto-pick disjoint ticket (`cpp|goose|gpu|any`) in `claim` / `wt open`\n  --force-lane           Override `<=1` active cpp/gpu lane cap (5% unblock)\n  --next=K               Show top-K mutually disjoint ready tickets in `status`\n  --velocity             Show parallel swarm land/contention stats in `stats`\n  --docs                 Sync fenced live doc blocks in `plan render --docs`\n  --onto=REF / --no-push / --sync-pr / --pr-body=PATH / --pr-file=PATH / --timeout=SEC  Options for `land`/`pr-sync`\n  --slot=w1|w2|w3 / --no-claim  Warm worktree slot options for `wt open|reset|prune|status`\n  --fix / --online       Safe self-heal & optional live PR #1 check in `doctor`\n  --summary TEXT         Submission or ticket summary\n  --pass / --mutants=N   Verification verdict & surviving mutant count\n  --since-epoch=N        Epoch threshold for `reeval` (default VERIFIER_EPOCH)\n  --vs PATH              Baseline replay JSON, episodes.roots.jsonl, or repo dir for `replay-episodes`\n");
        return 0;
    }
    // Parse shared `gmem sdlc` options (including `--dir` safely so option values never hijack `--dir`!).
    var s_kind:        u8[>..] = []; s_kind.append("REQ");
    var s_id:          u8[>..] = [];
    var s_status:      u8[>..] = [];
    var s_stage:       u8[>..] = [];
    var s_cone:        u8[>..] = [];
    var s_title:       u8[>..] = [];
    var s_summary:     u8[>..] = [];
    var s_deps:        u8[>..] = [];
    var s_edge:        u8[>..] = [];
    var s_actor:       u8[>..] = [];
    var s_by:          u8[>..] = [];
    var s_prev:        u8[>..] = [];
    var s_teach:       u8[>..] = [];
    var s_accept:      u8[>..] = [];
    var s_skip:        u8[>..] = [];
    var s_kill:        u8[>..] = [];
    var s_reason:      u8[>..] = [];
    var s_supersede:   u8[>..] = [];
    var s_weights:     u8[>..] = [];
    var s_out_plan:    u8[>..] = [];
    var s_what_if:     u8[>..] = [];
    var s_cver:        u8[>..] = [];
    var s_mutants:     i64     = 0;
    var s_since_epoch: i64     = 0;
    var s_vepoch:      i64     = 0;
    var s_max_wip:     i64     = -1;
    var s_max_vq:      i64     = -1;
    var s_pass = false;
    var s_reject = false;
    var s_force_overlap = false;
    var s_git_log: u8[>..] = [];
    var s_vs:      u8[>..] = [];
    var s_lane:    u8[>..] = [];
    var s_onto:    u8[>..] = [];
    var s_pr_body: u8[>..] = [];
    var s_pr_file: u8[>..] = [];
    var s_next_k:  i64     = 0;
    var s_timeout: i64     = 300;
    var s_auto = false;
    var s_force_lane = false;
    var s_velocity = false;
    var s_docs = false;
    var s_no_push = false;
    var s_sync_pr = false;
    var s_fix = false;
    var s_online = false;
    var has_vs = false;
    var pos: (const u8[:])[>..] = [];
    var i:   i64                = 1;
    while i < av.len {
        let a = av[i];
        if a == "--json" || a == "--format=json" { as_json = true; }
        else if a == "--format=text" { as_json = false; }
        else if a == "--pass" { s_pass = true; }
        else if a == "--reject" { s_reject = true; }
        else if a == "--force-overlap" { s_force_overlap = true; }
        else if a == "--auto" { s_auto = true; }
        else if a == "--force-lane" { s_force_lane = true; }
        else if a == "--velocity" { s_velocity = true; }
        else if a == "--docs" { s_docs = true; }
        else if a == "--no-push" { s_no_push = true; }
        else if a == "--sync-pr" { s_sync_pr = true; }
        else if a == "--fix" { s_fix = true; }
        else if a == "--online" { s_online = true; }
        else if a == "--pr-file" && i + 1 < av.len { s_pr_file.clear(); s_pr_file.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--pr-file=") { s_pr_file.clear(); s_pr_file.append(a[10..]); }
        else if a == "--lane" && i + 1 < av.len { s_lane.clear(); s_lane.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--lane=") { s_lane.clear(); s_lane.append(a[7..]); }
        else if a == "--onto" && i + 1 < av.len { s_onto.clear(); s_onto.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--onto=") { s_onto.clear(); s_onto.append(a[7..]); }
        else if a == "--pr-body" && i + 1 < av.len { s_pr_body.clear(); s_pr_body.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--pr-body=") { s_pr_body.clear(); s_pr_body.append(a[10..]); }
        else if starts_with(a, "--next=") {
            let v, ok = parse_int(a[7..]);
            if !ok || v < 1 || v > 16 { eprint("gmem sdlc: invalid --next (expected 1..16)"); return 2; }
            s_next_k = v;
        } else if a == "--next" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 1 || v > 16 { eprint("gmem sdlc: invalid --next (expected 1..16)"); return 2; }
            s_next_k = v; i += 1;
        } else if starts_with(a, "--timeout=") {
            let v, ok = parse_int(a[10..]);
            if !ok || v < 1 || v > 3600 { eprint("gmem sdlc: invalid --timeout (expected 1..3600)"); return 2; }
            s_timeout = v;
        } else if a == "--timeout" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 1 || v > 3600 { eprint("gmem sdlc: invalid --timeout (expected 1..3600)"); return 2; }
            s_timeout = v; i += 1;
        }
        else if a == "--dir" && i + 1 < av.len { root_buf.clear(); root_buf.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--dir=") { root_buf.clear(); root_buf.append(a[6..]); }
        else if a == "--kind" && i + 1 < av.len { s_kind.clear(); s_kind.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--kind=") { s_kind.clear(); s_kind.append(a[7..]); }
        else if a == "--id" && i + 1 < av.len { s_id.clear(); s_id.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--id=") { s_id.clear(); s_id.append(a[5..]); }
        else if a == "--status" && i + 1 < av.len { s_status.clear(); s_status.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--status=") { s_status.clear(); s_status.append(a[9..]); }
        else if a == "--stage" && i + 1 < av.len { s_stage.clear(); s_stage.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--stage=") { s_stage.clear(); s_stage.append(a[8..]); }
        else if a == "--cone" && i + 1 < av.len { s_cone.clear(); s_cone.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--cone=") { s_cone.clear(); s_cone.append(a[7..]); }
        else if a == "--title" && i + 1 < av.len { s_title.clear(); s_title.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--title=") { s_title.clear(); s_title.append(a[8..]); }
        else if a == "--summary" && i + 1 < av.len { s_summary.clear(); s_summary.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--summary=") { s_summary.clear(); s_summary.append(a[10..]); }
        else if a == "--deps" && i + 1 < av.len { s_deps.clear(); s_deps.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--deps=") { s_deps.clear(); s_deps.append(a[7..]); }
        else if a == "--edge" && i + 1 < av.len { s_edge.clear(); s_edge.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--edge=") { s_edge.clear(); s_edge.append(a[7..]); }
        else if a == "--actor" && i + 1 < av.len { s_actor.clear(); s_actor.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--actor=") { s_actor.clear(); s_actor.append(a[8..]); }
        else if a == "--by" && i + 1 < av.len { s_by.clear(); s_by.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--by=") { s_by.clear(); s_by.append(a[5..]); }
        else if a == "--prev" && i + 1 < av.len { s_prev.clear(); s_prev.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--prev=") { s_prev.clear(); s_prev.append(a[7..]); }
        else if a == "--teach" && i + 1 < av.len { s_teach.clear(); s_teach.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--teach=") { s_teach.clear(); s_teach.append(a[8..]); }
        else if (a == "--accept" || a == "--apply") && i + 1 < av.len { s_accept.clear(); s_accept.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--accept=") { s_accept.clear(); s_accept.append(a[9..]); }
        else if starts_with(a, "--apply=") { s_accept.clear(); s_accept.append(a[8..]); }
        else if (a == "--skip" || a == "--drop") && i + 1 < av.len { s_skip.clear(); s_skip.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--skip=") { s_skip.clear(); s_skip.append(a[7..]); }
        else if starts_with(a, "--drop=") { s_skip.clear(); s_skip.append(a[7..]); }
        else if a == "--kill" && i + 1 < av.len { s_kill.clear(); s_kill.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--kill=") { s_kill.clear(); s_kill.append(a[7..]); }
        else if a == "--reason" && i + 1 < av.len { s_reason.clear(); s_reason.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--reason=") { s_reason.clear(); s_reason.append(a[9..]); }
        else if a == "--supersede" && i + 1 < av.len { s_supersede.clear(); s_supersede.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--supersede=") { s_supersede.clear(); s_supersede.append(a[12..]); }
        else if a == "--weights" && i + 1 < av.len { s_weights.clear(); s_weights.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--weights=") { s_weights.clear(); s_weights.append(a[10..]); }
        else if a == "--out" && i + 1 < av.len { s_out_plan.clear(); s_out_plan.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--out=") { s_out_plan.clear(); s_out_plan.append(a[6..]); }
        else if starts_with(a, "--what-if-charter=") { s_what_if.clear(); s_what_if.append(a[18..]); }
        else if a == "--what-if-charter" && i + 1 < av.len { s_what_if.clear(); s_what_if.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--git-log=") { s_git_log.clear(); s_git_log.append(a[10..]); }
        else if a == "--git-log" && i + 1 < av.len { s_git_log.clear(); s_git_log.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--vs=") {
            if a.len <= 5 { eprint("gmem sdlc: --vs requires a non-empty path"); return 2; }
            has_vs = true; s_vs.clear(); s_vs.append(a[5..]);
        } else if a == "--vs" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                eprint("gmem sdlc: --vs requires a non-empty path"); return 2;
            }
            has_vs = true; s_vs.clear(); s_vs.append(av[i + 1]); i += 1;
        }
        else if starts_with(a, "--compiler-ver=") { s_cver.clear(); s_cver.append(a[15..]); }
        else if a == "--compiler-ver" && i + 1 < av.len { s_cver.clear(); s_cver.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--since-epoch=") {
            let v, ok = parse_int(a[14..]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --since-epoch"); return 2; }
            s_since_epoch = v;
        } else if a == "--since-epoch" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --since-epoch"); return 2; }
            s_since_epoch = v; i += 1;
        } else if starts_with(a, "--verifier-epoch=") {
            let v, ok = parse_int(a[17..]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --verifier-epoch"); return 2; }
            s_vepoch = v;
        } else if a == "--verifier-epoch" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --verifier-epoch"); return 2; }
            s_vepoch = v; i += 1;
        } else if a == "--mutants" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("gmem sdlc: invalid --mutants"); return 2; }
            s_mutants = v; i += 1;
        } else if starts_with(a, "--mutants=") {
            let v, ok = parse_int(a[10..]);
            if !ok || v < 0 { eprint("gmem sdlc: invalid --mutants"); return 2; }
            s_mutants = v;
        } else if a == "--max-wip" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --max-wip"); return 2; }
            s_max_wip = v; i += 1;
        } else if starts_with(a, "--max-wip=") {
            let v, ok = parse_int(a[10..]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --max-wip"); return 2; }
            s_max_wip = v;
        } else if a == "--max-verify-queue" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --max-verify-queue"); return 2; }
            s_max_vq = v; i += 1;
        } else if starts_with(a, "--max-verify-queue=") {
            let v, ok = parse_int(a[19..]);
            if !ok || v < 1 { eprint("gmem sdlc: invalid --max-verify-queue"); return 2; }
            s_max_vq = v;
        } else if a.len > 0 && a[0] == '-' {
            eprint("gmem sdlc: unknown option: ", a);
            return 2;
        } else {
            pos.push(a);
        }
        i += 1;
    }
    let root_dir: const u8[:] = root_buf[..];

    if sub == "status" {
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc status: corrupt ledger"); return 1; }
        if s_next_k > 0 {
            var picks: i64[>..] = [];
            gfork_mem::sdlc_pick_disjoint_top_k(st, s_next_k, s_lane[..], !s_force_lane, picks);
            if as_json {
                format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"status\",\"k\":", s_next_k,
                       ",\"lane\":"); json::format_string(out_s, s_lane[..]);
                out_s.append(",\"next_disjoint\":[");
                for pi in 0..picks.len {
                    if pi > 0 { out_s.push(','); }
                    let pe = st.entities[picks[pi]];
                    let pcone = gfork_mem::sdlc_str(st, pe.cone);
                    out_s.append("{\"id\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, pe.id));
                    out_s.append(",\"stage\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, pe.stage));
                    out_s.append(",\"lane\":"); json::format_string(out_s, gfork_mem::sdlc_infer_lane(pcone));
                    out_s.append(",\"cone\":"); json::format_string(out_s, pcone);
                    out_s.append(",\"title\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, pe.title));
                    out_s.push('}');
                }
                out_s.append("]}\n");
            } else {
                gfork_mem::sdlc_format_status(st, false, out_s);
                format(out_s, "  NEXT DISJOINT (K=", picks.len, "/", s_next_k);
                if s_lane.len > 0 { format(out_s, ", lane=", s_lane[..]); }
                out_s.append("):\n");
                for pi in 0..picks.len {
                    let pe = st.entities[picks[pi]];
                    let pcone = gfork_mem::sdlc_str(st, pe.cone);
                    format(out_s, "    ", pi + 1, ". [", gfork_mem::sdlc_str(st, pe.id), "] (",
                           gfork_mem::sdlc_str(st, pe.stage), ", lane=", gfork_mem::sdlc_infer_lane(pcone),
                           ", cone=", pcone, ") ", gfork_mem::sdlc_str(st, pe.title), "\n");
                }
            }
            return 0;
        }
        gfork_mem::sdlc_format_status(st, as_json, out_s);
        return 0;
    }
    if sub == "stats" {
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc stats: corrupt ledger"); return 1; }
        if s_velocity {
            if as_json {
                gfork_mem::sdlc_format_velocity(root_dir, true, out_s);
                return 0;
            }
            gfork_mem::sdlc_format_stats(root_dir, st, false, out_s);
            var vout: u8[>..] = [];
            gfork_mem::sdlc_format_velocity(root_dir, false, vout);
            out_s.append(vout[..]);
            return 0;
        }
        gfork_mem::sdlc_format_stats(root_dir, st, as_json, out_s);
        return 0;
    }
    if sub == "flush" {
        let nf, ok = gfork_mem::sdlc_flush_inbox(root_dir);
        if !ok { eprint("gmem sdlc flush: failed"); return 1; }
        if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"flush\",\"flushed\":", nf, "}\n"); }
        else { format(out_s, "gmem sdlc flush: flushed ", nf, " inbox event(s)\n"); }
        return 0;
    }
    if sub == "conflicts" {
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { return 1; }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"conflicts\",\"count\":", st.conflict_count, ",\"items\":[");
            var first = true;
            for e in st.entities {
                if e.n_heads <= 1 { continue; }
                if !first { out_s.push(','); }
                first = false;
                out_s.append("{\"id\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, e.id));
                format(out_s, ",\"siblings\":", e.n_heads, ",\"notes\":");
                json::format_string(out_s, gfork_mem::sdlc_str(st, e.sibling_notes));
                out_s.push('}');
            }
            out_s.append("]}\n");
        } else {
            format(out_s, "gmem sdlc conflicts: ", st.conflict_count, "\n");
            for e in st.entities {
                if e.n_heads > 1 {
                    format(out_s, "  [CONFLICT] ", gfork_mem::sdlc_str(st, e.id), " (", e.n_heads, " siblings)\n");
                }
            }
        }
        return 0;
    }
    if sub == "add" || sub == "emit" {
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        if s_title.len == 0 && pos.len > 1 { s_title.append(pos[1]); }
        if s_id.len == 0 { eprint("gmem sdlc add: missing --id <id>"); return 2; }
        // Prevent bypassing lifecycle/charter gates via raw `add`!
        let k = s_kind[..];
        if k != "REQ" && k != "SPEC" && k != "KILL" && k != "LESSON" && k != "FRICTION" {
            eprint("gmem sdlc add: kind must be REQ|SPEC|KILL|LESSON|FRICTION (use charter/claim/verify/merge for transitions)");
            return 1;
        }
        let eff_st: const u8[:] = if s_status.len > 0 { s_status[..] } else if k == "KILL" { "KILLED" } else { "PROPOSED" };
        if eff_st != "PROPOSED" && eff_st != "EXPERIMENT" && eff_st != "DRAFT" &&
           eff_st != "CONTRACTED" && eff_st != "KILLED" {
            eprint("gmem sdlc add: privileged status '", eff_st, "' requires claim/submit/verify/merge");
            return 1;
        }
        if k == "REQ" && s_cone.len > 0 {
            var cerr: u8[>..] = [];
            if !gfork_mem::sdlc_check_cone_paths_exist(root_dir, s_cone[..], cerr) {
                eprint("gmem sdlc add: ", cerr[..]);
                return 1;
            }
        }
        var ev = gfork_mem::SdlcEvent { rev: 1 };
        ev.kind.append(k);
        ev.id.append(s_id[..]);
        ev.status.append(eff_st);
        ev.stage.append(s_stage[..]);
        ev.cone.append(s_cone[..]);
        let is_human = s_by[..] == "human";
        ev.actor.append(if s_actor.len > 0 { s_actor[..] } else if is_human { "human" } else { "agent" });
        ev.tier.append(if is_human { "user" } else { "draft" });
        ev.prev.append(s_prev[..]);
        ev.title.append(if s_title.len > 0 { s_title[..] } else { s_id[..] });
        ev.summary.append(s_summary[..]);
        ev.deps.append(s_deps[..]);
        ev.edge.append(s_edge[..]);
        ev.teach.append(s_teach[..]);
        var eh: u8[>..] = [];
        if !gfork_mem::sdlc_emit_inbox(root_dir, ev, eh) {
            eprint("gmem sdlc add: rejected (check kind/status/edge/UserAuthored barrier)");
            return 1;
        }
        var hyg_adv:   u8[>..] = [];
        var blast_adv: u8[>..] = [];
        if k == "REQ" {
            gfork_mem::sdlc_append_spec_hygiene(ev.id[..], ev.cone[..], ev.summary[..], hyg_adv);
            let _ = gfork_mem::sdlc_append_blast_tests(root_dir, ev.cone[..], blast_adv);
        }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"add\",\"id\":");
            json::format_string(out_s, ev.id[..]);
            format(out_s, ",\"ev_hash\":\"", eh[..], "\"");
            if hyg_adv.len > 0 { out_s.append(",\"hygiene\":"); json::format_string(out_s, hyg_adv[..]); }
            if blast_adv.len > 0 { out_s.append(",\"blast_tests\":"); json::format_string(out_s, blast_adv[..]); }
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc add: queued ", ev.kind[..], " ", ev.id[..], " (", eh[..12], ")\n");
            if hyg_adv.len > 0 { format(out_s, "  ", hyg_adv[..], "\n"); }
            if blast_adv.len > 0 { format(out_s, "  ", blast_adv[..], "\n"); }
        }
        return 0;
    }
    if sub == "land" {
        // `54A-PARALLEL-SWARM-READY`: Serialized Self-Service Merge Train (`land.lock.d`)
        // Atomic ordering: pre-validate `--pr-body` -> acquire lock -> verify fresh `VERIFIED` ->
        // rebase onto `onto` (clean `rebase --abort` on conflict) -> render/commit fenced docs from
        // in-memory `MERGED` preview -> `git push origin HEAD:fork` (on push fail: `git reset --hard <pre>`
        // with ZERO `.gfork/` mutation!) -> emit `MERGED` + episode + meta + clear worker + velocity!
        if s_sync_pr && s_pr_body.len > 0 {
            var pr_chk:   u8[>..] = [];
            var perr_chk: u8[>..] = [];
            if !read_file(s_pr_body[..], pr_chk) || !gfork_mem::sdlc_validate_pr_body(pr_chk[..], perr_chk) {
                eprint("gmem sdlc land: PR #1 body validation failed (fail-closed): ", perr_chk[..]);
                return 1;
            }
        }
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        var wt_act: u8[>..] = []; var wt_tid: u8[>..] = []; var wt_ln: u8[>..] = []; var wt_lk = false;
        let has_wt_id = gfork_mem::sdlc_read_worker_identity(root_dir, wt_act, wt_tid, wt_ln, wt_lk);
        if s_id.len == 0 && has_wt_id && wt_tid.len > 0 { s_id.append(wt_tid[..]); }
        if s_id.len == 0 { eprint("gmem sdlc land: missing <id> (and no gfork_worker.json active)"); return 2; }
        let t_start_ns = clock_ns();
        let land_stale_ms = max(600000, s_timeout * 1000);
        var ltok:     u8[>..] = [];
        var lwait_ms: i64     = 0;
        if !gfork_mem::sdlc_dir_lock_acquire(root_dir, "land", s_timeout * 1000, land_stale_ms, ltok, lwait_ms) {
            eprint("gmem sdlc land: failed to acquire land lock within ", s_timeout, "s");
            return 1;
        }
        var land_lock_held = true;
        defer {
            if land_lock_held { let _ = gfork_mem::sdlc_dir_lock_release(root_dir, "land", ltok[..]); }
        };

        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc land: corrupt ledger"); return 1; }
        let idx = gfork_mem::sdlc_find_entity(st, s_id[..]);
        if idx < 0 { eprint("gmem sdlc land: unknown id ", s_id[..]); return 1; }
        if st.entities[idx].n_heads > 1 {
            eprint("gmem sdlc land: unresolved MVReg conflict on ", s_id[..]);
            return 1;
        }
        let e = st.entities[idx];
        let va = gfork_mem::sdlc_str(st, e.verify_actor);
        let ia = gfork_mem::sdlc_str(st, e.impl_actor);
        let sh = gfork_mem::sdlc_str(st, e.spec_hash);
        let vh = gfork_mem::sdlc_str(st, e.verify_hash);
        if gfork_mem::sdlc_str(st, e.status) != "VERIFIED" || !e.verify_ok || e.mutants != 0 ||
           e.verify_stale || va.len == 0 || va == ia || (sh.len > 0 && vh != sh) {
            eprint("gmem sdlc land: fail-closed (requires fresh independent VERIFIED pass with 0 mutants)");
            return 1;
        }
        var econe_buf: u8[>..] = []; econe_buf.append(gfork_mem::sdlc_str(st, e.cone));
        let lane_l = gfork_mem::sdlc_infer_lane(econe_buf[..]);
        var actor_buf: u8[>..] = [];
        if s_actor.len > 0 { actor_buf.append(s_actor[..]); }
        else if has_wt_id && wt_act.len > 0 { actor_buf.append(wt_act[..]); }
        else if ia.len > 0 { actor_buf.append(ia); }
        else { actor_buf.append("agent"); }
        let actor_l: const u8[:] = actor_buf[..];
        let econe_l: const u8[:] = econe_buf[..];
        let active_k_now = max(1, gfork_mem::sdlc_count_entities(st).in_prog);
        var ev_prev_buf: u8[>..] = []; ev_prev_buf.append(gfork_mem::sdlc_str(st, e.head_hashes));
        var ev_sh_buf:   u8[>..] = []; ev_sh_buf.append(sh);
        let ev_rev_next = e.rev + 1;

        // Require clean tracked working tree (including tracked `.gfork/sdlc.jsonl`!) so `git rebase` cannot fail spuriously.
        let gst = proc::run(["git", "-C", root_dir, "status", "--porcelain", "--untracked-files=no"], "", "", 10000);
        if gst.code != 0 {
            eprint("gmem sdlc land: git status failed in ", root_dir);
            return 1;
        }
        var dirty_tracked = false;
        each_split(gst.out[..], '\n') { ln_r =>
            if trim(ln_r).len > 0 { dirty_tracked = true; }
        };
        if dirty_tracked {
            eprint("gmem sdlc land: dirty tracked files in worktree; commit cleanly before landing");
            return 1;
        }

        // Resolve rebase target (`--onto`, or `origin/fork` when pushing, or local `fork` when `--no-push`).
        var onto_ref: u8[>..] = [];
        if s_onto.len > 0 {
            onto_ref.append(s_onto[..]);
        } else if !s_no_push {
            onto_ref.append("origin/fork");
        } else {
            let gf_chk = proc::run(["git", "-C", root_dir, "rev-parse", "--verify", "fork"], "", "", 5000);
            if gf_chk.code == 0 { onto_ref.append("fork"); }
        }
        var rebase_cnt: i64 = 0;
        if onto_ref.len > 0 {
            if starts_with(onto_ref[..], "origin/") && onto_ref.len > 7 {
                let remote_br = onto_ref[7..];
                let gft = proc::run(["git", "-C", root_dir, "fetch", "origin", remote_br], "", "", 60000);
                if gft.code != 0 {
                    eprint("gmem sdlc land: git fetch origin ", remote_br, " failed: ", trim(gft.err[..]));
                    return 1;
                }
            }
            let grb = proc::run(["git", "-C", root_dir, "rebase", onto_ref[..]], "", "", 60000);
            rebase_cnt = 1;
            if grb.code != 0 {
                let gcf = proc::run(["git", "-C", root_dir, "diff", "--name-only", "--diff-filter=U"], "", "", 5000);
                var n_cf: i64 = 0;
                each_split(gcf.out[..], '\n') { cr => if trim(cr).len > 0 { n_cf += 1; } };
                if n_cf == 0 { n_cf = 1; }
                let _ = proc::run(["git", "-C", root_dir, "rebase", "--abort"], "", "", 10000);
                let wall_s = max(0, (clock_ns() - t_start_ns) / 1000000000);
                let _ = gfork_mem::sdlc_append_velocity_episode(root_dir, s_id[..], actor_l, lane_l,
                                                                "CONFLICT", active_k_now, wall_s,
                                                                lwait_ms / 1000, rebase_cnt, n_cf);
                eprint("gmem sdlc land: rebase conflict onto ", onto_ref[..], " (", n_cf,
                       " file(s)); ran `git rebase --abort` and released land lock");
                return 1;
            }
        }

        // Prepare MERGED event and preview in-memory FIRST (zero `.gfork/` mutation until push succeeds!).
        var ev = gfork_mem::SdlcEvent { rev: ev_rev_next, hlc: sdlc_next_hlc(st) };
        ev.kind.append("REQ");
        ev.id.append(s_id[..]);
        ev.status.append("MERGED");
        ev.actor.append(actor_l);
        ev.tier.append(if s_by[..] == "human" { "user" } else { "draft" });
        ev.prev.append(ev_prev_buf[..]);
        ev.spec_hash.append(ev_sh_buf[..]);
        gfork_mem::sdlc_compute_ev_hash(ev, ev.ev_hash);

        var pre_docs_sha: u8[>..] = [];
        let gp_pre = proc::run(["git", "-C", root_dir, "rev-parse", "HEAD"], "", "", 5000);
        if gp_pre.code == 0 { pre_docs_sha.append(trim(gp_pre.out[..])); }
        var head_sha: u8[>..] = [];
        let gh = proc::run(["git", "-C", root_dir, "rev-parse", "--short=8", "HEAD"], "", "", 5000);
        if gh.code == 0 { head_sha.append(trim(gh.out[..])); }

        // Apply preview in memory so fenced docs reflect post-merge counts before pushing!
        gfork_mem::sdlc_apply_event(st, ev);
        var docs_changed: i64     = 0;
        var derr:         u8[>..] = [];
        if !gfork_mem::sdlc_sync_live_docs(root_dir, st, head_sha[..], false, docs_changed, derr) {
            eprint("gmem sdlc land: fenced doc sync failed (fail-closed): ", derr[..]);
            return 1;
        }
        if docs_changed > 0 {
            var add_av: (const u8[:])[>..] = ["git", "-C", root_dir, "add"];
            var p_rm:   u8[>..]            = []; fs::join(p_rm, root_dir, "README.md");
            var p_fp:   u8[>..]            = []; fs::join(p_fp, root_dir, "docs/design/future_plan_phases52_plus.md");
            if file_exists(p_rm[..]) { add_av.push("README.md"); }
            if file_exists(p_fp[..]) { add_av.push("docs/design/future_plan_phases52_plus.md"); }
            let _ = proc::run(add_av[..], "", "", 10000);
            var cmsg: u8[>..] = [];
            format(cmsg, "docs(sdlc): sync live snapshot for ", s_id[..]);
            let gcm = proc::run(["git", "-C", root_dir, "commit", "-m", cmsg[..]], "", "", 15000);
            if gcm.code != 0 {
                if pre_docs_sha.len > 0 { let _ = proc::run(["git", "-C", root_dir, "reset", "--hard", pre_docs_sha[..]], "", "", 10000); }
                eprint("gmem sdlc land: failed to commit synced docs: ", trim(gcm.err[..]));
                return 1;
            }
        }

        if !s_no_push {
            let gpu = proc::run(["git", "-C", root_dir, "push", "origin", "HEAD:fork"], "", "", 60000);
            if gpu.code != 0 {
                // Roll back local docs commit so retry is clean and `.gfork/` stays 100% unmutated!
                if docs_changed > 0 && pre_docs_sha.len > 0 {
                    let _ = proc::run(["git", "-C", root_dir, "reset", "--hard", pre_docs_sha[..]], "", "", 10000);
                }
                eprint("gmem sdlc land: git push origin HEAD:fork failed (rolled back, 0 ledger mutation): ", trim(gpu.err[..]));
                return 1;
            }
        }

        // Push succeeded (or `--no-push`): NOW commit `MERGED` to `.gfork/sdlc.jsonl`, meta, & velocity!
        var eh: u8[>..] = [];
        if !gfork_mem::sdlc_emit_inbox(root_dir, ev, eh) { eprint("gmem sdlc land: failed to emit MERGED"); return 1; }
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc land: reload failed"); return 1; }
        let nidx = gfork_mem::sdlc_find_entity(st, s_id[..]);
        let stage_l: const u8[:] = if nidx >= 0 { gfork_mem::sdlc_str(st, st.entities[nidx].stage) } else { "" };
        let _ = gfork_mem::sdlc_append_episode(root_dir, "merge", s_id[..], stage_l, "MERGED",
                                               0, s_teach[..], st.active_charter.rev, st.mmr_root);
        var seal_hx: u8[>..] = [];
        let _ = gfork_mem::sdlc_meta_settle_post(root_dir, s_id[..], econe_l,
                                                 if nidx >= 0 { st.entities[nidx].rework } else { 0 },
                                                 st.open_c0_friction, 0, 0,
                                                 s_teach.len > 0 || s_by[..] == "human", seal_hx);
        let _ = gfork_mem::sdlc_meta_note_merge(root_dir);
        let _ = gfork_mem::sdlc_clear_worker_identity(root_dir, s_id[..]);
        var lsnap = gfork_mem::SdlcLocksSnapshot {};
        var lhit = false;
        let _ = gfork_mem::sdlc_load_locked_cones_cached(root_dir, lsnap, lhit);
        let wall_s = max(0, (clock_ns() - t_start_ns) / 1000000000);
        let _ = gfork_mem::sdlc_append_velocity_episode(root_dir, s_id[..], actor_l, lane_l,
                                                        "PASS", active_k_now, wall_s,
                                                        lwait_ms / 1000, rebase_cnt, 0);

        var pr_warn_msg: u8[>..] = [];
        if s_sync_pr {
            // Fixed lock order `land -> pr_sync` prevents concurrent standalone `pr-sync` split-brain!
            var ptok:  u8[>..] = [];
            var pwait: i64     = 0;
            if !gfork_mem::sdlc_dir_lock_acquire(root_dir, "pr_sync", max(10, s_timeout) * 1000, 120000, ptok, pwait) {
                eprint("gmem sdlc land: landed & pushed, but failed to acquire pr_sync lock (retry safely via `gmem sdlc pr-sync --dir ", root_dir, "`)");
                return 1;
            }
            var pr_sync_out: u8[>..] = [];
            let pr_rc = cmd_sdlc_pr_sync_inner(root_dir, st, s_id[..], s_pr_body[..], s_pr_file[..],
                                               false, pr_warn_msg, pr_sync_out);
            let _ = gfork_mem::sdlc_dir_lock_release(root_dir, "pr_sync", ptok[..]);
            if pr_rc != 0 {
                eprint("gmem sdlc land: landed & pushed, but PR #1 sync failed (retry safely via `gmem sdlc pr-sync --dir ", root_dir, "`): ", trim(pr_sync_out[..]));
                return 1;
            }
        }
        // Release `land.lock.d` strictly BEFORE amortized post-lock CAS GC (`1.5 GiB -> 1.0 GiB`, every 4 lands / 60m)!
        if land_lock_held {
            let _ = gfork_mem::sdlc_dir_lock_release(root_dir, "land", ltok[..]);
            land_lock_held = false;
        }
        let cas_ran = cmd_sdlc_post_land_cas_gc(root_dir);
        var sb_warn: u8[>..] = [];
        let av_l = args();
        let has_sb = av_l.len > 0 && gfork_mem::sdlc_check_stale_bin(root_dir, av_l[0], sb_warn);
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"land\",\"id\":");
            json::format_string(out_s, s_id[..]);
            format(out_s, ",\"status\":\"MERGED\",\"lane\":\"", lane_l, "\",\"wait_ms\":", lwait_ms,
                   ",\"docs_changed\":", docs_changed, ",\"pushed\":", if !s_no_push { "true" } else { "false" },
                   ",\"cas_gc_ran\":", if cas_ran { "true" } else { "false" },
                   ",\"ev_hash\":\"", eh[..], "\"");
            if pr_warn_msg.len > 0 { out_s.append(",\"pr_warn\":"); json::format_string(out_s, pr_warn_msg[..]); }
            if has_sb { out_s.append(",\"stale_bin\":"); json::format_string(out_s, sb_warn[..]); }
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc land: ", s_id[..], " -> MERGED (lane=", lane_l,
                   " wait=", lwait_ms, "ms docs_changed=", docs_changed,
                   if s_no_push { " [no-push]" } else { " [pushed]" },
                   if cas_ran { " [cas-gc]" } else { "" }, ")\n");
            if pr_warn_msg.len > 0 { format(out_s, "  ", pr_warn_msg[..], "\n"); }
            if has_sb { format(out_s, "  ", sb_warn[..], "\n"); }
        }
        return 0;
    }
    if sub == "claim" || sub == "submit" || sub == "verify" || sub == "merge" || sub == "friction" || sub == "resolve" {
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        if sub != "claim" && s_id.len == 0 { eprint("gmem sdlc ", sub, ": missing <id>"); return 2; }
        if sub == "claim" && !s_auto && s_id.len == 0 { eprint("gmem sdlc claim: missing <id> (or pass --auto)"); return 2; }
        var claim_tok:  u8[>..] = [];
        var claim_wait: i64     = 0;
        if sub == "claim" {
            if !gfork_mem::sdlc_dir_lock_acquire(root_dir, "claim", 10000, 60000, claim_tok, claim_wait) {
                eprint("gmem sdlc claim: failed to acquire claim lock");
                return 1;
            }
        }
        defer {
            if claim_tok.len > 0 { let _ = gfork_mem::sdlc_dir_lock_release(root_dir, "claim", claim_tok[..]); }
        };
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc ", sub, ": corrupt ledger"); return 1; }
        if sub == "claim" && s_auto {
            var picks: i64[>..] = [];
            gfork_mem::sdlc_pick_disjoint_top_k(st, 1, s_lane[..], !s_force_lane, picks);
            if picks.len == 0 {
                if s_lane.len > 0 { eprint("gmem sdlc claim --auto: no disjoint ready ticket available for lane=", s_lane[..]); }
                else { eprint("gmem sdlc claim --auto: no disjoint ready ticket available"); }
                return 1;
            }
            s_id.clear();
            s_id.append(gfork_mem::sdlc_str(st, st.entities[picks[0]].id));
        }
        let idx = gfork_mem::sdlc_find_entity(st, s_id[..]);
        if sub != "friction" && idx < 0 { eprint("gmem sdlc ", sub, ": unknown id ", s_id[..]); return 1; }
        if sub != "friction" && sub != "resolve" && st.entities[idx].n_heads > 1 {
            eprint("gmem sdlc ", sub, ": unresolved MVReg conflict on ", s_id[..], " (run `gmem sdlc resolve` first)");
            return 1;
        }
        var ev = gfork_mem::SdlcEvent {
            rev: if idx >= 0 { st.entities[idx].rev + 1 } else { 1 },
            hlc: sdlc_next_hlc(st),
        };
        // Default actor: explicit `--actor`/`--by` > worktree identity (`submit`/`merge`/`friction`) >
        // canonical git worktree name `wt:<gitdir_base>` (safe for `--dir .`!) > `"agent"`.
        var auto_act: u8[>..] = [];
        if s_actor.len > 0 { auto_act.append(s_actor[..]); }
        else if s_by.len > 0 { auto_act.append(s_by[..]); }
        else {
            var wi_a: u8[>..] = []; var wi_t: u8[>..] = []; var wi_l: u8[>..] = []; var wi_lk = false;
            if (sub == "submit" || sub == "merge" || sub == "friction") &&
               gfork_mem::sdlc_read_worker_identity(root_dir, wi_a, wi_t, wi_l, wi_lk) && wi_a.len > 0 {
                auto_act.append(wi_a[..]);
            } else {
                var gd_a: u8[>..] = []; var is_lk = false;
                if sub == "claim" && gfork_mem::sdlc_resolve_wt_gitdir(root_dir, gd_a, is_lk) && is_lk {
                    let bn_raw = fs::base(gd_a[..]);
                    if bn_raw.len > 0 { format(auto_act, "wt:", bn_raw); }
                    else { auto_act.append("wt:wt"); }
                } else {
                    auto_act.append("agent");
                }
            }
        }
        let act_s: const u8[:] = auto_act[..];
        ev.actor.append(act_s);
        ev.tier.append(if s_by[..] == "human" { "user" } else { "draft" });
        ev.id.append(s_id[..]);
        if idx >= 0 { ev.prev.append(gfork_mem::sdlc_str(st, st.entities[idx].head_hashes)); }
        if sub == "claim" {
            let e = st.entities[idx];
            let es = gfork_mem::sdlc_str(st, e.status);
            if es != "CONTRACTED" && es != "REJECTED" {
                eprint("gmem sdlc claim: ticket ", s_id[..], " is ", es, " (expected CONTRACTED|REJECTED)");
                return 1;
            }
            if st.wip_claimed >= st.active_charter.max_wip {
                eprint("gmem sdlc claim: TOC WIP rope cap hit (claimed=", st.wip_claimed, "/", st.active_charter.max_wip, ")");
                return 1;
            }
            if !gfork_mem::sdlc_entity_deps_satisfied(st, idx) {
                var exp: u8[>..] = [];
                let _ = gfork_mem::sdlc_explain(st, s_id[..], exp);
                eprint("gmem sdlc claim: unsatisfied dependencies on ", s_id[..], " (", exp[..], ")");
                return 1;
            }
            let econe = gfork_mem::sdlc_str(st, e.cone);
            let eid = gfork_mem::sdlc_str(st, e.id);
            let elane = gfork_mem::sdlc_infer_lane(econe);
            var act_same_lane: i64 = 0;
            for oe in st.entities {
                if gfork_mem::sdlc_str(st, oe.kind) != "REQ" { continue; }
                let oest = gfork_mem::sdlc_str(st, oe.status);
                if gfork_mem::sdlc_str(st, oe.id) != eid &&
                   (oest == "CLAIMED" || oest == "IMPL_SUBMITTED" || oest == "VERIFIED") {
                    let ocone = gfork_mem::sdlc_str(st, oe.cone);
                    if econe.len > 0 && ocone.len > 0 && gfork_mem::sdlc_cones_overlap(econe, ocone) {
                        eprint("gmem sdlc claim: cone collision (overlap) on '", econe, "' with ",
                               gfork_mem::sdlc_str(st, oe.id), " (", ocone, ")");
                        return 1;
                    }
                    if gfork_mem::sdlc_infer_lane(ocone) == elane { act_same_lane += 1; }
                }
            }
            if !s_force_lane && (elane == "cpp" || elane == "gpu") && act_same_lane >= 1 {
                eprint("gmem sdlc claim: lane cap hit (", elane, " already has ", act_same_lane,
                       " active ticket; pass --force-lane to override)");
                return 1;
            }
            ev.kind.append("IMPL");
            ev.status.append("CLAIMED");
        } else if sub == "submit" {
            let e = st.entities[idx];
            if gfork_mem::sdlc_str(st, e.status) != "CLAIMED" { eprint("gmem sdlc submit: ticket must be CLAIMED"); return 1; }
            if st.wip_verify_queue >= st.active_charter.max_vq {
                eprint("gmem sdlc submit: TOC verify-queue rope cap hit (", st.wip_verify_queue, "/", st.active_charter.max_vq, ")");
                return 1;
            }
            ev.kind.append("IMPL");
            ev.status.append("IMPL_SUBMITTED");
            ev.spec_hash.append(gfork_mem::sdlc_str(st, e.spec_hash));
        } else if sub == "verify" {
            let e = st.entities[idx];
            let vst = gfork_mem::sdlc_str(st, e.status);
            let is_stale_reverify = vst == "VERIFIED" && e.verify_stale;
            if vst != "IMPL_SUBMITTED" && !is_stale_reverify {
                eprint("gmem sdlc verify: ticket must be IMPL_SUBMITTED (or stale VERIFIED)");
                return 1;
            }
            if (s_pass && s_reject) || (!s_pass && !s_reject) {
                eprint("gmem sdlc verify: pass exactly one of --pass or --reject");
                return 2;
            }
            let ia = gfork_mem::sdlc_str(st, e.impl_actor);
            if s_pass && (ia.len == 0 || act_s == ia || s_mutants != 0) {
                eprint("gmem sdlc verify: fail-closed (verifier!=impl, impl_actor non-empty, mutants==0 required)");
                return 1;
            }
            if is_stale_reverify && s_pass {
                let sh_v = gfork_mem::sdlc_str(st, e.spec_hash);
                let vh_v = gfork_mem::sdlc_str(st, e.verify_hash);
                if sh_v.len > 0 && vh_v != sh_v {
                    eprint("gmem sdlc verify: fail-closed (spec_hash drifted; --reject and re-implement required)");
                    return 1;
                }
                let sc_v = gfork_mem::sdlc_str(st, e.stale_cause);
                let sc_idx = if sc_v.len > 0 { gfork_mem::sdlc_find_entity(st, sc_v) } else { -1 };
                if sc_idx >= 0 {
                    let sc_st = gfork_mem::sdlc_str(st, st.entities[sc_idx].status);
                    if sc_st == "KILLED" || sc_st == "DROPPED" {
                        eprint("gmem sdlc verify: fail-closed (STALE_VERIFY: upstream ", sc_v, " is ", sc_st, "; --reject, revive, or update deps)");
                        return 1;
                    }
                }
            }
            ev.kind.append("VERIFY");
            ev.status.append(if s_pass { "VERIFIED" } else { "REJECTED" });
            ev.tier.clear(); ev.tier.append("verifier");
            ev.spec_hash.append(gfork_mem::sdlc_str(st, e.spec_hash));
            ev.mutants = s_mutants;
            ev.verifier_epoch = if s_vepoch > 0 { s_vepoch } else { cas::VERIFIER_EPOCH };
            if s_cver.len > 0 { ev.compiler_ver.append(s_cver[..]); }
            ev.summary.append(s_summary[..]);
        } else if sub == "merge" {
            let e = st.entities[idx];
            let va = gfork_mem::sdlc_str(st, e.verify_actor);
            let ia = gfork_mem::sdlc_str(st, e.impl_actor);
            let sh = gfork_mem::sdlc_str(st, e.spec_hash);
            let vh = gfork_mem::sdlc_str(st, e.verify_hash);
            if gfork_mem::sdlc_str(st, e.status) != "VERIFIED" || !e.verify_ok || e.mutants != 0 ||
               e.verify_stale || va.len == 0 || va == ia || (sh.len > 0 && vh != sh) {
                if e.verify_stale {
                    let sc = gfork_mem::sdlc_str(st, e.stale_cause);
                    let sc_idx = if sc.len > 0 { gfork_mem::sdlc_find_entity(st, sc) } else { -1 };
                    let sc_st: const u8[:] = if sc_idx >= 0 { gfork_mem::sdlc_str(st, st.entities[sc_idx].status) } else { "" };
                    if sc_st == "KILLED" || sc_st == "DROPPED" {
                        eprint("gmem sdlc merge: fail-closed (STALE_VERIFY: upstream ", sc, " is ", sc_st, "; update deps or revive)");
                    } else if sc.len > 0 {
                        eprint("gmem sdlc merge: fail-closed (STALE_VERIFY: upstream ", sc, " updated; re-verify required)");
                    } else {
                        eprint("gmem sdlc merge: fail-closed (STALE_VERIFY: receipt invalidated; re-verify required)");
                    }
                } else {
                    eprint("gmem sdlc merge: fail-closed (requires fresh independent VERIFIED pass with 0 mutants)");
                }
                return 1;
            }
            ev.kind.append("REQ");
            ev.status.append("MERGED");
            ev.spec_hash.append(sh);
        } else if sub == "friction" {
            ev.kind.append("FRICTION");
            ev.id.clear(); format(ev.id, "friction:", s_id[..], ":", gfork_mem::sdlc_now_ms() & 0xFFFF);
            ev.status.append("PROPOSED");
            ev.deps.append(s_id[..]);
            ev.edge.append("BLOCKS");
            ev.title.append(if s_title.len > 0 { s_title[..] } else { "Implementor friction" });
            ev.summary.append(if s_summary.len > 0 { s_summary[..] } else if pos.len > 1 { pos[1] } else { "Blocker logged" });
            ev.prev.clear();
        } else { // resolve
            let rkind = gfork_mem::sdlc_str(st, st.entities[idx].kind);
            ev.kind.append(rkind);
            ev.status.append(gfork_mem::sdlc_str(st, st.entities[idx].status));
            ev.prev.clear(); ev.prev.append("*");
            ev.summary.append(if s_summary.len > 0 { s_summary[..] } else if pos.len > 1 { pos[1] } else { gfork_mem::sdlc_str(st, st.entities[idx].summary) });
            if rkind == "CHARTER" {
                ev.has_weights = true;
                ev.weights = st.active_charter.weights;
                if s_weights.len > 0 && !parse_weights_csv(s_weights[..], ev.weights) {
                    eprint("gmem sdlc resolve: invalid --weights (expected 5 floats summing to 1.0 with w_safety >= 0.20)");
                    return 1;
                }
                ev.max_wip = if s_max_wip > 0 { s_max_wip } else { st.active_charter.max_wip };
                ev.max_vq = if s_max_vq > 0 { s_max_vq } else { st.active_charter.max_vq };
                ev.auto_cont = st.active_charter.auto_cont;
                ev.phase_sync = st.active_charter.phase_sync;
                ev.title.append(if s_title.len > 0 { s_title[..] } else { gfork_mem::sdlc_str(st, st.active_charter.title) });
            }
        }
        var eh: u8[>..] = [];
        if !gfork_mem::sdlc_emit_inbox(root_dir, ev, eh) { return 1; }
        if !gfork_mem::sdlc_load_state(root_dir, st) { return 1; }
        let nidx = gfork_mem::sdlc_find_entity(st, s_id[..]);
        let econe_s: const u8[:] = if nidx >= 0 { gfork_mem::sdlc_str(st, st.entities[nidx].cone) } else { "" };
        let erew_n:  i64         = if nidx >= 0 { st.entities[nidx].rework } else { 0 };
        var seal_hx:   u8[>..] = [];
        var claim_adv: u8[>..] = [];
        if sub == "claim" || sub == "submit" {
            let _ = gfork_mem::sdlc_meta_seal_pre(root_dir, s_id[..], econe_s, erew_n, st.open_c0_friction, seal_hx);
            if sub == "claim" {
                let _ = gfork_mem::sdlc_write_worker_identity(root_dir, act_s, s_id[..],
                                                              gfork_mem::sdlc_infer_lane(econe_s));
                var lsnap_c = gfork_mem::SdlcLocksSnapshot {};
                var lhit_c = false;
                let _ = gfork_mem::sdlc_load_locked_cones_cached(root_dir, lsnap_c, lhit_c);
                var cw_c = gfork_mem::ConsultantWeights {};
                let _ = gfork_mem::sdlc_meta_load_weights(root_dir, cw_c);
                gfork_mem::sdlc_meta_format_advisory(cw_c, s_id[..], econe_s, erew_n, st.open_c0_friction, claim_adv);
            }
        } else if sub == "friction" {
            let is_ht = s_by[..] == "human" || s_teach.len > 0;
            let _ = gfork_mem::sdlc_append_episode(root_dir, "friction", s_id[..],
                if nidx >= 0 { gfork_mem::sdlc_str(st, st.entities[nidx].stage) } else { "friction" },
                "FRICTION", if is_ht { 3 } else { 0 }, s_teach[..], st.active_charter.rev, st.mmr_root);
            let _ = gfork_mem::sdlc_meta_settle_post(root_dir, s_id[..], econe_s, erew_n, st.open_c0_friction,
                                                     1, gfork_mem::BLAME_VERDICT, is_ht, seal_hx);
        } else if sub == "verify" || sub == "merge" {
            let _ = gfork_mem::sdlc_append_episode(root_dir, sub, s_id[..],
                if nidx >= 0 { gfork_mem::sdlc_str(st, st.entities[nidx].stage) } else { "" },
                ev.status[..], 0, s_teach[..], st.active_charter.rev, st.mmr_root);
            let is_fail = sub == "verify" && (!s_pass || s_mutants > 0);
            let bm: u32 = if s_mutants > 0 { gfork_mem::BLAME_MUTANT } else if is_fail { gfork_mem::BLAME_VERDICT } else { 0 };
            let _ = gfork_mem::sdlc_meta_settle_post(root_dir, s_id[..], econe_s, erew_n, st.open_c0_friction,
                                                     if is_fail { 1 } else { 0 }, bm,
                                                     s_teach.len > 0 || s_by[..] == "human", seal_hx);
            if sub == "merge" {
                let _ = gfork_mem::sdlc_clear_worker_identity(root_dir, s_id[..]);
                let _ = gfork_mem::sdlc_meta_note_merge(root_dir);
                var sroot_m: u8[>..] = [];
                let ok_srm = gfork_mem::sdlc_resolve_state_root(root_dir, sroot_m);
                var cas_p: u8[>..] = [];
                fs::join(cas_p, if ok_srm { sroot_m[..] } else { root_dir }, ".gfork/cas");
                if cas_dir_exceeds_bytes(cas_p[..], 2147483648) {
                    var gbin_gc: u8[>..] = [];
                    if resolve_goose_bin_opt(gbin_gc) {
                        let gbin_s: const u8[:] = gbin_gc[..];
                        let _ = proc::run([gbin_s, "store", "gc", if ok_srm { sroot_m[..] } else { root_dir }, "--max-bytes", "2G"], "", "", 30000);
                    }
                }
            }
        }
        var merge_radar: u8[>..] = [];
        var claim_blast: u8[>..] = [];
        if sub == "merge" && nidx >= 0 {
            gfork_mem::sdlc_format_merge_radar(root_dir, st, nidx, merge_radar);
        } else if sub == "claim" && econe_s.len > 0 {
            let _ = gfork_mem::sdlc_append_blast_tests(root_dir, econe_s, claim_blast);
        }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"", sub, "\",\"id\":");
            json::format_string(out_s, ev.id[..]);
            format(out_s, ",\"status\":\"", ev.status[..], "\",\"ev_hash\":\"", eh[..], "\"");
            if claim_adv.len > 0 {
                out_s.append(",\"advisory\":");
                json::format_string(out_s, claim_adv[..]);
            }
            if claim_blast.len > 0 {
                out_s.append(",\"blast_tests\":");
                json::format_string(out_s, claim_blast[..]);
            }
            if merge_radar.len > 0 {
                out_s.append(",\"radar\":");
                json::format_string(out_s, merge_radar[..]);
            }
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc ", sub, ": ", ev.id[..], " -> ", ev.status[..], "\n");
            if claim_adv.len > 0 {
                format(out_s, "  advisory: ", claim_adv[..], "\n");
            }
            if claim_blast.len > 0 {
                format(out_s, "  ", claim_blast[..], "\n");
            }
            if merge_radar.len > 0 {
                out_s.append(merge_radar[..]);
            }
        }
        return 0;
    }
    if sub == "charter" {
        let csub: const u8[:] = if pos.len > 0 { pos[0] } else { "show" };
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { return 1; }
        if csub == "show" {
            let cr = st.active_charter;
            var ahx: u8[>..] = [];
            let _ = gfork_mem::sdlc_agents_prose_hash(root_dir, ahx);
            if as_json {
                format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"charter\",\"rev\":", cr.rev,
                       ",\"max_wip\":", cr.max_wip, ",\"max_verify_queue\":", cr.max_vq,
                       ",\"auto_continue\":", if cr.auto_cont { "true" } else { "false" },
                       ",\"weights\":[", cr.weights.w_simplicity, ",", cr.weights.w_perf_enabler, ",",
                       cr.weights.w_safety, ",", cr.weights.w_gen_reuse, ",", cr.weights.w_dx, "],\"agents_hash\":");
                json::format_string(out_s, ahx[..]);
                out_s.append(",\"summary\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, cr.summary));
                out_s.append("}\n");
            } else {
                format(out_s, "CHARTER rev=", cr.rev, " wip=", cr.max_wip, "/", cr.max_vq,
                       " auto_continue=", cr.auto_cont, " agents_hash=", ahx[..], "\n  ",
                       gfork_mem::sdlc_str(st, cr.summary), "\n");
            }
            return 0;
        }
        if csub == "history" {
            if as_json {
                out_s.append("{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"charter_history\",\"revs\":[");
                for k in 0..st.charter_revs.len {
                    if k > 0 { out_s.push(','); }
                    let r = st.charter_revs[k];
                    format(out_s, "{\"rev\":", r.rev, ",\"actor\":");
                    json::format_string(out_s, gfork_mem::sdlc_str(st, r.actor));
                    out_s.append(",\"summary\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, r.summary));
                    out_s.push('}');
                }
                out_s.append("]}\n");
            } else {
                for r in st.charter_revs {
                    format(out_s, "  rev ", r.rev, " (", gfork_mem::sdlc_str(st, r.actor), "): ",
                           gfork_mem::sdlc_str(st, r.summary), "\n");
                }
            }
            return 0;
        }
        if csub == "set" || csub == "amend" || csub == "rollback" {
            // OWASP ASI06 UserAuthored write barrier!
            if s_by[..] != "human" {
                eprint("gmem sdlc charter ", csub, ": REJECTED by OWASP ASI06 UserAuthored barrier (pass --by human)");
                return 1;
            }
            var ev = gfork_mem::SdlcEvent {
                rev:         st.active_charter.rev + 1,
                hlc:         sdlc_next_hlc(st),
                weights:     st.active_charter.weights,
                has_weights: true,
                max_wip:     if s_max_wip > 0 { s_max_wip } else { st.active_charter.max_wip },
                max_vq:      if s_max_vq > 0 { s_max_vq } else { st.active_charter.max_vq },
                auto_cont:   st.active_charter.auto_cont,
                phase_sync:  st.active_charter.phase_sync,
            };
            ev.kind.append("CHARTER");
            ev.id.append("charter:main");
            ev.status.append("CONTRACTED");
            ev.actor.append(if s_actor.len > 0 { s_actor[..] } else { "human" });
            ev.tier.append("user");
            ev.prev.append(gfork_mem::sdlc_str(st, st.active_charter.ev_hash));
            ev.title.append("Gfork Project Charter");
            if csub == "rollback" {
                if pos.len < 2 { eprint("gmem sdlc charter rollback --by human <rev>"); return 2; }
                let target_r, ok_r = parse_int(pos[1]);
                if !ok_r || target_r < 1 { eprint("invalid rev"); return 2; }
                var found_r: i64 = -1;
                for k in 0..st.charter_revs.len { if st.charter_revs[k].rev == target_r { found_r = k; break; } }
                if found_r < 0 { eprint("charter rev not found: ", target_r); return 1; }
                let src_r = st.charter_revs[found_r];
                ev.summary.append(gfork_mem::sdlc_str(st, src_r.summary));
                ev.weights = src_r.weights;
                ev.max_wip = src_r.max_wip;
                ev.max_vq = src_r.max_vq;
            } else {
                if s_weights.len > 0 && !parse_weights_csv(s_weights[..], ev.weights) {
                    eprint("gmem sdlc charter: invalid --weights (expected 5 floats in [0,1] with w_safety >= 0.20)");
                    return 1;
                }
                let txt: const u8[:] = if s_summary.len > 0 { s_summary[..] } else if pos.len > 1 { pos[1] } else { "" };
                let cur_sum = gfork_mem::sdlc_str(st, st.active_charter.summary);
                if csub == "amend" && cur_sum.len > 0 && txt.len > 0 {
                    format(ev.summary, cur_sum, " | ", txt);
                } else if txt.len > 0 {
                    ev.summary.append(txt);
                } else {
                    ev.summary.append(cur_sum);
                }
            }
            ev.teach.append(s_teach[..]);
            var eh: u8[>..] = [];
            if !gfork_mem::sdlc_emit_inbox(root_dir, ev, eh) {
                eprint("gmem sdlc charter: rejected by barrier");
                return 1;
            }
            if !gfork_mem::sdlc_load_state(root_dir, st) {
                eprint("gmem sdlc charter: reload failed");
                return 1;
            }
            let _ = gfork_mem::sdlc_append_episode(root_dir, "charter", "charter:main", "charter",
                                                   csub, 3, s_teach[..], st.active_charter.rev, st.mmr_root);
            let _ = gfork_mem::sdlc_meta_record_teach(root_dir);
            if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"charter\",\"rev\":", st.active_charter.rev, "}\n"); }
            else { format(out_s, "gmem sdlc charter ", csub, ": rev=", st.active_charter.rev, "\n"); }
            return 0;
        }
        eprint("gmem sdlc charter: expected show|set|amend|history|rollback");
        return 2;
    }
    if sub == "fold" || sub == "apply" {
        var fres = gfork_mem::FoldResult {};
        let is_human = s_by[..] == "human";
        if s_accept.len == 0 && pos.len > 0 { s_accept.append(pos[0]); }
        let ok = gfork_mem::sdlc_fold(root_dir, s_accept[..], s_skip[..], s_kill[..], s_teach[..],
                                      s_actor[..], is_human, s_out_plan[..], fres,
                                      s_supersede[..], s_force_overlap);
        // Never seal fake outcome=0 on clean `apply` before execution! Only record teach anchor on clean accept,
        // and settle real `outcome=1` on failed folds or explicit dropped/killed IDs (with real cone lookup!).
        let has_teach_flag = is_human || s_teach.len > 0;
        var f_st = gfork_mem::SdlcState {};
        let f_loaded = gfork_mem::sdlc_load_state(root_dir, f_st);
        var settled_any_neg = false;
        if !ok {
            var f_sh: u8[>..] = [];
            let f_tid: const u8[:] = if s_accept.len > 0 { s_accept[..] } else if s_skip.len > 0 { s_skip[..] } else { "fold" };
            let _ = gfork_mem::sdlc_meta_settle_post(root_dir, f_tid, "", 0, if f_loaded { f_st.open_c0_friction } else { 0 },
                                                     1, gfork_mem::BLAME_VERDICT, has_teach_flag, f_sh);
            settled_any_neg = true;
        } else {
            var neg_csv: u8[>..] = [];
            if s_skip.len > 0 { neg_csv.append(s_skip[..]); }
            if s_kill.len > 0 {
                if neg_csv.len > 0 { neg_csv.push(','); }
                neg_csv.append(s_kill[..]);
            }
            if neg_csv.len > 0 {
                each_split(neg_csv[..], ',') { raw_nid =>
                    let nid = trim(raw_nid);
                    if nid.len > 0 {
                        var n_cone: u8[>..] = [];
                        var n_rew:  i64     = 0;
                        if f_loaded {
                            let ni = gfork_mem::sdlc_find_entity(f_st, nid);
                            if ni >= 0 {
                                n_cone.append(gfork_mem::sdlc_str(f_st, f_st.entities[ni].cone));
                                n_rew = f_st.entities[ni].rework;
                            }
                        }
                        var f_sh: u8[>..] = [];
                        let _ = gfork_mem::sdlc_meta_settle_post(root_dir, nid, n_cone[..], n_rew,
                            if f_loaded { f_st.open_c0_friction } else { 0 }, 1, 0, has_teach_flag, f_sh);
                        settled_any_neg = true;
                    }
                };
            }
            if has_teach_flag && !settled_any_neg {
                let _ = gfork_mem::sdlc_meta_record_teach(root_dir);
            }
        }
        if as_json {
            format(out_s, "{\"ok\":", if ok { "true" } else { "false" },
                   ",\"verb\":\"sdlc\",\"sub\":\"", sub, "\",\"accepted\":", fres.accepted,
                   ",\"skipped\":", fres.skipped, ",\"killed\":", fres.killed,
                   ",\"superseded\":", fres.superseded, ",\"deduped\":", fres.deduped,
                   ",\"overlap_warnings\":", fres.overlap_warnings, ",\"overlap_blocked\":", fres.overlap_blocked,
                   ",\"revival_err\":", fres.revival_err,
                   ",\"plan_ok\":", if fres.plan_ok { "true" } else { "false" },
                   ",\"episode_ok\":", if fres.episode_ok { "true" } else { "false" }, ",\"msg\":");
            json::format_string(out_s, fres.msg[..]);
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc ", sub, ": ", if ok { "PASS" } else { "FAIL" },
                   " accepted=", fres.accepted, " dropped=", fres.skipped + fres.killed,
                   " superseded=", fres.superseded, " deduped=", fres.deduped,
                   " overlap_warnings=", fres.overlap_warnings, " plan_ok=", fres.plan_ok, " ", fres.msg[..], "\n");
        }
        return if ok { 0 } else { 1 };
    }
    if sub == "drop" || sub == "kill" {
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        let why: const u8[:] = if s_reason.len > 0 { s_reason[..] } else if s_summary.len > 0 { s_summary[..] } else { s_teach[..] };
        var dh:   u8[>..] = [];
        var derr: u8[>..] = [];
        let ok = gfork_mem::sdlc_drop(root_dir, s_id[..], why, s_actor[..], s_by[..] == "human", dh, derr);
        if !ok { eprint(derr[..]); return 1; }
        var d_st = gfork_mem::SdlcState {};
        var d_cone: u8[>..] = [];
        var d_rew:  i64     = 0;
        var d_fric: i64     = 0;
        if gfork_mem::sdlc_load_state(root_dir, d_st) {
            d_fric = d_st.open_c0_friction;
            let di = gfork_mem::sdlc_find_entity(d_st, s_id[..]);
            if di >= 0 {
                d_cone.append(gfork_mem::sdlc_str(d_st, d_st.entities[di].cone));
                d_rew = d_st.entities[di].rework;
            }
        }
        var d_sh: u8[>..] = [];
        let _ = gfork_mem::sdlc_meta_settle_post(root_dir, s_id[..], d_cone[..], d_rew, d_fric, 1, 0,
                                                 s_by[..] == "human" || s_teach.len > 0, d_sh);
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"drop\",\"id\":");
            json::format_string(out_s, s_id[..]);
            format(out_s, ",\"status\":\"DROPPED\",\"ev_hash\":\"", dh[..], "\"");
            if derr.len > 0 {
                out_s.append(",\"warning\":");
                json::format_string(out_s, derr[..]);
            }
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc drop: ", s_id[..], " -> DROPPED (", dh[..12], ")\n");
            if derr.len > 0 { format(out_s, "  ", derr[..], "\n"); }
        }
        return 0;
    }
    if sub == "revive" {
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        let why: const u8[:] = if s_reason.len > 0 { s_reason[..] } else if s_summary.len > 0 { s_summary[..] } else { s_teach[..] };
        var rh:   u8[>..] = [];
        var rerr: u8[>..] = [];
        let ok = gfork_mem::sdlc_revive(root_dir, s_id[..], why, s_actor[..], s_by[..] == "human", rh, rerr);
        if !ok { eprint(rerr[..]); return 1; }
        if s_by[..] == "human" || s_teach.len > 0 {
            let _ = gfork_mem::sdlc_meta_record_teach(root_dir);
        }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"revive\",\"id\":");
            json::format_string(out_s, s_id[..]);
            format(out_s, ",\"status\":\"", if s_by[..] == "human" { "CONTRACTED" } else { "PROPOSED" },
                   "\",\"ev_hash\":\"", rh[..], "\"}\n");
        } else {
            format(out_s, "gmem sdlc revive: ", s_id[..], " -> ",
                   if s_by[..] == "human" { "CONTRACTED" } else { "PROPOSED" }, " (", rh[..12], ")\n");
        }
        return 0;
    }
    if sub == "hook" {
        // `53A-WAKE-HOOK` + `53C-AGENT-GUARD-HYGIENE`: Pure-Goose Antigravity / Claude Code stdio JSON hook handler:
        //   - `PreToolUse`: deterministic boundary gate (locked CLAIMED/IMPL_SUBMITTED cones, secret files, destructive deletes)
        //   - `UserPromptSubmit`: JIT cone-matched LESSON/KILL restatement (<= 3 rules, 0 tok on miss)
        //   - `SessionStart`/`PreInvocation`/`PostCompact`: O(delta) <=256 KiB tail-read wake + CMU compaction-thrash halt
        var raw_in: u8[>..] = [];
        var ln_buf: u8[>..] = [];
        var truncated_in = false;
        while read_line(ln_buf) {
            raw_in.append(ln_buf[..]);
            raw_in.push('\n');
            ln_buf.clear();
            if raw_in.len > 4194304 { truncated_in = true; break; }
        }
        if truncated_in {
            if find_bytes(raw_in[..], "PreToolUse") >= 0 {
                emit_pretool_deny("PreToolUse blocked: hook payload exceeded 4 MiB safety limit", out_s);
                return 0;
            }
            out_s.append("{}\n"); return 0;
        }
        let body = trim(raw_in[..]);
        if body.len < 2 || body[0] != '{' { out_s.append("{}\n"); return 0; }
        var ev_name:  u8[>..] = [];
        var h_cwd:    u8[>..] = [];
        var h_tp:     u8[>..] = [];
        var h_art:    u8[>..] = [];
        var h_cid:    u8[>..] = [];
        var h_last:   u8[>..] = [];
        var h_prompt: u8[>..] = [];
        var h_tool:   u8[>..] = [];
        // Collect ALL path/command keys seen in `toolInput` (`NUL`-delimited) so duplicate/secondary keys cannot mask `.env` or `rm -rf`!
        var h_tpaths: u8[>..] = [];
        var h_cmds:   u8[>..] = [];
        var h_actor:  u8[>..] = [];
        var h_ticket: u8[>..] = [];
        var h_inv:    i64     = 0;
        var jr = json::reader(body);
        var jtmp: u8[>..] = [];
        json::each_member(jr) { k =>
            let pk = json::peek(jr);
            if k == "hookEventName" && pk == '"' { jtmp.clear(); ev_name.clear(); ev_name.append(json::read_string(jr, jtmp)); }
            else if k == "cwd" && pk == '"' { jtmp.clear(); h_cwd.clear(); h_cwd.append(json::read_string(jr, jtmp)); }
            else if k == "transcriptPath" && pk == '"' { jtmp.clear(); h_tp.clear(); h_tp.append(json::read_string(jr, jtmp)); }
            else if k == "artifactDirectoryPath" && pk == '"' { jtmp.clear(); h_art.clear(); h_art.append(json::read_string(jr, jtmp)); }
            else if k == "conversationId" && pk == '"' { jtmp.clear(); h_cid.clear(); h_cid.append(json::read_string(jr, jtmp)); }
            else if k == "lastUserInput" && pk == '"' { jtmp.clear(); h_last.clear(); h_last.append(json::read_string(jr, jtmp)); }
            else if k == "prompt" && pk == '"' { jtmp.clear(); h_prompt.clear(); h_prompt.append(json::read_string(jr, jtmp)); }
            else if (k == "toolName" || k == "tool_name") && pk == '"' { jtmp.clear(); h_tool.clear(); h_tool.append(json::read_string(jr, jtmp)); }
            else if k == "actor" && pk == '"' { jtmp.clear(); h_actor.clear(); h_actor.append(json::read_string(jr, jtmp)); }
            else if (k == "ticketId" || k == "ticket_id") && pk == '"' { jtmp.clear(); h_ticket.clear(); h_ticket.append(json::read_string(jr, jtmp)); }
            else if (k == "toolInput" || k == "tool_input") && pk == '{' {
                json::each_member(jr) { tk =>
                    let tpk = json::peek(jr);
                    if (tk == "path" || tk == "file_path" || tk == "filePath" || tk == "Path" ||
                        tk == "TargetFile" || tk == "AbsolutePath" || tk == "target_file" ||
                        tk == "notebook_path" || tk == "destination" || tk == "new_path") && tpk == '"' {
                        jtmp.clear();
                        let ps = json::read_string(jr, jtmp);
                        if ps.len > 0 { h_tpaths.append(ps); h_tpaths.push(0); }
                    } else if (tk == "command" || tk == "CommandLine" || tk == "cmd") && tpk == '"' {
                        jtmp.clear();
                        let cs = json::read_string(jr, jtmp);
                        if cs.len > 0 { h_cmds.append(cs); h_cmds.push(0); }
                    } else { json::skip(jr); }
                };
            }
            else if k == "invocationNum" && (pk == '-' || (pk >= '0' && pk <= '9')) { h_inv = json::read_int(jr); }
            else { json::skip(jr); }
        };
        if !json::finish(jr) { out_s.append("{}\n"); return 0; }
        var repo_r: u8[>..] = [];
        if h_cwd.len > 0 { repo_r.append(h_cwd[..]); } else { repo_r.append(root_dir); }

        // 1. Deterministic `PreToolUse` boundary gate (runs even without `.gfork/sdlc.jsonl` for secrets/rm -rf!).
        if ev_name[..] == "PreToolUse" {
            var pp:     i64     = 0;
            var tp_can: u8[>..] = [];
            while pp < h_tpaths.len {
                let z = find_byte(h_tpaths[pp..], 0);
                let pe = if z < 0 { h_tpaths.len } else { pp + z };
                let tp_one = h_tpaths[pp..pe];
                canonicalize_slash_path(tp_one, tp_can);
                if tp_one.len > 0 && (is_forbidden_hook_path(tp_one) || is_forbidden_hook_path(tp_can[..])) {
                    var rsn: u8[>..] = [];
                    format(rsn, "PreToolUse blocked: forbidden secret filename (", tp_one, ")");
                    emit_pretool_deny(rsn[..], out_s);
                    return 0;
                }
                pp = if z < 0 { h_tpaths.len } else { pe + 1 };
            }
            var cp: i64 = 0;
            while cp < h_cmds.len {
                let z = find_byte(h_cmds[cp..], 0);
                let ce = if z < 0 { h_cmds.len } else { cp + z };
                let cmd_one = h_cmds[cp..ce];
                if cmd_one.len > 0 && is_destructive_shell_cmd(cmd_one) {
                    emit_pretool_deny("PreToolUse blocked: destructive delete/reset command requires explicit human confirmation", out_s);
                    return 0;
                }
                cp = if z < 0 { h_cmds.len } else { ce + 1 };
            }
            if is_hook_write_tool(h_tool[..]) && h_tpaths.len > 0 {
                var locks0 = gfork_mem::SdlcLocksSnapshot {};
                var cache_hit0 = false;
                if !gfork_mem::sdlc_load_locked_cones_cached(repo_r[..], locks0, cache_hit0) {
                    emit_pretool_deny("PreToolUse blocked: corrupt or unreadable .gfork/sdlc.jsonl (fail-closed)", out_s);
                    return 0;
                }
                if locks0.id.len > 0 {
                    var sroot_pt: u8[>..] = [];
                    let _ = gfork_mem::sdlc_resolve_state_root(repo_r[..], sroot_pt);
                    var wt_act0: u8[>..] = []; var wt_tid0: u8[>..] = []; var wt_ln0: u8[>..] = [];
                    var is_linked_wt0 = false;
                    let has_wt0 = gfork_mem::sdlc_read_worker_identity(repo_r[..], wt_act0, wt_tid0, wt_ln0, is_linked_wt0);
                    var eff_actor: u8[>..] = [];
                    if h_actor.len > 0 { eff_actor.append(h_actor[..]); }
                    else if env("GMEM_ACTOR", eff_actor) && eff_actor.len > 0 {}
                    else if has_wt0 && wt_act0.len > 0 { eff_actor.append(wt_act0[..]); }
                    var eff_ticket: u8[>..] = [];
                    if h_ticket.len > 0 { eff_ticket.append(h_ticket[..]); }
                    else if env("GMEM_TICKET", eff_ticket) && eff_ticket.len > 0 {}
                    else if has_wt0 && wt_tid0.len > 0 { eff_ticket.append(wt_tid0[..]); }
                    var wp:    i64     = 0;
                    var rel_p: u8[>..] = [];
                    while wp < h_tpaths.len {
                        let z = find_byte(h_tpaths[wp..], 0);
                        let we = if z < 0 { h_tpaths.len } else { wp + z };
                        let tp_one = h_tpaths[wp..we];
                        if normalize_hook_path_any_wt(repo_r[..], sroot_pt[..], tp_one, rel_p) {
                            for li in 0..locks0.id.len {
                                let es = gfork_mem::sdlc_locks_str(locks0, locks0.status[li]);
                                let ec = gfork_mem::sdlc_locks_str(locks0, locks0.cone[li]);
                                if !cone_matches_path(ec, rel_p[..]) { continue; }
                                let eid = gfork_mem::sdlc_locks_str(locks0, locks0.id[li]);
                                let eact = gfork_mem::sdlc_locks_str(locks0, locks0.actor[li]);
                                let blocked =
                                    (eff_ticket.len > 0 && eff_ticket[..] != eid) ||
                                    (eff_actor.len > 0 && eact.len > 0 && eff_actor[..] != eact) ||
                                    (eff_actor.len == 0 && eff_ticket.len == 0 && (is_linked_wt0 || (eact.len > 0 && eact != "implementor")));
                                if blocked {
                                    var rsn: u8[>..] = [];
                                    format(rsn, "PreToolUse blocked: ", rel_p[..], " is in locked ", es,
                                           " cone of [", eid, "] (owner=", eact, ")");
                                    emit_pretool_deny(rsn[..], out_s);
                                    return 0;
                                }
                            }
                        }
                        wp = if z < 0 { h_tpaths.len } else { we + 1 };
                    }
                }
            }
            out_s.append("{}\n");
            return 0;
        }

        // 1b. `PreInvocation` (`h_inv > 0`): O(1) 64B `mmr.tip` zero-poll research/peer delta bus (`0` tok when unchanged!).
        // Updates ONLY `delta_mmr` (preserving `mmr` untouched for CMU compaction-thrash detection!).
        if ev_name[..] == "PreInvocation" && h_inv > 0 {
            var sr_pi: u8[>..] = [];
            let ok_spi = gfork_mem::sdlc_resolve_state_root(repo_r[..], sr_pi);
            var pi_sc: u8[>..] = []; var pi_st: u8[>..] = [];
            var ws_p = HookWakeState {};
            if hook_wake_paths(h_art[..], if ok_spi { sr_pi[..] } else { repo_r[..] }, h_cid[..], pi_sc, pi_st) &&
               hook_wake_load(pi_st[..], ws_p) {
                let base_dmmr: const u8[:] = if ws_p.delta_mmr.len == 16 { ws_p.delta_mmr[..] } else { ws_p.mmr[..] };
                if base_dmmr.len == 16 {
                    var wa_p: u8[>..] = []; var wt_p: u8[>..] = []; var wl_p: u8[>..] = []; var wlk_p = false;
                    let _ = gfork_mem::sdlc_read_worker_identity(repo_r[..], wa_p, wt_p, wl_p, wlk_p);
                    var dmsg: u8[>..] = []; var new_mmr: u8[>..] = [];
                    if gfork_mem::sdlc_format_mmr_delta(repo_r[..], base_dmmr, wt_p[..], "", dmsg, new_mmr) && dmsg.len > 0 {
                        ws_p.delta_mmr.clear();
                        ws_p.delta_mmr.append(new_mmr[..]);
                        hook_wake_save(pi_sc[..], pi_st[..], ws_p);
                        out_s.append("{\"injectSteps\":[{\"systemMessage\":{\"systemMessage\":");
                        json::format_string(out_s, dmsg[..]);
                        out_s.append("}}]}\n");
                        return 0;
                    }
                }
            }
            out_s.append("{}\n");
            return 0;
        }
        var sroot_h: u8[>..] = [];
        if !gfork_mem::sdlc_resolve_state_root(repo_r[..], sroot_h) { out_s.append("{}\n"); return 0; }
        var sdlc_f: u8[>..] = [];
        fs::join(sdlc_f, sroot_h[..], ".gfork/sdlc.jsonl");
        if !file_exists(sdlc_f[..]) { out_s.append("{}\n"); return 0; }
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(repo_r[..], st) { out_s.append("{}\n"); return 0; }

        // 2. `UserPromptSubmit`: Word-boundary stopword-filtered JIT LESSON / KILL restatement (<= 3 rules, 0 tok on miss).
        if ev_name[..] == "UserPromptSubmit" {
            let qp = trim(if h_prompt.len > 0 { h_prompt[..] } else { h_last[..] });
            if qp.len == 0 { out_s.append("{}\n"); return 0; }
            var r_idxs:   i64[>..] = [];
            var r_scores: i64[>..] = [];
            for ei in 0..st.entities.len {
                let e = st.entities[ei];
                let ek = gfork_mem::sdlc_str(st, e.kind);
                let es = gfork_mem::sdlc_str(st, e.status);
                if ek != "LESSON" && ek != "KILL" && es != "KILLED" && es != "DROPPED" { continue; }
                let sc = jit_rule_score(qp, gfork_mem::sdlc_str(st, e.id),
                                        gfork_mem::sdlc_str(st, e.cone),
                                        gfork_mem::sdlc_str(st, e.title),
                                        gfork_mem::sdlc_str(st, e.summary));
                if sc >= 4 {
                    r_idxs.push(ei);
                    r_scores.push(sc);
                }
            }
            var top_r: i64[>..] = [];
            wake_select_top(r_idxs[..], r_scores[..], 3, top_r);
            if top_r.len == 0 { out_s.append("{}\n"); return 0; }
            var jmsg: u8[>..] = [];
            jmsg.append("[gmem JIT rules]\n");
            for ri in top_r {
                let e = st.entities[ri];
                let ek = gfork_mem::sdlc_str(st, e.kind);
                let es = gfork_mem::sdlc_str(st, e.status);
                let tag: const u8[:] = if es == "KILLED" || ek == "KILL" { "KILL" }
                                       else if es == "DROPPED" { "DROPPED" }
                                       else { "LESSON" };
                let sum_s = gfork_mem::sdlc_str(st, e.summary);
                let cap_s = gfork_mem::utf8_floor_cut(sum_s, 120);
                format(jmsg, "- [", tag, "] ", gfork_mem::sdlc_str(st, e.title), ": ", sum_s[..cap_s], "\n");
            }
            out_s.append("{\"hookSpecificOutput\":{\"hookEventName\":\"UserPromptSubmit\",\"additionalContext\":");
            json::format_string(out_s, jmsg[..]);
            out_s.append("},\"injectSteps\":[{\"systemMessage\":{\"systemMessage\":");
            json::format_string(out_s, jmsg[..]);
            out_s.append("}}]}\n");
            return 0;
        }

        // 3. Load persisted hook state (`ckpt`, `rev`, `tp_off`, `mmr`, `delta_mmr`, `gdiff`, `thrash`) BEFORE reading transcript!
        let cur_rev = st.active_charter.rev;
        var sc_dir: u8[>..] = [];
        var st_p:   u8[>..] = [];
        var ws = HookWakeState {};
        if hook_wake_paths(h_art[..], sroot_h[..], h_cid[..], sc_dir, st_p) {
            let _ = hook_wake_load(st_p[..], ws);
        }
        let prev_ckpt = ws.ckpt;
        let prev_rev = ws.rev;
        let prev_tp_off = ws.tp_off;
        let prev_thrash = ws.thrash;
        let prev_mmr:   const u8[:] = ws.mmr[..];
        let prev_gdiff: const u8[:] = ws.gdiff[..];

        // 4. O(delta) <=256 KiB tail-read of `transcriptPath` (handles rotation, unchanged size, & short reads!).
        var ckpt:       i64 = if prev_ckpt >= 0 { prev_ckpt } else { 0 };
        var new_tp_off: i64 = if prev_tp_off >= 0 { prev_tp_off } else { 0 };
        var rotated = false;
        if h_tp.len > 0 {
            var tp_sz: i64 = 0;
            var tp_mt: i64 = 0;
            var tp_k:  u8  = 0;
            if stat_raw(h_tp[..], tp_sz, tp_mt, tp_k) && tp_k == 1 {
                let cap_tail: i64 = 262144;
                rotated = prev_tp_off >= 0 && tp_sz < prev_tp_off;
                let incremental = !rotated && prev_tp_off >= 0 && prev_ckpt >= 0;
                if incremental && tp_sz == prev_tp_off {
                    // Unchanged transcript size: zero file I/O!
                } else {
                    var start_off: i64 = 0;
                    if incremental {
                        let delta_sz = tp_sz - prev_tp_off;
                        start_off = if delta_sz <= cap_tail - 32 {
                            if prev_tp_off > 32 { prev_tp_off - 32 } else { 0 }
                        } else {
                            tp_sz - cap_tail
                        };
                    } else {
                        ckpt = 0;
                        start_off = if tp_sz > cap_tail { tp_sz - cap_tail } else { 0 };
                    }
                    let want_len = tp_sz - start_off;
                    if want_len > 0 {
                        var tp_raw: u8[>..] = [];
                        let got = read_file(h_tp[..], start_off, min(want_len, cap_tail), tp_raw);
                        if got > 0 {
                            var sp: i64 = 0;
                            while sp < tp_raw.len {
                                let h1 = find(tp_raw[sp..], "\"type\":\"CHECKPOINT\"");
                                let h2 = find(tp_raw[sp..], "\"type\": \"CHECKPOINT\"");
                                let hit = if h1 >= 0 && (h2 < 0 || h1 < h2) { h1 } else { h2 };
                                if hit < 0 { break; }
                                let hit_len: i64 = if h1 >= 0 && hit == h1 { 19 } else { 20 };
                                let abs_end = start_off + sp + hit + hit_len;
                                if !incremental || abs_end > prev_tp_off {
                                    ckpt += 1;
                                }
                                sp += hit + hit_len;
                            }
                            new_tp_off = start_off + got;
                        }
                    } else {
                        new_tp_off = tp_sz;
                    }
                }
            }
        }

        let ltrim = trim(h_last[..]);
        let reason: const u8[:] =
            if ev_name[..] == "SessionStart" { "sessionstart" }
            else if ev_name[..] == "PostCompact" { "postcompact" }
            else if rotated && ckpt > 0 { "post_compaction" }
            else if prev_ckpt >= 0 && ckpt > prev_ckpt { "post_compaction" }
            else if has_cmd_prefix_ci(ltrim, "/compact") { "compact_command" }
            else if prev_rev >= 0 && cur_rev > prev_rev { "charter_updated" }
            else if prev_ckpt < 0 && ckpt > 0 { "post_compaction" }
            else { "" };

        // 5. CMU `arXiv:2612.29384` Compaction-Thrash Monitor:
        //    Only refresh `(mmr, gdiff)` baseline on `SessionStart`, `is_compact_ev`, or first init —
        //    never clobbering baseline or spawning `git` on ordinary non-compact turns!
        let is_compact_ev = ev_name[..] == "PostCompact" || reason == "post_compaction" || reason == "compact_command";
        var save_mmr:    u8[>..] = [];
        var save_gdiff:  u8[>..] = [];
        var next_thrash: i64     = if prev_thrash > 0 { prev_thrash } else { 0 };
        if ev_name[..] == "SessionStart" || is_compact_ev || prev_mmr.len == 0 {
            hex16_of_bytes(st.mmr_root[..], save_mmr);
            compute_git_diff_hex16(repo_r[..], save_gdiff);
            if ev_name[..] == "SessionStart" {
                next_thrash = 0;
            } else if is_compact_ev {
                let made_progress = prev_mmr.len > 0 && (save_mmr[..] != prev_mmr[..] || save_gdiff[..] != prev_gdiff[..]);
                if prev_mmr.len > 0 && !made_progress { next_thrash += 1; }
                else { next_thrash = 0; }
            }
        } else {
            save_mmr.append(prev_mmr[..]);
            save_gdiff.append(prev_gdiff[..]);
        }
        if sc_dir.len > 0 && (ev_name[..] == "SessionStart" || is_compact_ev || prev_mmr.len == 0 ||
                              new_tp_off != prev_tp_off || ckpt != prev_ckpt || cur_rev != prev_rev) {
            var nws = HookWakeState {
                ckpt: ckpt, rev: cur_rev, tp_off: new_tp_off, thrash: next_thrash,
            };
            nws.mmr.append(save_mmr[..]);
            if ev_name[..] == "SessionStart" || is_compact_ev || ws.delta_mmr.len == 0 {
                nws.delta_mmr.append(save_mmr[..]);
            } else {
                nws.delta_mmr.append(ws.delta_mmr[..]);
            }
            nws.gdiff.append(save_gdiff[..]);
            hook_wake_save(sc_dir[..], st_p[..], nws);
        }

        if reason.len == 0 { out_s.append("{}\n"); return 0; }
        let is_res = has_cmd_prefix_ci(ltrim, "/btw") || has_cmd_prefix_ci(ltrim, "btw") ||
                     has_cmd_prefix_ci(ltrim, "research");
        let role: const u8[:] = if is_res { "researcher" } else { "implementor" };
        var w_out: u8[>..] = [];
        let _ = cmd_wake(repo_r[..], "", 512, 0, role, !is_res, false, w_out);
        var msg: u8[>..] = [];
        if next_thrash >= 2 {
            format(msg, "[COMPACTION_THRASH_HALT thrash=", next_thrash,
                   "] Zero git-diff & SDLC-MMR progress across ", next_thrash,
                   " consecutive compactions -- STOP repeating the same loop; escalate or switch approach.\n");
        }
        format(msg, "[Auto gmem wake (", reason, ", role=", role, ")]\n", trim(w_out[..]));
        if is_res {
            var st_out: u8[>..] = [];
            gfork_mem::sdlc_format_status(st, false, st_out);
            format(msg, "\n", trim(st_out[..]), "\nAligned with live CHARTER, active queue, and Dropped-For-Now ideas.");
        } else {
            msg.append("\nResume cleanly from this live gmem wake state and continue working through the active CONTRACTED queue continuously.");
        }
        if ev_name[..] == "PostCompact" {
            out_s.append("{\"hookSpecificOutput\":{\"hookEventName\":\"PostCompact\",\"additionalContext\":");
            json::format_string(out_s, msg[..]);
            out_s.append("}}\n");
        } else {
            out_s.append("{\"injectSteps\":[{\"systemMessage\":{\"systemMessage\":");
            json::format_string(out_s, msg[..]);
            out_s.append("}}]}\n");
        }
        return 0;
    }
    if sub == "plan" {
        let psub: const u8[:] = if pos.len > 0 { pos[0] } else { "check" };
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { return 1; }
        if psub == "render" {
            let ok = gfork_mem::sdlc_plan_render(root_dir, st, s_out_plan[..]);
            var docs_changed: i64 = 0;
            var docs_ok = true;
            var derr: u8[>..] = [];
            if ok && s_docs {
                var head_sha: u8[>..] = [];
                let gh = proc::run(["git", "-C", root_dir, "rev-parse", "--short=8", "HEAD"], "", "", 5000);
                if gh.code == 0 { head_sha.append(trim(gh.out[..])); }
                docs_ok = gfork_mem::sdlc_sync_live_docs(root_dir, st, head_sha[..], true, docs_changed, derr);
            }
            let all_ok = ok && docs_ok;
            if as_json {
                format(out_s, "{\"ok\":", if all_ok { "true" } else { "false" },
                       ",\"verb\":\"sdlc\",\"sub\":\"plan_render\",\"docs_changed\":", docs_changed);
                if derr.len > 0 { out_s.append(",\"err\":"); json::format_string(out_s, derr[..]); }
                out_s.append("}\n");
            } else {
                format(out_s, "gmem sdlc plan render: ", if all_ok { "OK" } else { "FAIL" });
                if s_docs { format(out_s, " (docs_changed=", docs_changed, ")"); }
                if derr.len > 0 { format(out_s, " ", derr[..]); }
                out_s.push('\n');
            }
            return if all_ok { 0 } else { 1 };
        }
        if psub == "check" {
            var perr: u8[>..] = [];
            let ok = gfork_mem::sdlc_plan_check(root_dir, st, s_out_plan[..], perr);
            if as_json {
                format(out_s, "{\"ok\":", if ok { "true" } else { "false" },
                       ",\"verb\":\"sdlc\",\"sub\":\"plan_check\",\"err\":");
                json::format_string(out_s, perr[..]);
                out_s.append("}\n");
            } else {
                format(out_s, "gmem sdlc plan check: ", if ok { "PASS (0 drift, 0 mojibake)" } else { perr[..] }, "\n");
            }
            return if ok { 0 } else { 1 };
        }
        eprint("gmem sdlc plan: expected render|check");
        return 2;
    }
    if sub == "leaderboard" {
        return gfork_mem::sdlc_leaderboard_report(root_dir, s_what_if[..], as_json, out_s);
    }
    if sub == "ask" {
        return gfork_mem::sdlc_ask_cards(root_dir, 2, as_json, out_s);
    }
    if sub == "reeval" {
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc reeval: corrupt ledger"); return 1; }
        let target_ep = if s_since_epoch > 0 { s_since_epoch } else { cas::VERIFIER_EPOCH };
        var ridxs:   i64[>..] = [];
        var rscores: i64[>..] = [];
        gfork_mem::sdlc_reeval_candidates(st, target_ep, ridxs, rscores);
        let lim = min(ridxs.len, 25);
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"reeval\",\"since_epoch\":", target_ep,
                   ",\"stale_count\":", ridxs.len, ",\"candidates\":[");
            for k in 0..lim {
                if k > 0 { out_s.push(','); }
                let e = st.entities[ridxs[k]];
                out_s.append("{\"id\":"); json::format_string(out_s, gfork_mem::sdlc_str(st, e.id));
                format(out_s, ",\"verify_epoch\":", e.verify_epoch, ",\"score\":", rscores[k], ",\"cone\":");
                json::format_string(out_s, gfork_mem::sdlc_str(st, e.cone));
                out_s.push('}');
            }
            out_s.append("]}\n");
        } else {
            format(out_s, "gmem sdlc reeval (since_epoch=", target_ep, ", stale=", ridxs.len, "):\n");
            for k in 0..lim {
                let e = st.entities[ridxs[k]];
                format(out_s, "  ", k + 1, ". [", gfork_mem::sdlc_str(st, e.id), "] vepoch=", e.verify_epoch,
                       " score=", rscores[k], " cone=", gfork_mem::sdlc_str(st, e.cone), "\n");
            }
        }
        return 0;
    }
    if sub == "explain" {
        let tid: const u8[:] = if s_id.len > 0 { s_id[..] } else if pos.len > 0 { pos[0] } else { "" };
        if tid.len == 0 { eprint("gmem sdlc explain: ticket/entity id is required"); return 2; }
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { return 1; }
        var exp: u8[>..] = [];
        if !gfork_mem::sdlc_explain(st, tid, exp) {
            eprint("gmem sdlc explain: unknown entity id: ", tid);
            return 1;
        }
        if as_json {
            out_s.append("{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"explain\",\"id\":");
            json::format_string(out_s, tid);
            out_s.append(",\"explanation\":");
            json::format_string(out_s, exp[..]);
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc explain: ", exp[..], "\n");
        }
        return 0;
    }
    if sub == "close-digest" {
        let tid: const u8[:] = if s_id.len > 0 { s_id[..] } else if pos.len > 0 { pos[0] } else { "" };
        return cmd_sdlc_close_digest(root_dir, tid, as_json, out_s);
    }
    if sub == "replay-episodes" {
        if has_vs {
            return cmd_sdlc_replay_episodes_vs(root_dir, s_vs[..], as_json, out_s);
        }
        return gfork_mem::sdlc_meta_replay_episodes(root_dir, as_json, out_s);
    }
    if sub == "pr-sync" {
        return cmd_sdlc_pr_sync(root_dir, s_id[..], s_pr_body[..], s_pr_file[..], s_timeout, as_json, out_s);
    }
    if sub == "doctor" {
        return cmd_sdlc_doctor(root_dir, s_fix, s_online, as_json, out_s);
    }
    if sub == "tune" {
        return gfork_mem::sdlc_meta_tune_report(root_dir, s_git_log[..], as_json, out_s);
    }
    eprint("gmem sdlc: unknown subcommand: ", sub);
    return 2;
}

// ============================================================================
// Stage 54A (`54A-SDLC-DOCTOR-AND-WT-SLOTS`): Post-Lock CAS GC, O(1) PR #1 Sync,
// 1-Command Warm Worktree Slots (`wt open|reset|prune`), & Zero-LLM `doctor [--fix]`
// ============================================================================

fn cmd_sdlc_post_land_cas_gc(root_dir: const u8[:]) -> bool {
    var next_lands: i64 = 0;
    var prev_ts:    i64 = 0;
    let due = gfork_mem::sdlc_cas_gc_should_run(root_dir, gfork_mem::CAS_GC_DEFAULT_EVERY_N,
                                                gfork_mem::CAS_GC_DEFAULT_INTERVAL, next_lands, prev_ts);
    if !due {
        let _ = gfork_mem::sdlc_cas_gc_mark(root_dir, next_lands, prev_ts);
        return false;
    }
    var sroot: u8[>..] = [];
    let ok_sr = gfork_mem::sdlc_resolve_state_root(root_dir, sroot);
    let eff_root: const u8[:] = if ok_sr { sroot[..] } else { root_dir };
    var cas_p: u8[>..] = [];
    fs::join(cas_p, eff_root, ".gfork/cas");
    var ran = false;
    let exceeded = cas_dir_exceeds_bytes(cas_p[..], gfork_mem::CAS_GC_HIGH_WATER_BYTES);
    if exceeded {
        var gbin_gc: u8[>..] = [];
        if resolve_goose_bin_opt(gbin_gc) {
            let gbin_s: const u8[:] = gbin_gc[..];
            let gr = proc::run([gbin_s, "store", "gc", eff_root, "--max-bytes", "1G"], "", "", 30000);
            ran = gr.code == 0;
        }
    }
    // Only reset amortized stamp when CAS is under ceiling OR GC actually succeeded!
    if !exceeded || ran {
        let _ = gfork_mem::sdlc_cas_gc_mark(root_dir, 0, time_ns());
    }
    return ran;
}

fn cmd_sdlc_pr_sync_inner(root_dir: const u8[:], st: const gfork_mem::SdlcState&,
                          latest_override: const u8[:], pr_body_path: const u8[:],
                          pr_file_path:    const u8[:], as_json: bool,
                          warn_out: u8[>..]&, out_s: u8[>..]&) -> i64 {
    warn_out.clear();
    out_s.clear();
    var head_sha: u8[>..] = [];
    let gfh = proc::run(["git", "-C", root_dir, "rev-parse", "--short=8", "HEAD"], "", "", 5000);
    if gfh.code == 0 { head_sha.append(trim(gfh.out[..])); }
    else { head_sha.append("local"); }

    var latest_id: u8[>..] = [];
    if latest_override.len > 0 { latest_id.append(latest_override); }
    else { gfork_mem::sdlc_latest_merged_id(st, latest_id); }

    if pr_file_path.len > 0 {
        var raw: u8[>..] = [];
        if !read_file(pr_file_path, raw) {
            format(out_s, "cannot read --pr-file ", pr_file_path);
            return 1;
        }
        var next_body: u8[>..] = [];
        var perr:      u8[>..] = [];
        var warn_22 = false;
        if !gfork_mem::sdlc_apply_pr_fences(raw[..], st, head_sha[..], latest_id[..],
                                            next_body, warn_22, perr) {
            out_s.append(perr[..]);
            return 1;
        }
        if !write_file_atomic(pr_file_path, next_body[..]) {
            out_s.append("failed to write updated --pr-file");
            return 1;
        }
        if warn_22 {
            format(warn_out, "PR_BUDGET_WARN: PR #1 body is ", next_body.len, " B (>22000 B soft ceiling)");
        }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"pr-sync\",\"mode\":\"file\",\"bytes\":",
                   next_body.len, ",\"warn_22kb\":", if warn_22 { "true" } else { "false" },
                   ",\"head\":\"", head_sha[..], "\"}\n");
        } else {
            format(out_s, "gmem sdlc pr-sync: updated ", pr_file_path, " (", next_body.len, " B, head=", head_sha[..], ")\n");
            if warn_out.len > 0 { format(out_s, "  ", warn_out[..], "\n"); }
        }
        return 0;
    }

    if pr_body_path.len > 0 {
        var raw_b:  u8[>..] = [];
        var perr_b: u8[>..] = [];
        if !read_file(pr_body_path, raw_b) || !gfork_mem::sdlc_validate_pr_body(raw_b[..], perr_b) {
            out_s.append(if perr_b.len > 0 { perr_b[..] } else { "cannot read --pr-body" });
            return 1;
        }
        let gpr = proc::run(["gh", "pr", "edit", "1", "-R", "mvolkau-red/goose", "--body-file", pr_body_path], "", "", 30000);
        if gpr.code != 0 {
            out_s.append(trim(gpr.err[..]));
            return 1;
        }
        let warn_22 = raw_b.len > gfork_mem::PR_BODY_WARN_BYTES;
        if warn_22 { format(warn_out, "PR_BUDGET_WARN: PR #1 body is ", raw_b.len, " B (>22000 B soft ceiling)"); }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"pr-sync\",\"mode\":\"body-file\",\"bytes\":",
                   raw_b.len, ",\"warn_22kb\":", if warn_22 { "true" } else { "false" }, "}\n");
        } else {
            format(out_s, "gmem sdlc pr-sync: pushed ", pr_body_path, " (", raw_b.len, " B)\n");
            if warn_out.len > 0 { format(out_s, "  ", warn_out[..], "\n"); }
        }
        return 0;
    }

    let gpv = proc::run(["gh", "pr", "view", "1", "-R", "mvolkau-red/goose", "--json", "body", "-q", ".body"], "", "", 20000);
    if gpv.code != 0 {
        out_s.append(trim(gpv.err[..]));
        return 1;
    }
    var pr_next: u8[>..] = [];
    var pr_err:  u8[>..] = [];
    var warn_22 = false;
    if !gfork_mem::sdlc_apply_pr_fences(gpv.out[..], st, head_sha[..], latest_id[..],
                                        pr_next, warn_22, pr_err) {
        out_s.append(pr_err[..]);
        return 1;
    }
    if warn_22 {
        format(warn_out, "PR_BUDGET_WARN: PR #1 body is ", pr_next.len, " B (>22000 B soft ceiling)");
    }
    var sr_pr: u8[>..] = [];
    let _ = gfork_mem::sdlc_resolve_state_root(root_dir, sr_pr);
    var ldir_pr: u8[>..] = [];
    fs::join(ldir_pr, if sr_pr.len > 0 { sr_pr[..] } else { root_dir }, ".gfork/local");
    if !fs::make_dirs(ldir_pr[..]) {
        out_s.append("failed to create .gfork/local for PR #1 sync temp file");
        return 1;
    }
    var pr_tmp: u8[>..] = [];
    format(pr_tmp, ldir_pr[..], "/.pr1_sync.", pid(), ".", clock_ns(), ".tmp");
    if !write_file_atomic(pr_tmp[..], pr_next[..]) {
        out_s.append("failed to write PR #1 sync temp file");
        return 1;
    }
    defer { let _ = delete_file(pr_tmp[..]); };
    let cnt_p = gfork_mem::sdlc_count_entities(st);
    var pr_title: u8[>..] = [];
    format(pr_title, "Gfork: Goose Language Fork (Phases 0-53C 100% + 54A/54B Live, ", cnt_p.done, " DONE)");
    let gpe = proc::run(["gh", "pr", "edit", "1", "-R", "mvolkau-red/goose",
                         "--title", pr_title[..], "--body-file", pr_tmp[..]], "", "", 30000);
    if gpe.code != 0 {
        out_s.append(trim(gpe.err[..]));
        return 1;
    }
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"pr-sync\",\"mode\":\"gh\",\"bytes\":",
               pr_next.len, ",\"warn_22kb\":", if warn_22 { "true" } else { "false" },
               ",\"head\":\"", head_sha[..], "\"}\n");
    } else {
        format(out_s, "gmem sdlc pr-sync: synced PR #1 (", pr_next.len, " B, head=", head_sha[..], ")\n");
        if warn_out.len > 0 { format(out_s, "  ", warn_out[..], "\n"); }
    }
    return 0;
}

fn cmd_sdlc_pr_sync(root_dir: const u8[:], latest_id: const u8[:], pr_body_path: const u8[:],
                    pr_file_path: const u8[:], timeout_s: i64, as_json: bool, out_s: u8[>..]&) -> i64 {
    var ltok:  u8[>..] = [];
    var lwait: i64     = 0;
    if !gfork_mem::sdlc_dir_lock_acquire(root_dir, "pr_sync", max(5, timeout_s) * 1000, 120000, ltok, lwait) {
        eprint("gmem sdlc pr-sync: failed to acquire pr_sync lock");
        return 1;
    }
    defer { let _ = gfork_mem::sdlc_dir_lock_release(root_dir, "pr_sync", ltok[..]); };
    var st = gfork_mem::SdlcState {};
    if !gfork_mem::sdlc_load_state(root_dir, st) {
        eprint("gmem sdlc pr-sync: corrupt ledger");
        return 1;
    }
    var warn_msg: u8[>..] = [];
    let rc = cmd_sdlc_pr_sync_inner(root_dir, st, latest_id, pr_body_path, pr_file_path, as_json, warn_msg, out_s);
    if rc != 0 { eprint("gmem sdlc pr-sync: ", trim(out_s[..])); out_s.clear(); }
    return rc;
}

fn wt_is_dirty(wt_dir: const u8[:]) -> bool {
    if !is_dir(wt_dir) { return false; }
    // Fail-closed: if `wt_dir` is NOT a real linked git worktree, treat as dirty so we NEVER
    // walk up into the main repo `.git` and detach main repo `HEAD`!
    var gd: u8[>..] = [];
    var is_lk = false;
    if !gfork_mem::sdlc_resolve_wt_gitdir(wt_dir, gd, is_lk) || !is_lk { return true; }
    // Treat mid-rebase / mid-merge state as dirty even if `git status --porcelain` is empty.
    var p_rm: u8[>..] = []; fs::join(p_rm, gd[..], "rebase-merge");
    var p_ra: u8[>..] = []; fs::join(p_ra, gd[..], "rebase-apply");
    var p_mh: u8[>..] = []; fs::join(p_mh, gd[..], "MERGE_HEAD");
    if is_dir(p_rm[..]) || is_dir(p_ra[..]) || file_exists(p_mh[..]) { return true; }
    let r = proc::run(["git", "-C", wt_dir, "status", "--porcelain"], "", "", 10000);
    if r.code != 0 { return true; } // fail-closed: unreadable git dir treated as dirty!
    return trim(r.out[..]).len > 0;
}

fn wt_has_active_claim(wt_dir: const u8[:], st: const gfork_mem::SdlcState&, out_tid: u8[>..]&) -> bool {
    out_tid.clear();
    if !is_dir(wt_dir) { return false; }
    var act: u8[>..] = []; var tid: u8[>..] = []; var ln: u8[>..] = []; var is_lk = false;
    if !gfork_mem::sdlc_read_worker_identity(wt_dir, act, tid, ln, is_lk) || tid.len == 0 {
        return false;
    }
    let idx = gfork_mem::sdlc_find_entity(st, tid[..]);
    if idx < 0 { return false; }
    let es = gfork_mem::sdlc_str(st, st.entities[idx].status);
    if es == "CLAIMED" || es == "IMPL_SUBMITTED" || es == "VERIFIED" {
        out_tid.append(tid[..]);
        return true;
    }
    return false;
}

fn wt_resolve_onto(sroot: const u8[:], onto_in: const u8[:], out_ref: u8[>..]&) {
    out_ref.clear();
    if onto_in.len > 0 { out_ref.append(onto_in); return; }
    let r = proc::run(["git", "-C", sroot, "rev-parse", "--verify", "origin/fork"], "", "", 5000);
    if r.code == 0 { out_ref.append("origin/fork"); }
    else { out_ref.append("HEAD"); }
}

// Best-effort seed of immutable compiled runtime objects (`build/runtime/<hash>/<tc>/goose_runtime.{o,obj}`)
// into a brand-new cold `goose_home_w{k}` (avoids `+90s` cold Clang runtime rebuilds; skips `.lock` files).
fn wt_seed_goose_home(sroot: const u8[:], dst_home: const u8[:]) -> i64 {
    let _ = fs::make_dirs(dst_home);
    var dst_rt: u8[>..] = [];
    fs::join(dst_rt, dst_home, "build/runtime");
    var dlist: u8[>..] = [];
    if is_dir(dst_rt[..]) && list_dir(dst_rt[..], dlist) && trim(dlist[..]).len > 0 { return 0; } // already warm!
    // Discover candidate warm `GOOSE_HOME` sources (`.work/goose_home*`, plus `env("GOOSE_HOME")`).
    var src_rt: u8[>..] = [];
    var found = false;
    var work_d: u8[>..] = []; fs::join(work_d, sroot, ".work");
    if is_dir(work_d[..]) {
        var wlist: u8[>..] = [];
        if list_dir(work_d[..], wlist) {
            var cand_h: u8[>..] = []; var cand_rt: u8[>..] = []; var slist: u8[>..] = [];
            each_split(wlist[..], '\n') { nm_r =>
                let nm = trim(nm_r);
                if !found && starts_with(nm, "goose_home") {
                    cand_h.clear(); fs::join(cand_h, work_d[..], nm);
                    if cand_h[..] != dst_home {
                        cand_rt.clear(); fs::join(cand_rt, cand_h[..], "build/runtime");
                        slist.clear();
                        if is_dir(cand_rt[..]) && list_dir(cand_rt[..], slist) && trim(slist[..]).len > 0 {
                            src_rt.append(cand_rt[..]);
                            found = true;
                        }
                    }
                }
            };
        }
    }
    if !found {
        var env_gh: u8[>..] = [];
        if env("GOOSE_HOME", env_gh) && env_gh.len > 0 && env_gh[..] != dst_home {
            var cand_rt: u8[>..] = []; fs::join(cand_rt, env_gh[..], "build/runtime");
            var slist:   u8[>..] = [];
            if is_dir(cand_rt[..]) && list_dir(cand_rt[..], slist) && trim(slist[..]).len > 0 {
                src_rt.append(cand_rt[..]);
                found = true;
            }
        }
    }
    if !found { return 0; }
    // Bounded 2-level walk: `build/runtime/<hash>/<tc>/goose_runtime.{o,obj}` (cap 32 files).
    var copied: i64     = 0;
    var hlist:  u8[>..] = [];
    if !list_dir(src_rt[..], hlist) { return 0; }
    var sh_dir: u8[>..] = []; var dh_dir: u8[>..] = [];
    var st_dir: u8[>..] = []; var dt_dir: u8[>..] = [];
    var tlist:  u8[>..] = []; var flist: u8[>..] = [];
    var sp:     u8[>..] = []; var dp: u8[>..] = []; var buf: u8[>..] = [];
    each_split(hlist[..], '\n') { h_r =>
        let hn = trim(h_r);
        if copied < 32 && hn.len > 0 && hn != "." && hn != ".." {
            sh_dir.clear(); fs::join(sh_dir, src_rt[..], hn);
            dh_dir.clear(); fs::join(dh_dir, dst_rt[..], hn);
            tlist.clear();
            if is_dir(sh_dir[..]) && list_dir(sh_dir[..], tlist) {
                each_split(tlist[..], '\n') { tc_r =>
                    let tcn = trim(tc_r);
                    if copied < 32 && tcn.len > 0 && tcn != "." && tcn != ".." {
                        st_dir.clear(); fs::join(st_dir, sh_dir[..], tcn);
                        dt_dir.clear(); fs::join(dt_dir, dh_dir[..], tcn);
                        flist.clear();
                        if is_dir(st_dir[..]) && list_dir(st_dir[..], flist) {
                            each_split(flist[..], '\n') { f_r =>
                                let fnm = trim(f_r);
                                if copied < 32 && fnm.len > 0 && !ends_with(fnm, ".lock") &&
                                   (ends_with(fnm, ".o") || ends_with(fnm, ".obj") || ends_with(fnm, ".a") || ends_with(fnm, ".lib")) {
                                    sp.clear(); fs::join(sp, st_dir[..], fnm);
                                    dp.clear(); fs::join(dp, dt_dir[..], fnm);
                                    var sz: i64 = 0; var mt: i64 = 0; var kd: u8 = 0;
                                    if stat_raw(sp[..], sz, mt, kd) && kd == 1 && !file_exists(dp[..]) && fs::make_dirs(dt_dir[..]) {
                                        buf.clear();
                                        if read_file(sp[..], buf) && write_file_atomic(dp[..], buf[..]) { copied += 1; }
                                    }
                                }
                            };
                        }
                    }
                };
            }
        }
    };
    return copied;
}

fn cmd_sdlc_wt(root_dir: const u8[:], wsub: const u8[:], slot_raw: const u8[:],
               lane: const u8[:], actor_in: const u8[:], onto_in: const u8[:],
               no_claim: bool, force_lane: bool, as_json: bool, out_s: u8[>..]&) -> i64 {
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) {
        eprint("gmem sdlc wt: cannot resolve repo state root from ", root_dir);
        return 1;
    }
    // Serialize mutating slot ops (`open`/`reset`) via kernel-atomic `wt.lock.d` before reading ledger/slots!
    var wtok:  u8[>..] = [];
    var wwait: i64     = 0;
    if wsub == "open" || wsub == "reset" {
        if !gfork_mem::sdlc_dir_lock_acquire(sroot[..], "wt", 10000, 120000, wtok, wwait) {
            eprint("gmem sdlc wt ", wsub, ": failed to acquire wt slot lock");
            return 1;
        }
    }
    defer {
        if wtok.len > 0 { let _ = gfork_mem::sdlc_dir_lock_release(sroot[..], "wt", wtok[..]); }
    };
    var st = gfork_mem::SdlcState {};
    if !gfork_mem::sdlc_load_state(sroot[..], st) {
        eprint("gmem sdlc wt: corrupt ledger");
        return 1;
    }
    let slots: (const u8[:])[3] = ["w1", "w2", "w3"];

    if wsub == "status" {
        if as_json {
            out_s.append("{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"wt\",\"slots\":[");
            for si in 0..3 {
                if si > 0 { out_s.push(','); }
                var wd: u8[>..] = []; format(wd, sroot[..], "/.work/wt_", slots[si]);
                let ex = is_dir(wd[..]);
                let dr = if ex { wt_is_dirty(wd[..]) } else { false };
                var atid: u8[>..] = [];
                let ac = if ex { wt_has_active_claim(wd[..], st, atid) } else { false };
                format(out_s, "{\"slot\":\"", slots[si], "\",\"exists\":", if ex { "true" } else { "false" },
                       ",\"dirty\":", if dr { "true" } else { "false" },
                       ",\"active_claim\":", if ac { "true" } else { "false" }, ",\"ticket\":");
                json::format_string(out_s, atid[..]);
                out_s.push('}');
            }
            out_s.append("]}\n");
        } else {
            out_s.append("gmem sdlc wt status:\n");
            for si in 0..3 {
                var wd: u8[>..] = []; format(wd, sroot[..], "/.work/wt_", slots[si]);
                let ex = is_dir(wd[..]);
                let dr = if ex { wt_is_dirty(wd[..]) } else { false };
                var atid: u8[>..] = [];
                let ac = if ex { wt_has_active_claim(wd[..], st, atid) } else { false };
                format(out_s, "  ", slots[si], ": ", if !ex { "uninitialized" } else if ac { "active" } else if dr { "dirty" } else { "warm-free" });
                if atid.len > 0 { format(out_s, " [", atid[..], "]"); }
                out_s.push('\n');
            }
        }
        return 0;
    }

    if wsub == "open" {
        var slot: u8[>..] = [];
        if slot_raw.len > 0 {
            if !gfork_mem::sdlc_normalize_wt_slot(slot_raw, slot) {
                eprint("gmem sdlc wt open: invalid --slot '", slot_raw, "' (allowed: w1|w2|w3)");
                return 2;
            }
        } else {
            var found_slot = false;
            for si in 0..3 {
                var wd: u8[>..] = []; format(wd, sroot[..], "/.work/wt_", slots[si]);
                if !is_dir(wd[..]) {
                    slot.append(slots[si]); found_slot = true; break;
                }
                var atid: u8[>..] = [];
                if !wt_is_dirty(wd[..]) && !wt_has_active_claim(wd[..], st, atid) {
                    slot.append(slots[si]); found_slot = true; break;
                }
            }
            if !found_slot {
                eprint("gmem sdlc wt open: all warm slots w1..w3 are active or dirty (fail-closed)");
                return 1;
            }
        }

        var wt_dir:    u8[>..] = []; format(wt_dir, sroot[..], "/.work/wt_", slot[..]);
        var ghome:     u8[>..] = []; format(ghome, sroot[..], "/.work/goose_home_", slot[..]);
        var work_root: u8[>..] = []; fs::join(work_root, sroot[..], ".work");
        let _ = fs::make_dirs(work_root[..]);

        // Fail-closed: NEVER wipe/reuse a dirty or actively-claimed worktree slot!
        if is_dir(wt_dir[..]) {
            if wt_is_dirty(wt_dir[..]) {
                eprint("gmem sdlc wt open: refusing to reuse dirty worktree ", wt_dir[..], " (commit or clean first)");
                return 1;
            }
            var atid: u8[>..] = [];
            if wt_has_active_claim(wt_dir[..], st, atid) {
                eprint("gmem sdlc wt open: slot ", slot[..], " holds active claim ", atid[..]);
                return 1;
            }
        }

        var onto_ref: u8[>..] = [];
        wt_resolve_onto(sroot[..], onto_in, onto_ref);
        if starts_with(onto_ref[..], "origin/") && onto_ref.len > 7 {
            let _ = proc::run(["git", "-C", sroot[..], "fetch", "origin", onto_ref[7..]], "", "", 60000);
        }
        if is_dir(wt_dir[..]) {
            let rco = proc::run(["git", "-C", wt_dir[..], "checkout", "--detach", onto_ref[..]], "", "", 15000);
            if rco.code != 0 {
                eprint("gmem sdlc wt open: git checkout --detach failed: ", trim(rco.err[..]));
                return 1;
            }
            let _ = gfork_mem::sdlc_clear_worker_identity(wt_dir[..], "");
        } else {
            let rwa = proc::run(["git", "-C", sroot[..], "worktree", "add", "--detach", wt_dir[..], onto_ref[..]], "", "", 30000);
            if rwa.code != 0 {
                eprint("gmem sdlc wt open: git worktree add failed: ", trim(rwa.err[..]));
                return 1;
            }
        }

        let seeded = wt_seed_goose_home(sroot[..], ghome[..]);
        var claimed_id: u8[>..] = [];
        var branch_nm:  u8[>..] = [];
        if !no_claim {
            var act_buf: u8[>..] = [];
            if actor_in.len > 0 { act_buf.append(actor_in); } else { format(act_buf, "wt:", slot[..]); }
            var cav: (const u8[:])[>..] = ["claim", "--auto", "--actor", act_buf[..], "--json"];
            if lane.len > 0 { cav.push("--lane"); cav.push(lane); }
            if force_lane { cav.push("--force-lane"); }
            var cout: u8[>..] = [];
            let crc = cmd_sdlc_core(wt_dir[..], cav[..], true, cout);
            if crc != 0 {
                eprint("gmem sdlc wt open: slot ready at ", wt_dir[..], ", but `claim --auto` failed (rc=", crc, ")");
                return crc;
            }
            var jr = json::reader(cout[..]);
            var vbuf: u8[>..] = [];
            if json::peek(jr) == '{' {
                json::each_member_decoded(jr) { k =>
                    if k == "id" && json::peek(jr) == '"' { vbuf.clear(); claimed_id.append(json::read_string(jr, vbuf)); }
                    else { json::skip(jr); }
                };
                let _ = json::finish(jr);
            }
            if claimed_id.len > 0 {
                format(branch_nm, "feat/", claimed_id[..]);
                let rcb = proc::run(["git", "-C", wt_dir[..], "checkout", "-B", branch_nm[..], onto_ref[..]], "", "", 15000);
                if rcb.code != 0 {
                    eprint("gmem sdlc wt open: claimed ", claimed_id[..], " but branch checkout failed: ", trim(rcb.err[..]));
                    return 1;
                }
            }
        }

        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"wt_open\",\"slot\":\"", slot[..], "\",\"wt_dir\":");
            json::format_string(out_s, wt_dir[..]);
            out_s.append(",\"goose_home\":"); json::format_string(out_s, ghome[..]);
            out_s.append(",\"ticket\":"); json::format_string(out_s, claimed_id[..]);
            out_s.append(",\"branch\":"); json::format_string(out_s, branch_nm[..]);
            format(out_s, ",\"seeded_files\":", seeded, "}\n");
        } else {
            format(out_s, "gmem sdlc wt open: slot=", slot[..], " dir=", wt_dir[..],
                   " goose_home=", ghome[..], " seeded=", seeded);
            if claimed_id.len > 0 { format(out_s, " claimed=", claimed_id[..], " branch=", branch_nm[..]); }
            out_s.push('\n');
        }
        return 0;
    }

    if wsub == "reset" {
        var slot: u8[>..] = [];
        if slot_raw.len == 0 || !gfork_mem::sdlc_normalize_wt_slot(slot_raw, slot) {
            eprint("gmem sdlc wt reset: requires valid --slot=w1|w2|w3");
            return 2;
        }
        var wt_dir: u8[>..] = []; format(wt_dir, sroot[..], "/.work/wt_", slot[..]);
        if !is_dir(wt_dir[..]) {
            eprint("gmem sdlc wt reset: slot ", slot[..], " does not exist at ", wt_dir[..]);
            return 1;
        }
        // Fail-closed: NEVER wipe dirty worktree or active claim!
        if wt_is_dirty(wt_dir[..]) {
            eprint("gmem sdlc wt reset: refusing to reset dirty worktree ", wt_dir[..], " (fail-closed)");
            return 1;
        }
        var atid: u8[>..] = [];
        if wt_has_active_claim(wt_dir[..], st, atid) {
            eprint("gmem sdlc wt reset: refusing to reset slot ", slot[..], " with active claim ", atid[..]);
            return 1;
        }
        var onto_ref: u8[>..] = [];
        wt_resolve_onto(sroot[..], onto_in, onto_ref);
        let rco = proc::run(["git", "-C", wt_dir[..], "checkout", "--detach", onto_ref[..]], "", "", 15000);
        if rco.code != 0 {
            eprint("gmem sdlc wt reset: git checkout --detach failed: ", trim(rco.err[..]));
            return 1;
        }
        let _ = gfork_mem::sdlc_clear_worker_identity(wt_dir[..], "");
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"wt_reset\",\"slot\":\"", slot[..], "\",\"onto\":");
            json::format_string(out_s, onto_ref[..]);
            out_s.append("}\n");
        } else {
            format(out_s, "gmem sdlc wt reset: ", slot[..], " detached cleanly at ", onto_ref[..], " (goose_home preserved)\n");
        }
        return 0;
    }

    if wsub == "prune" {
        let _ = proc::run(["git", "-C", sroot[..], "worktree", "prune"], "", "", 15000);
        var swept:    i64     = 0;
        var work_dir: u8[>..] = [];
        fs::join(work_dir, sroot[..], ".work");
        let now_ns = time_ns();
        let ttl_ns: i64 = 3600 * 1000000000;
        if is_dir(work_dir[..]) {
            var wlist: u8[>..] = [];
            if list_dir(work_dir[..], wlist) {
                var ep: u8[>..] = [];
                each_split(wlist[..], '\n') { nm_r =>
                    let nm = trim(nm_r);
                    if !gfork_mem::sdlc_is_protected_work_entry(nm) {
                        ep.clear(); fs::join(ep, work_dir[..], nm);
                        var sz: i64 = 0; var mt: i64 = 0; var kd: u8 = 0;
                        if stat_raw(ep[..], sz, mt, kd) && gfork_mem::sdlc_is_stale_mtime_ns(mt, now_ns, ttl_ns) {
                            if kd == 1 && delete_file(ep[..]) { swept += 1; }
                            else if kd == 2 && delete_dir(ep[..]) { swept += 1; }
                        }
                    }
                };
            }
        }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"wt_prune\",\"swept_orphans\":", swept, "}\n");
        } else {
            format(out_s, "gmem sdlc wt prune: ran git worktree prune, swept ", swept, " stale non-slot .work/ orphan(s)\n");
        }
        return 0;
    }

    eprint("gmem sdlc wt: unknown subcommand '", wsub, "' (expected open|reset|prune|status)");
    return 2;
}

fn cmd_sdlc(root_dir_in: const u8[:], av: const (const u8[:])[:], as_json_in: bool, out_s: u8[>..]&) -> i64 {
    if av.len > 0 && av[0] == "wt" {
        out_s.clear();
        var root_buf: u8[>..] = []; root_buf.append(root_dir_in);
        var slot_b:   u8[>..] = []; var lane_b: u8[>..] = [];
        var actor_b:  u8[>..] = []; var onto_b: u8[>..] = [];
        var wsub_b:   u8[>..] = [];
        var no_claim = false; var force_lane = false; var as_json = as_json_in;
        var i: i64 = 1;
        while i < av.len {
            let a = av[i];
            if a == "-h" || a == "--help" || (wsub_b.len == 0 && a == "help") {
                out_s.append("Usage: gmem sdlc wt <open|reset|prune|status> [w1|w2|w3] [--slot=w1|w2|w3] [--lane=L] [--actor=A] [--onto=REF] [--no-claim] [--force-lane] [--dir=PATH] [--json]\n");
                return 0;
            } else if a == "--json" || a == "--format=json" { as_json = true; }
            else if a == "--format=text" { as_json = false; }
            else if a == "--no-claim" { no_claim = true; }
            else if a == "--force-lane" { force_lane = true; }
            else if a == "--dir" && i + 1 < av.len { root_buf.clear(); root_buf.append(av[i + 1]); i += 1; }
            else if starts_with(a, "--dir=") { root_buf.clear(); root_buf.append(a[6..]); }
            else if a == "--slot" && i + 1 < av.len { slot_b.clear(); slot_b.append(av[i + 1]); i += 1; }
            else if starts_with(a, "--slot=") { slot_b.clear(); slot_b.append(a[7..]); }
            else if a == "--lane" && i + 1 < av.len { lane_b.clear(); lane_b.append(av[i + 1]); i += 1; }
            else if starts_with(a, "--lane=") { lane_b.clear(); lane_b.append(a[7..]); }
            else if a == "--actor" && i + 1 < av.len { actor_b.clear(); actor_b.append(av[i + 1]); i += 1; }
            else if starts_with(a, "--actor=") { actor_b.clear(); actor_b.append(a[8..]); }
            else if a == "--onto" && i + 1 < av.len { onto_b.clear(); onto_b.append(av[i + 1]); i += 1; }
            else if starts_with(a, "--onto=") { onto_b.clear(); onto_b.append(a[7..]); }
            else if a.len > 0 && a[0] == '-' { eprint("gmem sdlc wt: unknown option: ", a); return 2; }
            else if wsub_b.len == 0 { wsub_b.append(a); }
            else if slot_b.len == 0 { slot_b.append(a); }
            else { eprint("gmem sdlc wt: unexpected positional argument: ", a); return 2; }
            i += 1;
        }
        let wsub: const u8[:] = if wsub_b.len > 0 { wsub_b[..] } else { "status" };
        return cmd_sdlc_wt(root_buf[..], wsub, slot_b[..], lane_b[..], actor_b[..], onto_b[..],
                           no_claim, force_lane, as_json, out_s);
    }
    return cmd_sdlc_core(root_dir_in, av, as_json_in, out_s);
}

// Zero-LLM 7-Check Self-Healing Swarm Doctor (`gmem sdlc doctor [--fix] [--online] [--json]`).
// NEVER PID-reaps live claims, NEVER wipes dirty worktrees, NEVER self-overwrites running `gmem.exe`!
fn cmd_sdlc_doctor(root_dir: const u8[:], do_fix: bool, do_online: bool, as_json: bool, out_s: u8[>..]&) -> i64 {
    var sroot: u8[>..] = [];
    if !gfork_mem::sdlc_resolve_state_root(root_dir, sroot) {
        if as_json {
            out_s.append("{\"ok\":false,\"verb\":\"sdlc\",\"sub\":\"doctor\",\"anomalies\":1,\"fixed\":0,\"checks\":[{\"name\":\"state_root\",\"status\":\"FAIL\",\"detail\":\"cannot resolve repo state root\"}]}\n");
        } else {
            out_s.append("gmem sdlc doctor: ANOMALIES (anomalies=1 fixed=0)\n  [FAIL] state_root: cannot resolve repo state root\n");
        }
        return 1;
    }
    var anomalies: i64 = 0;
    var fixed:     i64 = 0;
    var chk_names = csr::CsrBytes {};
    var chk_stat = csr::CsrBytes {};
    var chk_msgs = csr::CsrBytes {};
    fn add_chk(cn: csr::CsrBytes&, cs: csr::CsrBytes&, cm: csr::CsrBytes&,
               name: const u8[:], status: const u8[:], msg: const u8[:]) {
        let _ = csr::csr_push(cn, name);
        let _ = csr::csr_push(cs, status);
        let _ = csr::csr_push(cm, msg);
    }

    // 1. Ledger integrity (`conflicts == 0 && unverified_done == 0 && killed_revival == 0`)
    var st = gfork_mem::SdlcState {};
    let loaded = gfork_mem::sdlc_load_state(sroot[..], st);
    if !loaded {
        anomalies += 1;
        add_chk(chk_names, chk_stat, chk_msgs, "ledger_integrity", "FAIL", "corrupt .gfork/sdlc.jsonl");
    } else if st.conflict_count > 0 || st.unverified_done > 0 || st.killed_revival > 0 {
        anomalies += 1;
        var m: u8[>..] = [];
        format(m, "conflicts=", st.conflict_count, " unverified_done=", st.unverified_done, " killed_revival=", st.killed_revival);
        add_chk(chk_names, chk_stat, chk_msgs, "ledger_integrity", "FAIL", m[..]);
    } else {
        add_chk(chk_names, chk_stat, chk_msgs, "ledger_integrity", "OK", "0 conflicts, 0 unverified_done, 0 killed_revival");
    }

    // 2. Deadlocked dependencies (`sdlc_find_deadlocked_deps`)
    if loaded {
        var dids = csr::CsrBytes {};
        var dcauses = csr::CsrBytes {};
        let ndl = gfork_mem::sdlc_find_deadlocked_deps(st, dids, dcauses);
        if ndl > 0 {
            anomalies += 1;
            var m: u8[>..] = [];
            format(m, ndl, " deadlocked ticket(s): ", csr::csr_get(dids, 0));
            add_chk(chk_names, chk_stat, chk_msgs, "deadlocked_deps", "FAIL", m[..]);
        } else {
            add_chk(chk_names, chk_stat, chk_msgs, "deadlocked_deps", "OK", "0 deadlocked deps");
        }
    }

    // 3. Stale `.gfork/local/*.lock.d` dirs (strictly clock-skew safe `ttl = 600s` & serialized via `sdlc_dir_lock_evict_if_stale`!)
    let lock_ttl_ns: i64 = 600 * 1000000000;
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot[..], ".gfork/local");
    var stale_locks: i64 = 0;
    var fixed_locks: i64 = 0;
    if is_dir(ldir[..]) {
        var llist: u8[>..] = [];
        if list_dir(ldir[..], llist) {
            var lp: u8[>..] = []; var lo: u8[>..] = [];
            each_split(llist[..], '\n') { nm_r =>
                let nm = trim(nm_r);
                if ends_with(nm, ".lock.d") && nm.len > 7 && !ends_with(nm, "_evict.lock.d") {
                    let lock_nm = nm[..(nm.len - 7)];
                    lp.clear(); fs::join(lp, ldir[..], nm);
                    lo.clear(); fs::join(lo, lp[..], "owner.json");
                    var sz: i64 = 0; var mt: i64 = 0; var kd: u8 = 0;
                    var has_st = stat_raw(lo[..], sz, mt, kd);
                    if !has_st { has_st = stat_raw(lp[..], sz, mt, kd); }
                    if has_st && gfork_mem::sdlc_is_stale_mtime_ns(mt, time_ns(), lock_ttl_ns) {
                        stale_locks += 1;
                        if do_fix && gfork_mem::sdlc_dir_lock_evict_if_stale(sroot[..], lock_nm, 600000) {
                            fixed_locks += 1;
                        }
                    }
                }
            };
        }
    }
    if stale_locks > fixed_locks {
        anomalies += 1;
        var m: u8[>..] = []; format(m, stale_locks - fixed_locks, " stale .lock.d (>600s)");
        add_chk(chk_names, chk_stat, chk_msgs, "stale_locks", "FAIL", m[..]);
    } else if fixed_locks > 0 {
        fixed += fixed_locks;
        var m: u8[>..] = []; format(m, "evicted ", fixed_locks, " stale .lock.d");
        add_chk(chk_names, chk_stat, chk_msgs, "stale_locks", "FIXED", m[..]);
    } else {
        add_chk(chk_names, chk_stat, chk_msgs, "stale_locks", "OK", "0 stale locks");
    }

    // 4. Prunable worktrees & terminal `gfork_worker.json` across ALL git worktrees (NEVER touches active CLAIMED or dirty worktrees!)
    var n_prunable: i64 = 0;
    var wt_paths = csr::CsrBytes {};
    let wtl = proc::run(["git", "-C", sroot[..], "worktree", "list", "--porcelain"], "", "", 10000);
    if wtl.code != 0 {
        anomalies += 1;
        add_chk(chk_names, chk_stat, chk_msgs, "worktrees_and_workers", "FAIL", "git worktree list failed");
    } else {
        each_split(wtl.out[..], '\n') { ln_r =>
            let tln = trim(ln_r);
            if starts_with(tln, "worktree ") && tln.len > 9 {
                let _ = csr::csr_push(wt_paths, trim(tln[9..]));
            } else if starts_with(tln, "prunable") {
                n_prunable += 1;
            }
        };
        if csr::csr_len(wt_paths) == 0 { let _ = csr::csr_push(wt_paths, sroot[..]); }
        var n_term_wj:  i64 = 0;
        var n_fixed_wj: i64 = 0;
        var n_fixed_pr: i64 = 0;
        if loaded {
            for wi in 0..csr::csr_len(wt_paths) {
                let wd = csr::csr_get(wt_paths, wi);
                if !is_dir(wd) { continue; }
                var act: u8[>..] = []; var tid: u8[>..] = []; var ln: u8[>..] = []; var is_lk = false;
                if gfork_mem::sdlc_read_worker_identity(wd, act, tid, ln, is_lk) && tid.len > 0 {
                    let eidx = gfork_mem::sdlc_find_entity(st, tid[..]);
                    let is_term = eidx >= 0 && (gfork_mem::sdlc_str(st, st.entities[eidx].status) == "MERGED" ||
                                                gfork_mem::sdlc_str(st, st.entities[eidx].status) == "DROPPED" ||
                                                gfork_mem::sdlc_str(st, st.entities[eidx].status) == "KILLED");
                    if is_term {
                        n_term_wj += 1;
                        if do_fix && gfork_mem::sdlc_clear_worker_identity(wd, tid[..]) { n_fixed_wj += 1; }
                    }
                }
            }
        }
        if do_fix && n_prunable > 0 {
            let rp = proc::run(["git", "-C", sroot[..], "worktree", "prune"], "", "", 15000);
            if rp.code == 0 { n_fixed_pr = n_prunable; n_prunable = 0; }
        }
        let rem_wj = n_term_wj - n_fixed_wj;
        let rem_wt = n_prunable + rem_wj;
        let tot_fixed_wt = n_fixed_wj + n_fixed_pr;
        if rem_wt > 0 {
            anomalies += 1;
            var m: u8[>..] = []; format(m, "prunable=", n_prunable, " terminal_worker_json=", rem_wj);
            add_chk(chk_names, chk_stat, chk_msgs, "worktrees_and_workers", "FAIL", m[..]);
        } else if tot_fixed_wt > 0 {
            fixed += tot_fixed_wt;
            var m: u8[>..] = []; format(m, "healed ", tot_fixed_wt, " prunable/terminal worker state(s)");
            add_chk(chk_names, chk_stat, chk_msgs, "worktrees_and_workers", "FIXED", m[..]);
        } else {
            add_chk(chk_names, chk_stat, chk_msgs, "worktrees_and_workers", "OK", "0 prunable, 0 terminal worker.json");
        }
    }

    // 5. `.work/` non-slot orphans (>60m, clock-skew safe; NEVER touches `wt_*` or `goose_home*`, never rm-rf's non-empty dirs!)
    let now_ns = time_ns();
    var work_dir: u8[>..] = [];
    fs::join(work_dir, sroot[..], ".work");
    let orph_ttl_ns: i64 = 3600 * 1000000000;
    var n_orph:     i64 = 0;
    var n_orph_fix: i64 = 0;
    var n_nonempty: i64 = 0;
    if is_dir(work_dir[..]) {
        var wlist: u8[>..] = [];
        if list_dir(work_dir[..], wlist) {
            var ep:   u8[>..] = [];
            var subl: u8[>..] = [];
            each_split(wlist[..], '\n') { nm_r =>
                let nm = trim(nm_r);
                if !gfork_mem::sdlc_is_protected_work_entry(nm) {
                    ep.clear(); fs::join(ep, work_dir[..], nm);
                    var sz: i64 = 0; var mt: i64 = 0; var kd: u8 = 0;
                    if stat_raw(ep[..], sz, mt, kd) && gfork_mem::sdlc_is_stale_mtime_ns(mt, now_ns, orph_ttl_ns) {
                        if kd == 1 {
                            n_orph += 1;
                            if do_fix && delete_file(ep[..]) { n_orph_fix += 1; }
                        } else if kd == 2 {
                            subl.clear();
                            if list_dir(ep[..], subl) && trim(subl[..]).len == 0 {
                                n_orph += 1;
                                if do_fix && delete_dir(ep[..]) { n_orph_fix += 1; }
                            } else {
                                n_nonempty += 1;
                            }
                        }
                    }
                }
            };
        }
    }
    if n_orph > n_orph_fix {
        anomalies += 1;
        var m: u8[>..] = []; format(m, n_orph - n_orph_fix, " stale non-slot .work/ orphan(s)");
        add_chk(chk_names, chk_stat, chk_msgs, "work_orphans", "FAIL", m[..]);
    } else if n_orph_fix > 0 {
        fixed += n_orph_fix;
        var m: u8[>..] = []; format(m, "swept ", n_orph_fix, " stale .work/ orphan(s)");
        if n_nonempty > 0 { format(m, " (", n_nonempty, " non-empty dir(s) left for manual review)"); }
        add_chk(chk_names, chk_stat, chk_msgs, "work_orphans", "FIXED", m[..]);
    } else if n_nonempty > 0 {
        var m: u8[>..] = []; format(m, n_nonempty, " stale non-empty .work/ dir(s) (manual review; never auto-rm-rf)");
        add_chk(chk_names, chk_stat, chk_msgs, "work_orphans", "WARN", m[..]);
    } else {
        add_chk(chk_names, chk_stat, chk_msgs, "work_orphans", "OK", "0 stale .work/ orphans");
    }

    // 6. `.gfork/cas` budget (`> 1.5 GiB`; `--fix` runs `goose store gc --max-bytes 1G`!)
    var cas_p: u8[>..] = [];
    fs::join(cas_p, sroot[..], ".gfork/cas");
    if cas_dir_exceeds_bytes(cas_p[..], gfork_mem::CAS_GC_HIGH_WATER_BYTES) {
        var gc_ok = false;
        if do_fix {
            var gbin_gc: u8[>..] = [];
            if resolve_goose_bin_opt(gbin_gc) {
                let gbin_s: const u8[:] = gbin_gc[..];
                let gr = proc::run([gbin_s, "store", "gc", sroot[..], "--max-bytes", "1G"], "", "", 30000);
                if gr.code == 0 {
                    let _ = gfork_mem::sdlc_cas_gc_mark(sroot[..], 0, time_ns());
                    gc_ok = true;
                }
            }
        }
        if gc_ok {
            fixed += 1;
            add_chk(chk_names, chk_stat, chk_msgs, "cas_budget", "FIXED", "ran goose store gc --max-bytes 1G");
        } else {
            anomalies += 1;
            add_chk(chk_names, chk_stat, chk_msgs, "cas_budget", "FAIL", ".gfork/cas exceeds 1.5 GiB high-water");
        }
    } else {
        add_chk(chk_names, chk_stat, chk_msgs, "cas_budget", "OK", ".gfork/cas <= 1.5 GiB");
    }

    // 7. `STALE_BIN` check (WARN-ONLY even under `--fix` — NEVER self-overwrites running `.exe`!)
    let av_d = args();
    var sb_msg: u8[>..] = [];
    if av_d.len > 0 && gfork_mem::sdlc_check_stale_bin(sroot[..], av_d[0], sb_msg) {
        anomalies += 1;
        add_chk(chk_names, chk_stat, chk_msgs, "gmem_fresh", "WARN", sb_msg[..]);
    } else {
        add_chk(chk_names, chk_stat, chk_msgs, "gmem_fresh", "OK", "gmem binary up-to-date");
    }

    // 8. Optional `--online` live PR #1 ceiling & full fence integrity check (`sdlc_apply_pr_fences` dry-run!)
    if do_online {
        let gpv = proc::run(["gh", "pr", "view", "1", "-R", "mvolkau-red/goose", "--json", "body", "-q", ".body"], "", "", 20000);
        if gpv.code != 0 {
            anomalies += 1;
            add_chk(chk_names, chk_stat, chk_msgs, "pr1_ceiling", "FAIL", "gh pr view 1 failed");
        } else {
            var dry_out: u8[>..] = [];
            var perr:    u8[>..] = [];
            var warn_22 = false;
            let ok_f = gfork_mem::sdlc_apply_pr_fences(gpv.out[..], st, "check", "", dry_out, warn_22, perr);
            if !ok_f {
                anomalies += 1;
                var m: u8[>..] = [];
                format(m, "invalid PR #1 (", gpv.out.len, " B): ", perr[..]);
                add_chk(chk_names, chk_stat, chk_msgs, "pr1_ceiling", "FAIL", m[..]);
            } else if warn_22 {
                anomalies += 1;
                var m: u8[>..] = [];
                format(m, "PR_BUDGET_WARN: ", dry_out.len, "/25000 B (>22 KB ceiling)");
                add_chk(chk_names, chk_stat, chk_msgs, "pr1_ceiling", "WARN", m[..]);
            } else {
                var m: u8[>..] = [];
                format(m, dry_out.len, "/25000 B, fences OK");
                add_chk(chk_names, chk_stat, chk_msgs, "pr1_ceiling", "OK", m[..]);
            }
        }
    }

    let nchk = csr::csr_len(chk_names);
    if as_json {
        format(out_s, "{\"ok\":", if anomalies == 0 { "true" } else { "false" },
               ",\"verb\":\"sdlc\",\"sub\":\"doctor\",\"anomalies\":", anomalies,
               ",\"fixed\":", fixed, ",\"checks\":[");
        for ci in 0..nchk {
            if ci > 0 { out_s.push(','); }
            out_s.append("{\"name\":"); json::format_string(out_s, csr::csr_get(chk_names, ci));
            out_s.append(",\"status\":"); json::format_string(out_s, csr::csr_get(chk_stat, ci));
            out_s.append(",\"detail\":"); json::format_string(out_s, csr::csr_get(chk_msgs, ci));
            out_s.push('}');
        }
        out_s.append("]}\n");
    } else {
        format(out_s, "gmem sdlc doctor: ", if anomalies == 0 { "DOCTOR_OK" } else { "ANOMALIES" },
               " (anomalies=", anomalies, " fixed=", fixed, ")\n");
        for ci in 0..nchk {
            format(out_s, "  [", csr::csr_get(chk_stat, ci), "] ", csr::csr_get(chk_names, ci),
                   ": ", csr::csr_get(chk_msgs, ci), "\n");
        }
    }
    return if anomalies == 0 { 0 } else { 1 };
}

// ---- `54A-CAS-SPILL-TAINT-REPLAY`: `gmem sdlc replay-episodes --vs <baseline>` ----
struct ReplayMetrics {
    episodes:   i64  = 0,
    pos_labels: i64  = 0,
    post_seals: i64  = 0,
    auroc:      f64  = 0.5,
    brier_k:    f64  = 0.0,
    brier_c:    f64  = 0.0,
    brier_m:    f64  = 0.0,
    has_auroc:  bool = false,
}

pure fn is_unit_metric(v: f64) -> bool { return v >= 0.0 && v <= 1.0 && (v - v == 0.0); }

fn parse_replay_json_obj(raw: const u8[:], m: ReplayMetrics&) -> bool {
    m = ReplayMetrics {};
    var jr = json::reader(raw);
    if json::peek(jr) != '{' { return false; }
    var mask: u32 = 0;
    var dup = false;
    json::each_member_decoded(jr) { k =>
        if k == "episodes" { if (mask & 32) != 0 { dup = true; } mask |= 32; m.episodes = json::read_int(jr); }
        else if k == "pos_labels" { if (mask & 64) != 0 { dup = true; } mask |= 64; m.pos_labels = json::read_int(jr); }
        else if k == "post_seals" { if (mask & 16) != 0 { dup = true; } mask |= 16; m.post_seals = json::read_int(jr); }
        else if k == "ood_auroc" { if (mask & 8) != 0 { dup = true; } mask |= 8; m.auroc = json::read_number(jr); m.has_auroc = true; }
        else if k == "brier_kolmo" { if (mask & 1) != 0 { dup = true; } mask |= 1; m.brier_k = json::read_number(jr); }
        else if k == "brier_crown" { if (mask & 2) != 0 { dup = true; } mask |= 2; m.brier_c = json::read_number(jr); }
        else if k == "brier_metait" { if (mask & 4) != 0 { dup = true; } mask |= 4; m.brier_m = json::read_number(jr); }
        else { json::skip(jr); }
    };
    if !json::finish(jr) || dup || (mask & 7) != 7 { return false; }
    if !is_unit_metric(m.brier_k) || !is_unit_metric(m.brier_c) || !is_unit_metric(m.brier_m) { return false; }
    if !m.has_auroc || !is_unit_metric(m.auroc) { return false; }
    if m.episodes < 0 || m.pos_labels < 0 || m.post_seals < 0 { return false; }
    if (mask & 16) != 0 && m.post_seals == 0 { return false; }
    return true;
}

fn parse_replay_roots_jsonl(raw: const u8[:], m: ReplayMetrics&) -> bool {
    m = ReplayMetrics {};
    var sum_k:   f64                 = 0.0;
    var sum_c:   f64                 = 0.0;
    var sum_m:   f64                 = 0.0;
    var preds:   f64[>..]            = [];
    var labels:  i32[>..]            = [];
    var seen_ph: dictionary<u64, u8> = dictionary<u64, u8> {};
    var pos:     i64                 = 0;
    while pos < raw.len {
        var eol = pos;
        while eol < raw.len && raw[eol] != '\n' { eol += 1; }
        let line = trim(raw[pos..eol]);
        pos = eol + 1;
        if line.len == 0 { continue; }
        if line.len < 2 || line[0] != '{' { return false; }
        var jr = json::reader(line);
        var ph:      u8[>..] = [];
        var pre_h:   u8[>..] = [];
        var tk:      u8[>..] = [];
        var seal_h:  u8[>..] = [];
        var vbuf:    u8[>..] = [];
        var pk:      f64     = 0.0;
        var pc:      f64     = 0.0;
        var pm:      f64     = 0.0;
        var outc:    i64     = -1;
        var bmask_v: i64     = 0;
        var pmask:   u32     = 0;
        var dup = false;
        json::each_member_decoded(jr) { k =>
            if k == "phase" { if (pmask & 16) != 0 { dup = true; } pmask |= 16; vbuf.clear(); ph.clear(); ph.append(json::read_string(jr, vbuf)); }
            else if k == "ticket" { if (pmask & 32) != 0 { dup = true; } pmask |= 32; vbuf.clear(); tk.clear(); tk.append(json::read_string(jr, vbuf)); }
            else if k == "pre_hash" { if (pmask & 64) != 0 { dup = true; } pmask |= 64; vbuf.clear(); pre_h.clear(); pre_h.append(json::read_string(jr, vbuf)); }
            else if k == "seal_hash" { if (pmask & 128) != 0 { dup = true; } pmask |= 128; vbuf.clear(); seal_h.clear(); seal_h.append(json::read_string(jr, vbuf)); }
            else if k == "pred_kolmo" { if (pmask & 1) != 0 { dup = true; } pmask |= 1; pk = json::read_number(jr); }
            else if k == "pred_crown" { if (pmask & 2) != 0 { dup = true; } pmask |= 2; pc = json::read_number(jr); }
            else if k == "pred_metait" { if (pmask & 4) != 0 { dup = true; } pmask |= 4; pm = json::read_number(jr); }
            else if k == "outcome" { if (pmask & 8) != 0 { dup = true; } pmask |= 8; outc = json::read_int(jr); }
            else if k == "blame_mask" { if (pmask & 256) != 0 { dup = true; } pmask |= 256; bmask_v = json::read_int(jr); }
            else { json::skip(jr); }
        };
        if !json::finish(jr) || dup { return false; }
        if ph[..] != "POST" { continue; }
        if (pmask & 15) != 15 || (outc != 0 && outc != 1) || bmask_v < 0 || bmask_v > 4294967295 { return false; }
        if !is_unit_metric(pk) || !is_unit_metric(pc) || !is_unit_metric(pm) { return false; }
        // Require and verify cryptographic `seal_hash` unconditionally on `POST` seals!
        if seal_h.len != 64 { return false; }
        let want = gfork_mem::compute_seal_digest("POST", tk[..], pk, pc, pm, outc,
                                                  bmask_v as! u32, pre_h[..]);
        var want_hex: u8[>..] = [];
        blake3::to_hex(want, want_hex);
        if want_hex[..] != seal_h[..] { return false; }
        // Deduplicate `POST` seals by `pre_hash` (matches `sdlc_leaderboard_compute`).
        if pre_h.len > 0 {
            let dk = fnv1a_64(pre_h[..]);
            if contains(seen_ph, dk) { continue; }
            let _ = seen_ph.insert(dk, 1);
        }
        let y = outc as f64;
        sum_k += (pk - y) * (pk - y);
        sum_c += (pc - y) * (pc - y);
        sum_m += (pm - y) * (pm - y);
        m.post_seals += 1;
        m.episodes += 1;
        if outc != 0 { m.pos_labels += 1; }
        preds.push((pk + pc + pm) / 3.0);
        labels.push(outc as! i32);
    }
    if m.post_seals == 0 { return false; }
    let n = m.post_seals as f64;
    m.brier_k = sum_k / n;
    m.brier_c = sum_c / n;
    m.brier_m = sum_m / n;
    m.auroc = gfork_mem::compute_auroc(preds[..], labels[..]);
    m.has_auroc = true;
    return true;
}

fn load_replay_baseline(vs_path: const u8[:], m: ReplayMetrics&) -> bool {
    var raw: u8[>..] = [];
    if is_dir(vs_path) {
        var rp: u8[>..] = [];
        fs::join(rp, vs_path, ".gfork/episodes.roots.jsonl");
        if !read_file(rp[..], raw) || raw.len == 0 { return false; }
        return parse_replay_roots_jsonl(raw[..], m);
    }
    if !read_file(vs_path, raw) || raw.len == 0 { return false; }
    if parse_replay_json_obj(raw[..], m) { return true; }
    return parse_replay_roots_jsonl(raw[..], m);
}

fn cmd_sdlc_replay_episodes_vs(root_dir: const u8[:], vs_path: const u8[:], as_json: bool,
                               out_s: u8[>..]&) -> i64 {
    var base = ReplayMetrics {};
    if !load_replay_baseline(vs_path, base) {
        eprint("gmem sdlc replay-episodes: invalid or unreadable --vs baseline: ", vs_path);
        return 1;
    }
    var cur_json: u8[>..] = [];
    let rc = gfork_mem::sdlc_meta_replay_episodes(root_dir, true, cur_json);
    if rc != 0 { return rc; }
    var cur = ReplayMetrics {};
    if !parse_replay_json_obj(cur_json[..], cur) || cur.post_seals <= 0 {
        eprint("gmem sdlc replay-episodes: no current episodes to compare");
        return 1;
    }
    let d_bk = cur.brier_k - base.brier_k;
    let d_bc = cur.brier_c - base.brier_c;
    let d_bm = cur.brier_m - base.brier_m;
    let mean_db = (d_bk + d_bc + d_bm) / 3.0;
    let d_auroc = cur.auroc - base.auroc;
    let d_seals = cur.post_seals - base.post_seals;
    let verdict: const u8[:] = if mean_db < -0.000001 { "IMPROVED" }
                               else if mean_db > 0.000001 { "REGRESSED" }
                               else { "TIED" };
    if as_json {
        out_s.append("{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"replay-episodes\",\"vs\":");
        json::format_string(out_s, vs_path);
        format(out_s, ",\"verdict\":\"", verdict, "\",\"episodes\":", cur.episodes,
               ",\"base_episodes\":", base.episodes, ",\"delta_seals\":", d_seals,
               ",\"ood_auroc\":"); json::format_number(out_s, cur.auroc);
        out_s.append(",\"base_auroc\":"); json::format_number(out_s, base.auroc);
        out_s.append(",\"delta_auroc\":"); json::format_number(out_s, d_auroc);
        out_s.append(",\"brier_kolmo\":"); json::format_number(out_s, cur.brier_k);
        out_s.append(",\"brier_crown\":"); json::format_number(out_s, cur.brier_c);
        out_s.append(",\"brier_metait\":"); json::format_number(out_s, cur.brier_m);
        out_s.append(",\"delta_brier_kolmo\":"); json::format_number(out_s, d_bk);
        out_s.append(",\"delta_brier_crown\":"); json::format_number(out_s, d_bc);
        out_s.append(",\"delta_brier_metait\":"); json::format_number(out_s, d_bm);
        out_s.append(",\"mean_delta_brier\":"); json::format_number(out_s, mean_db);
        out_s.append("}\n");
    } else {
        format(out_s, "gmem sdlc replay-episodes --vs ", vs_path, ": verdict=", verdict,
               " delta_seals=", d_seals, " d_auroc=", d_auroc,
               " d_brier=[kolmo=", d_bk, ", crown=", d_bc, ", metait=", d_bm,
               "] mean_d_brier=", mean_db, "\n");
    }
    return 0;
}

// `54A-0-META-SIGNAL`: Fast BFS CAS size probe using `read_dir_du` (0 per-file stats, short-circuits > limit).
fn cas_dir_exceeds_bytes(cas_dir: const u8[:], limit: i64) -> bool {
    if limit <= 0 || !is_dir(cas_dir) { return false; }
    var q = csr::CsrBytes {};
    let _ = csr::csr_push(q, cas_dir);
    var qi:      i64     = 0;
    var total:   i64     = 0;
    var dirs:    u8[>..] = [];
    var hl:      u8[>..] = [];
    var cur_buf: u8[>..] = [];
    var cdir:    u8[>..] = [];
    while qi < csr::csr_len(q) {
        cur_buf.clear();
        cur_buf.append(csr::csr_get(q, qi));
        qi += 1;
        dirs.clear();
        hl.clear();
        var db: i64 = 0; var dd: i64 = 0; var df: i64 = 0;
        if !read_dir_du(cur_buf[..], dirs, db, dd, df, hl) { continue; }
        total += db;
        if total > limit { return true; }
        each_split(dirs[..], 0) { nm =>
            if nm.len > 0 && nm != "." && nm != ".." {
                cdir.clear();
                fs::join(cdir, cur_buf[..], nm);
                let _ = csr::csr_push(q, cdir[..]);
            }
        };
    }
    return total > limit;
}

fn resolve_goose_bin_opt(out: u8[>..]&) -> bool {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return true; }
    out.clear();
    let av = args();
    if av.len > 0 {
        let d = fs::dir(av[0]);
        if d.len > 0 {
            let c1 = str(d, "/goose.exe");
            if file_exists(c1[..]) { out.append(c1[..]); return true; }
            let c2 = str(d, "/goose");
            if file_exists(c2[..]) { out.append(c2[..]); return true; }
        }
    }
    if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return true; }
    if file_exists("build/goose") { out.append("build/goose"); return true; }
    return false;
}

// `54A-0-META-SIGNAL`: Read-only `gmem sdlc close-digest [<id>]` (canonical 5-line Telemetry Digest + SHAs + zombie worktrees!).
fn cmd_sdlc_close_digest(root_dir: const u8[:], tid: const u8[:], as_json: bool, out_s: u8[>..]&) -> i64 {
    out_s.clear();
    var st = gfork_mem::SdlcState {};
    if !gfork_mem::sdlc_load_state(root_dir, st, false) { return 1; }
    let cnt = gfork_mem::sdlc_count_entities(st);
    var ep_total: i64 = 0;
    var teach_t3: i64 = 0;
    gfork_mem::sdlc_count_episodes(root_dir, ep_total, teach_t3);
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(st.mmr_root, mmr_hx);
    let mmr16: const u8[:] = if mmr_hx.len >= 16 { mmr_hx[..16] } else { mmr_hx[..] };

    var ahx: u8[>..] = [];
    let _ = gfork_mem::sdlc_agents_prose_hash(root_dir, ahx);
    var ctxt: u8[>..] = [];
    let impl_tok = gfork_mem::sdlc_format_charter_slice(st, "implementor", ahx[..], ctxt);
    let res_tok = gfork_mem::sdlc_format_charter_slice(st, "researcher", ahx[..], ctxt);
    let charter_tok = max(impl_tok, res_tok);
    var agents_lines: i64     = 0;
    var ap:           u8[>..] = []; fs::join(ap, root_dir, "docs/agents.md");
    var araw:         u8[>..] = [];
    if read_file(ap[..], araw) {
        for b in araw { if b == '\n' { agents_lines += 1; } }
        if araw.len > 0 && araw[araw.len - 1] != '\n' { agents_lines += 1; }
    }

    var ls = gfork_mem::LeaderboardSummary {};
    gfork_mem::sdlc_leaderboard_compute(root_dir, "", ls);
    let max_savi = max(ls.savi_k, max(ls.savi_c, ls.savi_m));
    let best_mdl = max(ls.gain_k, max(ls.gain_c, ls.gain_m));

    var t_status: u8[>..] = [];
    var t_rework: i64     = 0;
    var t_muts:   i64     = 0;
    if tid.len > 0 {
        let ei = gfork_mem::sdlc_find_entity(st, tid);
        if ei >= 0 {
            t_status.append(gfork_mem::sdlc_str(st, st.entities[ei].status));
            t_rework = st.entities[ei].rework;
            t_muts = st.entities[ei].mutants;
        }
    }

    // Read-only git SHAs & zombie/prunable worktree hygiene check.
    var head_sha: u8[>..] = [];
    let gh = proc::run(["git", "-C", root_dir, "rev-parse", "--short=8", "HEAD"], "", "", 5000);
    if gh.code == 0 { head_sha.append(trim(gh.out[..])); } else { head_sha.append("none"); }
    var master_sha: u8[>..]     = [];
    var master_ref: const u8[:] = "";
    let mrefs: (const u8[:])[3] = ["upstream/master", "origin/master", "master"];
    for mr in mrefs {
        let gm = proc::run(["git", "-C", root_dir, "rev-parse", "--short=8", mr], "", "", 5000);
        if gm.code == 0 && trim(gm.out[..]).len >= 7 {
            master_sha.append(trim(gm.out[..]));
            master_ref = mr;
            break;
        }
    }
    if master_sha.len == 0 { master_sha.append("none"); }
    var behind: i64 = -1;
    if master_ref.len > 0 {
        let rng = str("HEAD..", master_ref);
        let gb = proc::run(["git", "-C", root_dir, "rev-list", "--count", rng[..]], "", "", 5000);
        if gb.code == 0 {
            let bv, ok_b = parse_int(trim(gb.out[..]));
            if ok_b { behind = bv; }
        }
    }
    var wt_total:    i64 = 0;
    var wt_prunable: i64 = 0;
    let gw = proc::run(["git", "-C", root_dir, "worktree", "list", "--porcelain"], "", "", 5000);
    if gw.code == 0 {
        each_split(gw.out[..], '\n') { ln_raw =>
            let ln = trim(ln_raw);
            if starts_with(ln, "worktree ") { wt_total += 1; }
            else if starts_with(ln, "prunable") { wt_prunable += 1; }
        };
    }
    let wt_extra = max(0, wt_total - 1);

    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"close-digest\",\"ticket\":");
        json::format_string(out_s, tid);
        format(out_s, ",\"ticket_status\":"); json::format_string(out_s, t_status[..]);
        format(out_s, ",\"ticket_rework\":", t_rework, ",\"ticket_mutants_survived\":", t_muts,
               ",\"episodes\":", ep_total, ",\"teach_tier3\":", teach_t3, ",\"mmr\":\"", mmr16,
               "\",\"done\":", cnt.done, ",\"in_progress\":", cnt.in_prog, ",\"planned\":", cnt.planned,
               ",\"friction\":", st.open_c0_friction, ",\"killed\":", cnt.killed, ",\"lessons\":", cnt.lessons,
               ",\"mutant_survivors\":", cnt.mut_surv,
               ",\"claimed_wip\":", st.wip_claimed, ",\"max_wip\":", st.active_charter.max_wip,
               ",\"verify_wip\":", st.wip_verify_queue, ",\"max_verify_queue\":", st.active_charter.max_vq,
               ",\"charter_tok\":", charter_tok, ",\"agents_md_lines\":", agents_lines,
               ",\"shadow_pre\":", ls.n_pre, ",\"shadow_post\":", ls.n_post, ",\"max_savi_wealth\":");
        json::format_number(out_s, max_savi);
        out_s.append(",\"best_mdl_gain\":"); json::format_number(out_s, best_mdl);
        out_s.append(",\"head_sha\":"); json::format_string(out_s, head_sha[..]);
        out_s.append(",\"master_sha\":"); json::format_string(out_s, master_sha[..]);
        format(out_s, ",\"behind_master\":", behind,
               ",\"worktrees_total\":", wt_total, ",\"worktrees_prunable\":", wt_prunable,
               ",\"worktrees_extra\":", wt_extra, "}\n");
    } else {
        format(out_s, "1. Episodes: live=", ep_total, " teach_t3=", teach_t3, " mmr=", mmr16, " events=", st.events_total, "\n");
        format(out_s, "2. SDLC: DONE=", cnt.done, " IN_PROG=", cnt.in_prog, " PLANNED=", cnt.planned,
               " FRICTION=", st.open_c0_friction, " KILLED=", cnt.killed, " LESSONS=", cnt.lessons,
               " WIP=", st.wip_claimed, "/", st.active_charter.max_wip,
               " VQ=", st.wip_verify_queue, "/", st.active_charter.max_vq, " MUT_SURV=", cnt.mut_surv);
        if tid.len > 0 { format(out_s, " [", tid, ":", t_status[..], " rw=", t_rework, " mut=", t_muts, "]"); }
        out_s.push('\n');
        format(out_s, "3. Economy: charter_tok=", charter_tok, "/195 wake_budget=512 docs/agents.md=", agents_lines, "/110\n");
        format(out_s, "4. Leaderboard: pre=", ls.n_pre, " post=", ls.n_post,
               " K=", ls.brier_k, " C=", ls.brier_c, " M=", ls.brier_m,
               " max_savi=", max_savi, " best_mdl=", best_mdl, "\n");
        format(out_s, "5. Git & Worktrees: HEAD=", head_sha[..], " master=", master_sha[..],
               " behind=", behind, " worktrees=", wt_total, " extra=", wt_extra, " prunable=", wt_prunable);
        if wt_prunable > 0 || wt_extra > 0 { out_s.append(" WARN_ZOMBIE_WORKTREES"); }
        out_s.push('\n');
    }
    return 0;
}

// Stdio MCP JSON-RPC 2.0 server (`gmem serve --mcp`) exposing the 9-verb ~340-tok tool schema (NO 10th verb!).
const MCP_TOOLS_SCHEMA: const u8[:] = "{\"tools\":[{\"name\":\"wake\",\"description\":\"Budgeted trusted wake pack with optional role-sliced CHARTER\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"budget\":{\"type\":\"integer\"},\"role\":{\"type\":\"string\"},\"next\":{\"type\":\"boolean\"}}}},{\"name\":\"find\",\"description\":\"Fuzzy file, multi-grep, sig, and memory search\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"top\":{\"type\":\"integer\"},\"mode\":{\"type\":\"string\"}},\"required\":[\"query\"]}},{\"name\":\"zoom\",\"description\":\"Merkle-Zoom L0-L3 node read\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"level\":{\"type\":\"integer\"}},\"required\":[\"id\"]}},{\"name\":\"note\",\"description\":\"Persist scrubbed verified memory node (defaults to draft tier)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"summary\":{\"type\":\"string\"},\"tier\":{\"type\":\"string\"},\"essential\":{\"type\":\"boolean\"},\"supersedes\":{\"type\":\"integer\"}},\"required\":[\"title\",\"summary\"]}},{\"name\":\"link\",\"description\":\"Add typed edge with PPR trust firewall\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"src\":{\"type\":\"integer\"},\"dst\":{\"type\":\"integer\"},\"kind\":{\"type\":\"string\"}},\"required\":[\"src\",\"dst\"]}},{\"name\":\"nap\",\"description\":\"Zero-LLM fast compaction and optional clone compression\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"compress\":{\"type\":\"boolean\"}}}},{\"name\":\"sync\",\"description\":\"CRDT fork/merge/conflicts/export/import\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sub\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"}},\"required\":[\"sub\"]}},{\"name\":\"verify\",\"description\":\"Verify store integrity and compiler tables\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"file\":{\"type\":\"string\"}}}},{\"name\":\"sdlc\",\"description\":\"Multiplexed SDLC ledger (status|stats|add|claim|submit|verify|merge|land|pr-sync|wt|doctor|charter|apply|drop|revive|fold|hook|plan|leaderboard|ask|explain|close-digest|reeval|replay-episodes|tune)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sub\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"},\"args\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}},\"required\":[\"sub\"]}}]}";
const MCP_PROMPTS_LIST: const u8[:] = "{\"prompts\":[{\"name\":\"gfork_workflow\",\"description\":\"Wake, inspect next contracted SDLC ticket, verify diffs, and merge cleanly\"},{\"name\":\"tla_review\",\"description\":\"98/2 deterministic goose tla review pre-push & MR verification workflow\"}]}";

fn serve_mcp(root_dir: const u8[:]) -> i64 {
    var warm_idx = gfork_mem::WorkspaceIndex { .. };
    var warm_ready = false;
    var warm_git = WarmGitState {};
    var raw_line: u8[>..] = [];
    var out_line: u8[>..] = [];
    while true {
        raw_line.clear();
        if !read_line(raw_line) { break; }
        let line = trim(raw_line[..]);
        if line.len < 2 || line[0] != '{' { continue; }
        var jr = json::reader(line);
        var has_id = false;
        var id_is_str = false;
        var id_num:      i64      = 0;
        var id_str:      u8[>..]  = [];
        var method:      u8[>..]  = [];
        var tool_name:   u8[>..]  = [];
        var a_query:     u8[>..]  = [];
        var a_title:     u8[>..]  = [];
        var a_summary:   u8[>..]  = [];
        var a_sub:       u8[>..]  = [];
        var a_arg:       u8[>..]  = [];
        var a_args_pool: u8[>..]  = [];
        var a_args_off:  i64[>..] = [];
        var a_args_len:  i64[>..] = [];
        var a_tier:      u8[>..]  = [];
        a_tier.append("draft"); // `CP-211`: default MCP/agent notes to SessionDraft!
        var a_mode: u8[>..] = [];
        a_mode.append("all");
        var a_compress = false;
        var a_kind: u8[>..] = [];
        a_kind.append("rel");
        var a_file: u8[>..] = [];
        var a_role: u8[>..] = [];
        var a_next = false;
        var a_id:  i64 = 0;
        var a_lvl: i64 = 1;
        var a_bud: i64 = 256;
        var a_top: i64 = 5;
        var a_src: i64 = -1;
        var a_dst: i64 = -1;
        var a_sup: i64 = -1;
        var a_has_sup = false;
        var a_ess = false;
        var sc: u8[>..] = [];
        json::each_member(jr) { k =>
            if k == "id" {
                has_id = true;
                if json::peek(jr) == '"' {
                    id_is_str = true;
                    sc.clear(); id_str.clear(); id_str.append(json::read_string(jr, sc));
                } else {
                    id_num = json::read_int(jr);
                }
            }
            else if k == "method" { sc.clear(); method.clear(); method.append(json::read_string(jr, sc)); }
            else if k == "params" {
                json::each_member(jr) { pk =>
                    if pk == "name" { sc.clear(); tool_name.clear(); tool_name.append(json::read_string(jr, sc)); }
                    else if pk == "arguments" {
                        json::each_member(jr) { ak =>
                            if ak == "query" { sc.clear(); a_query.clear(); a_query.append(json::read_string(jr, sc)); }
                            else if ak == "title" { sc.clear(); a_title.clear(); a_title.append(json::read_string(jr, sc)); }
                            else if ak == "summary" { sc.clear(); a_summary.clear(); a_summary.append(json::read_string(jr, sc)); }
                            else if ak == "sub" { sc.clear(); a_sub.clear(); a_sub.append(json::read_string(jr, sc)); }
                            else if ak == "arg" { sc.clear(); a_arg.clear(); a_arg.append(json::read_string(jr, sc)); }
                            else if ak == "args" {
                                json::each_element(jr) {
                                    sc.clear();
                                    let s = json::read_string(jr, sc);
                                    a_args_off.push(a_args_pool.len);
                                    a_args_len.push(s.len);
                                    a_args_pool.append(s);
                                };
                            }
                            else if ak == "tier" { sc.clear(); a_tier.clear(); a_tier.append(json::read_string(jr, sc)); }
                            else if ak == "mode" { sc.clear(); a_mode.clear(); a_mode.append(json::read_string(jr, sc)); }
                            else if ak == "compress" { a_compress = json::read_bool(jr); }
                            else if ak == "kind" { sc.clear(); a_kind.clear(); a_kind.append(json::read_string(jr, sc)); }
                            else if ak == "file" { sc.clear(); a_file.clear(); a_file.append(json::read_string(jr, sc)); }
                            else if ak == "role" { sc.clear(); a_role.clear(); a_role.append(json::read_string(jr, sc)); }
                            else if ak == "next" { a_next = json::read_bool(jr); }
                            else if ak == "id" { a_id = json::read_int(jr); }
                            else if ak == "level" { a_lvl = json::read_int(jr); }
                            else if ak == "budget" { a_bud = json::read_int(jr); }
                            else if ak == "top" { a_top = json::read_int(jr); }
                            else if ak == "src" { a_src = json::read_int(jr); }
                            else if ak == "dst" { a_dst = json::read_int(jr); }
                            else if ak == "supersedes" { a_sup = json::read_int(jr); a_has_sup = true; }
                            else if ak == "essential" { a_ess = json::read_bool(jr); }
                            else { json::skip(jr); }
                        };
                    } else { json::skip(jr); }
                };
            } else { json::skip(jr); }
        };
        if !json::finish(jr) || !has_id { continue; }
        out_line.clear();
        var id_tok: u8[>..] = [];
        if id_is_str { json::format_string(id_tok, id_str[..]); }
        else { format(id_tok, id_num); }
        if method[..] == "initialize" {
            format(out_line, "{\"jsonrpc\":\"2.0\",\"id\":", id_tok[..],
                   ",\"result\":{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{\"name\":\"gmem\",\"version\":\"0.4.0\"},",
                   "\"instructions\":\"Call wake(role='implementor',next=true) first; use sdlc for zero-overwrite ledger updates; verify diffs via goose sdlc verify.\",",
                   "\"capabilities\":{\"tools\":{},\"prompts\":{}}}}\n");
        } else if method[..] == "prompts/list" {
            format(out_line, "{\"jsonrpc\":\"2.0\",\"id\":", id_tok[..], ",\"result\":", MCP_PROMPTS_LIST, "}\n");
        } else if method[..] == "prompts/get" {
            let ptxt: const u8[:] = if tool_name[..] == "tla_review" {
                "Run `goose tla review` first, inspect only irreducible Tier-C spec semantics, then finalize with `--finalize`."
            } else {
                "Run `gmem wake --role=implementor --next`, implement cleanly, verify with `goose sdlc verify`, and update `.gfork/sdlc.jsonl` via `gmem sdlc`."
            };
            format(out_line, "{\"jsonrpc\":\"2.0\",\"id\":", id_tok[..],
                   ",\"result\":{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":");
            json::format_string(out_line, ptxt);
            out_line.append("}}]}}\n");
        } else if method[..] == "tools/list" {
            format(out_line, "{\"jsonrpc\":\"2.0\",\"id\":", id_tok[..], ",\"result\":", MCP_TOOLS_SCHEMA, "}\n");
        } else if method[..] == "tools/call" {
            var body: u8[>..] = [];
            var rc:   i64     = 0;
            if tool_name[..] == "wake" { rc = cmd_wake(root_dir, a_query[..], a_bud, 1, a_role[..], a_next, true, body); }
            else if tool_name[..] == "find" {
                if a_mode[..] == "sig" {
                    sync_warm_index(warm_idx, warm_ready, warm_git, root_dir);
                    rc = cmd_find_sig_with_idx(warm_idx, a_query[..], a_top, true, body);
                } else {
                    if a_mode[..] == "all" || a_mode[..] == "files" || a_mode[..] == "grep" {
                        sync_warm_index(warm_idx, warm_ready, warm_git, root_dir);
                    }
                    rc = cmd_find_with_idx(warm_idx, root_dir, a_query[..], a_top, a_mode[..], 1, true, body);
                }
            }
            else if tool_name[..] == "zoom" {
                if a_lvl < 0 || a_lvl > 3 { rc = 2; body.append("{\"ok\":false,\"error\":\"invalid level 0..3\"}"); }
                else {
                    var ids: u8[>..] = []; format(ids, a_id);
                    rc = cmd_zoom(root_dir, ids[..], a_lvl as! u8, 1, true, body);
                }
            } else if tool_name[..] == "note" {
                if a_has_sup && a_sup < 0 { rc = 2; body.append("{\"ok\":false,\"error\":\"supersedes must be >= 0\"}"); }
                else { rc = cmd_note(root_dir, a_title[..], a_summary[..], "", a_tier[..], a_ess, a_file[..], 1, true, body, a_sup); }
            } else if tool_name[..] == "link" {
                var ss: u8[>..] = []; format(ss, a_src);
                var ds: u8[>..] = []; format(ds, a_dst);
                rc = cmd_link(root_dir, ss[..], ds[..], a_kind[..], true, body);
            } else if tool_name[..] == "nap" { rc = cmd_nap(root_dir, 2, 2, a_compress, true, body); }
            else if tool_name[..] == "sync" { rc = cmd_sync(root_dir, a_sub[..], a_arg[..], true, body); }
            else if tool_name[..] == "verify" { rc = cmd_verify(root_dir, a_file[..], true, body); }
            else if tool_name[..] == "sdlc" {
                var sav: (const u8[:])[>..] = [];
                if a_sub.len > 0 { sav.push(a_sub[..]); }
                if a_arg.len > 0 { sav.push(a_arg[..]); }
                for ak_i in 0..a_args_off.len {
                    let s0 = a_args_off[ak_i];
                    sav.push(a_args_pool[s0..s0 + a_args_len[ak_i]]);
                }
                rc = cmd_sdlc(root_dir, sav[..], true, body);
            }
            else { rc = 1; body.append("{\"ok\":false,\"error\":\"unknown tool\"}"); }
            format(out_line, "{\"jsonrpc\":\"2.0\",\"id\":", id_tok[..], ",\"result\":{\"isError\":",
                   if rc != 0 { "true" } else { "false" }, ",\"content\":[{\"type\":\"text\",\"text\":");
            json::format_string(out_line, trim(body[..]));
            out_line.append("}]}}\n");
        }
        if out_line.len > 0 {
            write_stdout(out_line[..]);
            flush_stdout();
        }
    }
    return 0;
}

// Persistent `0x474B` (`"GK"`) `AF_UNIX` UDS daemon (`47B`, killing Win11's 22 ms spawn tax!).
fn uds_read_exact(fd: i64, rx_buf: u8[>..]&, rx_pos: i64&, dst: u8[>..]&, need: i64) -> bool {
    dst.clear();
    if need < 0 { return false; }
    while rx_buf.len - rx_pos < need {
        if rx_pos > 0 {
            let rem = rx_buf.len - rx_pos;
            for k in 0..rem { rx_buf[k] = rx_buf[rx_pos + k]; }
            rx_buf.resize(rem, 0);
            rx_pos = 0;
        }
        let n = tcp::recv(fd, rx_buf, 5000);
        if n <= 0 { return false; }
    }
    dst.append(rx_buf[rx_pos..rx_pos + need]);
    rx_pos += need;
    if rx_pos == rx_buf.len { rx_buf.clear(); rx_pos = 0; }
    return true;
}

fn serve_uds(root_dir: const u8[:], sock_path: const u8[:], max_reqs: i64) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) {
        eprint("gmem serve --uds: corrupt or tampered .gfork/mem/store.gfmem (fail-closed)");
        return 1;
    }
    on_signal();
    let _ = delete_file(sock_path);
    let srv, ok_l = tcp::listen_unix(sock_path);
    if !ok_l {
        eprint("gmem serve --uds: listen_unix failed on ", sock_path);
        return 1;
    }
    defer { tcp::close(srv); let _ = delete_file(sock_path); };
    var handled: i64     = 0;
    var rx_buf:  u8[>..] = [];
    var hdr_b:   u8[>..] = [];
    var kv_b:    u8[>..] = [];
    var resp_b:  u8[>..] = [];
    var out_b:   u8[>..] = [];
    while signal_fired() == 0 && (max_reqs <= 0 || handled < max_reqs) {
        let cli, ok_a = tcp::accept(srv, 500);
        if !ok_a { continue; }
        rx_buf.clear();
        var rx_pos: i64 = 0;
        while signal_fired() == 0 && (max_reqs <= 0 || handled < max_reqs) {
            if !uds_read_exact(cli, rx_buf, rx_pos, hdr_b, gfork_sidecar::GK_REQ_HDR) { break; }
            let req = gfork_sidecar::decode_req_hdr(hdr_b[..]);
            if !req.ok { break; }
            kv_b.clear();
            if req.klen + req.vlen > 0 && !uds_read_exact(cli, rx_buf, rx_pos, kv_b, req.klen + req.vlen) { break; }
            let key = kv_b[..req.klen];
            let val = kv_b[req.klen..];
            out_b.clear();
            var status = gfork_sidecar::ST_OK;
            if req.op == gfork_sidecar::OP_SNAP_INFO {
                format(out_b, "PONG nodes=", st.spans.len);
            } else if req.op == gfork_sidecar::OP_PUT {
                // `CP-211`: UDS `OP_PUT` defaults to `SessionDraft` (never auto-elevating to `UserAuthored`!).
                let nid, ok_p = gfork_mem::mem_put_node(st, 1, gfork_mem::TrustTier.SessionDraft,
                                                        0, key, val, val, 0, 0, now_ms_u64(), false);
                if ok_p && save_store(root_dir, st) { format(out_b, nid); }
                else { status = gfork_sidecar::ST_ERR; }
            } else if req.op == gfork_sidecar::OP_GET {
                var hits: gfork_mem::MemRecallHit[>..] = [];
                let nh = gfork_mem::mem_lexical_recall(st, 1, key, gfork_mem::TrustTier.SessionDraft, 5, hits);
                if nh > 0 { format(out_b, hits[0].node_id, ":", gfork_mem::mem_node_l0(st, hits[0].node_id)); }
                else { status = gfork_sidecar::ST_NOT_FOUND; }
            } else {
                status = gfork_sidecar::ST_ERR;
            }
            if gfork_sidecar::encode_resp(status, req.req_id, st.cur_lsn, out_b[..], resp_b) {
                let _ = tcp::send(cli, resp_b[..]);
            }
            handled += 1;
        }
        tcp::close(cli);
    }
    return 0;
}

fn ping_uds(sock_path: const u8[:]) -> i64 {
    let fd, ok_c = tcp::connect_unix(sock_path, 3000);
    if !ok_c { eprint("gmem ping --uds: cannot connect to ", sock_path); return 1; }
    defer { tcp::close(fd); };
    var req_b: u8[>..] = [];
    let _ = gfork_sidecar::encode_req(gfork_sidecar::OP_SNAP_INFO, 1, "ping", "", req_b);
    if !tcp::send(fd, req_b[..]) { return 1; }
    var rx_buf: u8[>..] = [];
    var rx_pos: i64     = 0;
    var hdr_b:  u8[>..] = [];
    if !uds_read_exact(fd, rx_buf, rx_pos, hdr_b, gfork_sidecar::GK_RESP_HDR) { return 1; }
    let resp = gfork_sidecar::decode_resp_hdr(hdr_b[..]);
    if !resp.ok || resp.status != gfork_sidecar::ST_OK { return 1; }
    var pay: u8[>..] = [];
    if resp.vlen > 0 && !uds_read_exact(fd, rx_buf, rx_pos, pay, resp.vlen) { return 1; }
    write_stdout(pay[..]);
    write_stdout("\n");
    return 0;
}

fn main() {
    let av = args();
    if av.len < 2 || av[1] == "--help" || av[1] == "-h" {
        print("Usage: gmem <verb> [args...] [--dir <root>] [--format=text|json|--json]\n\n",
              "Verbs:\n",
              "  init    Initialize `.gfork/mem/` workspace index & verified memory store\n",
              "  wake    Pack high-value context notes & hot files within `--budget <tok>`\n",
              "  find    Fuzzy file + grep + memory search (`--mode=all|files|grep|mem --top <k>`)\n",
              "  zoom    Inspect a memory node or file at `--level=0|1|2|3`\n",
              "  note    Record a verified note (`--tier=draft|user|untrusted --essential --supersedes <id> --ast-file <f>`)\n",
              "  link    Add a typed graph edge (`--kind=call|field|import|rel`)\n",
              "  nap     Compact old session notes (`--mode=fast --keep-head <n> --keep-tail <n>`)\n",
              "  sync    Branch/merge/export/import memory stores (`fork|merge|conflicts|export|import`)\n",
              "  verify  Verify AST/claim integrity (`--file <f.goose>`)\n",
              "  sdlc    Zero-loss SDLC ledger (`status|add|claim|submit|verify|merge|charter|fold|plan`)\n",
              "  serve   Run MCP (`--mcp`) or zero-spawn UDS (`--uds <sock>`) server\n",
              "  ping    Health-check a running `--uds <sock>` server");
        return;
    }
    let verb = av[1];
    if verb == "help" {
        if av.len >= 3 && av[2] == "--agent" {
            write_stdout(EMBED_AGENTS_MD);
            return;
        }
        print("Use `gmem --help` or `gmem help --agent` for the offline agent reference.");
        return;
    }
    var root_dir: u8[>..] = [];
    root_dir.append(".");
    if verb == "sdlc" {
        var sd_args: (const u8[:])[>..] = [];
        for k in 2..av.len { sd_args.push(av[k]); }
        var out_sd: u8[>..] = [];
        let rc_sd = cmd_sdlc(root_dir[..], sd_args[..], false, out_sd);
        if out_sd.len > 0 { write_stdout(out_sd[..]); }
        if rc_sd != 0 { exit(rc_sd); }
        return;
    }
    var query:         u8[>..] = [];
    var role_s:        u8[>..] = [];
    var skeleton_cone: u8[>..] = [];
    var want_next = false;
    var do_compress = false;
    var find_sig = false;
    var raw_in: u8[>..] = [];
    var tier_s: u8[>..] = [];
    tier_s.append("draft"); // `CP-211`: default `gmem note` to SessionDraft!
    var mode: u8[>..] = [];
    mode.append("all");
    var kind_s: u8[>..] = [];
    kind_s.append("rel");
    var ast_file:      u8[>..] = [];
    var target_file:   u8[>..] = [];
    var sock_path:     u8[>..] = [];
    var budget_tok:    i64     = 512;
    var top_k:         i64     = 8;
    var level:         i64     = 1;
    var tenant:        i64     = 1;
    var kh:            i64     = 2;
    var kt:            i64     = 2;
    var max_reqs:      i64     = 0;
    var supersedes_id: i64     = -1;
    var essential = false;
    var as_json = false;
    var serve_mcp_flag = false;
    var pos_args: (const u8[:])[>..] = [];

    var i: i64 = 2;
    while i < av.len {
        let a = av[i];
        if a == "--json" || a == "--format=json" { as_json = true; }
        else if a == "--format=text" { as_json = false; }
        else if a == "--essential" { essential = true; }
        else if a == "--compress" { do_compress = true; }
        else if a == "--sig" { find_sig = true; }
        else if a == "--next" { want_next = true; }
        else if a == "--skeleton" && i + 1 < av.len { skeleton_cone.clear(); skeleton_cone.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--skeleton=") { skeleton_cone.clear(); skeleton_cone.append(a[11..]); }
        else if a == "--role" && i + 1 < av.len { role_s.clear(); role_s.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--role=") { role_s.clear(); role_s.append(a[7..]); }
        else if a == "--mcp" { serve_mcp_flag = true; }
        else if a == "--dir" && i + 1 < av.len { root_dir.clear(); root_dir.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--dir=") { root_dir.clear(); root_dir.append(a[6..]); }
        else if a == "--query" && i + 1 < av.len { query.clear(); query.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--query=") { query.clear(); query.append(a[8..]); }
        else if a == "--raw" && i + 1 < av.len { raw_in.clear(); raw_in.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--tier=") { tier_s.clear(); tier_s.append(a[7..]); }
        else if starts_with(a, "--mode=") { mode.clear(); mode.append(a[7..]); }
        else if starts_with(a, "--kind=") { kind_s.clear(); kind_s.append(a[7..]); }
        else if a == "--ast-file" && i + 1 < av.len { ast_file.clear(); ast_file.append(av[i + 1]); i += 1; }
        else if a == "--file" && i + 1 < av.len { target_file.clear(); target_file.append(av[i + 1]); i += 1; }
        else if a == "--uds" && i + 1 < av.len { sock_path.clear(); sock_path.append(av[i + 1]); i += 1; }
        else if starts_with(a, "--uds=") { sock_path.clear(); sock_path.append(a[6..]); }
        else if a == "--budget" {
            if i + 1 >= av.len { eprint("gmem: --budget requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v <= 0 { eprint("gmem: invalid --budget: ", av[i + 1]); exit(2); }
            budget_tok = v; i += 1;
        }
        else if a == "--top" {
            if i + 1 >= av.len { eprint("gmem: --top requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v <= 0 { eprint("gmem: invalid --top: ", av[i + 1]); exit(2); }
            top_k = v; i += 1;
        }
        else if starts_with(a, "--level=") {
            let v, ok = parse_int(a[8..]);
            if !ok || v < 0 || v > 3 { eprint("gmem: --level must be 0..3: ", a[8..]); exit(2); }
            level = v;
        }
        else if a == "--tenant" {
            if i + 1 >= av.len { eprint("gmem: --tenant requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 || v > 4294967295 { eprint("gmem: invalid --tenant: ", av[i + 1]); exit(2); }
            tenant = v; i += 1;
        }
        else if a == "--keep-head" {
            if i + 1 >= av.len { eprint("gmem: --keep-head requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("gmem: invalid --keep-head: ", av[i + 1]); exit(2); }
            kh = v; i += 1;
        }
        else if a == "--keep-tail" {
            if i + 1 >= av.len { eprint("gmem: --keep-tail requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("gmem: invalid --keep-tail: ", av[i + 1]); exit(2); }
            kt = v; i += 1;
        }
        else if a == "--max-reqs" {
            if i + 1 >= av.len { eprint("gmem: --max-reqs requires an integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("gmem: invalid --max-reqs: ", av[i + 1]); exit(2); }
            max_reqs = v; i += 1;
        }
        else if a == "--supersedes" {
            if i + 1 >= av.len { eprint("gmem: --supersedes requires a non-negative integer"); exit(2); }
            let v, ok = parse_int(av[i + 1]);
            if !ok || v < 0 { eprint("gmem: invalid --supersedes: ", av[i + 1]); exit(2); }
            supersedes_id = v; i += 1;
        }
        else if starts_with(a, "--supersedes=") {
            let v, ok = parse_int(a[13..]);
            if !ok || v < 0 { eprint("gmem: invalid --supersedes: ", a[13..]); exit(2); }
            supersedes_id = v;
        }
        else if a.len > 0 && a[0] == '-' {
            eprint("gmem: unknown option: ", a);
            exit(2);
        }
        else { pos_args.push(a); }
        i += 1;
    }

    var out_s: u8[>..] = [];
    var rc:    i64     = 0;
    if verb == "init" {
        rc = cmd_init(root_dir[..], as_json);
    } else if verb == "wake" {
        let q: const u8[:] = if query.len > 0 { query[..] } else if pos_args.len > 0 { pos_args[0] } else { "" };
        rc = cmd_wake(root_dir[..], q, budget_tok, tenant as! u32, role_s[..], want_next, as_json, out_s);
        if rc == 0 && skeleton_cone.len > 0 {
            if !as_json {
                append_cone_skeleton(root_dir[..], skeleton_cone[..], out_s);
            } else {
                var sk_txt: u8[>..] = [];
                append_cone_skeleton(root_dir[..], skeleton_cone[..], sk_txt);
                // Splice `"skeleton":...` right before final `}` of wake JSON!
                var end_cb = out_s.len - 1;
                while end_cb >= 0 && (out_s[end_cb] == '\n' || out_s[end_cb] == '\r' || out_s[end_cb] == ' ') { end_cb -= 1; }
                if end_cb > 0 && out_s[end_cb] == '}' {
                    var merged: u8[>..] = [];
                    merged.append(out_s[..end_cb]);
                    merged.append(",\"skeleton\":");
                    json::format_string(merged, sk_txt[..]);
                    merged.append(out_s[end_cb..]);
                    out_s.clear(); out_s.append(merged[..]);
                }
            }
        }
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "find" {
        let q: const u8[:] = if pos_args.len > 0 { pos_args[0] } else { query[..] };
        if find_sig || mode[..] == "sig" {
            rc = cmd_find_sig(root_dir[..], q, top_k, as_json, out_s);
        } else {
            rc = cmd_find(root_dir[..], q, top_k, mode[..], tenant as! u32, as_json, out_s);
        }
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "zoom" {
        let id_s: const u8[:] = if pos_args.len > 0 { pos_args[0] } else { "0" };
        rc = cmd_zoom(root_dir[..], id_s, level as! u8, tenant as! u32, as_json, out_s);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "note" {
        if pos_args.len < 2 { eprint("gmem note <title> <summary>"); exit(2); }
        rc = cmd_note(root_dir[..], pos_args[0], pos_args[1], raw_in[..], tier_s[..],
                      essential, ast_file[..], tenant as! u32, as_json, out_s, supersedes_id);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "link" {
        if pos_args.len < 2 { eprint("gmem link <src_id> <dst_id>"); exit(2); }
        rc = cmd_link(root_dir[..], pos_args[0], pos_args[1], kind_s[..], as_json, out_s);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "nap" {
        rc = cmd_nap(root_dir[..], kh, kt, do_compress, as_json, out_s);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "sync" {
        let sub: const u8[:] = if pos_args.len > 0 { pos_args[0] } else { "conflicts" };
        let arg: const u8[:] = if pos_args.len > 1 { pos_args[1] } else { "" };
        rc = cmd_sync(root_dir[..], sub, arg, as_json, out_s);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "verify" {
        rc = cmd_verify(root_dir[..], target_file[..], as_json, out_s);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "serve" {
        if serve_mcp_flag { rc = serve_mcp(root_dir[..]); }
        else if sock_path.len > 0 { rc = serve_uds(root_dir[..], sock_path[..], max_reqs); }
        else { eprint("gmem serve: pass --mcp or --uds <sock>"); rc = 2; }
    } else if verb == "ping" {
        if sock_path.len == 0 { eprint("gmem ping: pass --uds <sock>"); rc = 2; }
        else { rc = ping_uds(sock_path[..]); }
    } else {
        eprint("gmem: unknown verb: ", verb);
        rc = 2;
    }
    if rc != 0 { exit(rc); }
}
