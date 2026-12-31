// Stage 49C + Step 52-0 (`CP-210a`): Unified 9-Verb Agent Memory, Verified SDLC Ledger & Search CLI / MCP / UDS
//
// 9-Verb Singular DX (~340-tok LLM schema):
//   gmem wake   [--dir <root>] [--query <q>] [--budget <tok>] [--role=researcher|implementor|verifier] [--next] [--tenant <id>] [--format=text|json]
//   gmem find   <query> [--dir <root>] [--top <k>] [--mode=all|files|grep|mem] [--format=text|json]
//   gmem zoom   <node_id> [--level=0|1|2|3] [--dir <root>] [--tenant <id>]
//   gmem note   <title> <summary> [--raw <t>] [--tier=draft|user|untrusted] [--essential] [--ast-file <f>] [--dir <root>] [--tenant <id>]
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
import std, os, fs, proc, json, blake3, binary, cas, gfork_pack.pac;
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

fn mem_bundle_path(root_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    fs::join(out, root_dir, ".gfork/mem/store.gfmem");
}

fn mem_edges_path(root_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    fs::join(out, root_dir, ".gfork/mem/edges.jsonl");
}

fn load_store(root_dir: const u8[:], st: gfork_mem::MemStore&) -> bool {
    gfork_mem::mem_store_init(st, root_dir);
    var p: u8[>..] = [];
    mem_bundle_path(root_dir, p);
    if !file_exists(p[..]) { return true; }
    var raw: u8[>..] = [];
    if !read_file(p[..], raw) || raw.len == 0 { return false; }
    let key = derive_store_key(root_dir);
    let _, ok = gfork_mem::gfmem_import(raw[..], key, st, now_ms_u64());
    return ok;
}

fn save_store(root_dir: const u8[:], st: const gfork_mem::MemStore&) -> bool {
    var sid: u8[>..] = [];
    if !gfork_mem::ensure_store_v1(root_dir, sid) { return false; }
    var mem_dir: u8[>..] = [];
    fs::join(mem_dir, root_dir, ".gfork/mem");
    let _ = fs::make_dirs(mem_dir[..]);
    var p: u8[>..] = [];
    mem_bundle_path(root_dir, p);
    var raw: u8[>..] = [];
    let key = derive_store_key(root_dir);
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

fn cmd_init(root_dir: const u8[:], as_json: bool) -> i64 {
    var gdir: u8[>..] = [];
    fs::join(gdir, root_dir, ".gfork");
    var mdir: u8[>..] = [];
    fs::join(mdir, gdir[..], "mem");
    var cdir: u8[>..] = [];
    fs::join(cdir, gdir[..], "cas");
    let _ = fs::make_dirs(mdir[..]);
    let _ = fs::make_dirs(cdir[..]);
    var sid: u8[>..] = [];
    let _ = gfork_mem::ensure_store_v1(root_dir, sid);
    var st = gfork_mem::MemStore { .. };
    gfork_mem::mem_store_init(st, root_dir);
    var bp: u8[>..] = [];
    mem_bundle_path(root_dir, bp);
    if !file_exists(bp[..]) {
        if !save_store(root_dir, st) {
            eprint("gmem init: failed to write ", bp[..]);
            return 1;
        }
    }
    if as_json {
        var o: u8[>..] = [];
        o.append("{\"ok\":true,\"verb\":\"init\",\"root\":");
        json::format_string(o, root_dir);
        o.append(",\"store\":\".gfork/mem/store.gfmem\"}\n");
        write_stdout(o[..]);
    } else {
        print("Initialized gmem store at ", root_dir, "/.gfork/mem/store.gfmem");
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
    var i: i64 = 0;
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
        var best_k: i64 = -1;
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
    var charter_tok: i64 = 0;
    var agents_hx: u8[>..] = [];
    let _ = gfork_mem::sdlc_agents_prose_hash(root_dir, agents_hx);
    if role.len > 0 && has_sdlc {
        charter_tok = gfork_mem::sdlc_format_charter_slice(sdlc_st, role, agents_hx[..], charter_txt);
    }
    let next_i = if has_sdlc && (want_next || role == "implementor") {
        gfork_mem::sdlc_pick_next_contracted(sdlc_st)
    } else { -1 };

    var nids: u32[>..] = [];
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
    let mem_budget = max(budget_tok - charter_tok, 0);
    var packed: gfork_mem::ZoomPick[>..] = [];
    var evicted_pac = pac::Pac {};
    var spill = gfork_mem::PackSpillReport {};
    let used_tok = gfork_mem::pack_zoom_budget_checked(st, tenant, nids[..], scores[..], mem_budget,
                                                       gfork_mem::TrustTier.SessionDraft, packed, evicted_pac, spill);
    // `53A-SPILL-GUARD` + `53C-REGIMES-EPOCH-IMMUNE`: Cone-filtered relevance selection for kills/lessons!
    var filter_s: u8[>..] = [];
    if query.len > 0 { filter_s.append(query); filter_s.push(' '); }
    if next_i >= 0 {
        let ne = sdlc_st.entities[next_i];
        filter_s.append(gfork_mem::sdlc_str(sdlc_st, ne.id)); filter_s.push(' ');
        filter_s.append(gfork_mem::sdlc_str(sdlc_st, ne.cone)); filter_s.push(' ');
        filter_s.append(gfork_mem::sdlc_str(sdlc_st, ne.title));
    }
    var kill_idxs: i64[>..] = [];
    var kill_scores: i64[>..] = [];
    var lesson_idxs: i64[>..] = [];
    var lesson_scores: i64[>..] = [];
    if has_sdlc && role.len > 0 {
        for ei in 0..sdlc_st.entities.len {
            let e = sdlc_st.entities[ei];
            let ek = gfork_mem::sdlc_str(sdlc_st, e.kind);
            let es = gfork_mem::sdlc_str(sdlc_st, e.status);
            if ek == "KILL" || es == "KILLED" || es == "DROPPED" {
                let cs = wake_cone_score(filter_s[..], gfork_mem::sdlc_str(sdlc_st, e.id),
                                         gfork_mem::sdlc_str(sdlc_st, e.cone),
                                         gfork_mem::sdlc_str(sdlc_st, e.title),
                                         gfork_mem::sdlc_str(sdlc_st, e.summary));
                let drop_boost: i64 = if role == "researcher" && es == "DROPPED" { 10000 } else { 0 };
                kill_idxs.push(ei);
                kill_scores.push(drop_boost + cs * 10);
            }
            if ek == "LESSON" {
                let cs = wake_cone_score(filter_s[..], gfork_mem::sdlc_str(sdlc_st, e.id),
                                         gfork_mem::sdlc_str(sdlc_st, e.cone),
                                         gfork_mem::sdlc_str(sdlc_st, e.title),
                                         gfork_mem::sdlc_str(sdlc_st, e.summary));
                lesson_idxs.push(ei);
                lesson_scores.push(cs * 10);
            }
        }
    }
    let total_kills = kill_idxs.len;
    let total_lessons = lesson_idxs.len;
    let kill_cap: i64 = if as_json { 8 } else { 6 };
    let lesson_cap: i64 = if as_json { 6 } else { 4 };
    var sel_kills: i64[>..] = [];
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
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"wake\",\"capacity_state\":\"",
               if cap_exceeded { "CAPACITY_EXCEEDED" } else { "WITHIN_CAPACITY" },
               "\",\"truncated_kills\":", trunc_kills, ",\"truncated_lessons\":", trunc_lessons,
               ",\"evicted_essential\":", spill.evicted_essential, ",\"evicted_total\":", spill.evicted_total,
               ",\"spill_bloom_saturated\":", if spill.spill_bloom.saturated { "true" } else { "false" },
               ",\"nodes\":", packed.len,
               ",\"used_tok\":", used_tok + charter_tok, ",\"budget_tok\":", budget_tok,
               ",\"charter_tok\":", charter_tok);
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
        out_s.append("]}\n");
    } else {
        format(out_s, "gmem wake: ", packed.len, " item(s), ", used_tok + charter_tok, "/", budget_tok, " tok");
        if role.len > 0 { format(out_s, " [role=", role, ", charter_tok=", charter_tok, "]"); }
        out_s.push('\n');
        // `WITHIN_CAPACITY` emits ZERO extra wake tokens; `CAPACITY_EXCEEDED` surfaces exact truncation counts!
        if cap_exceeded {
            format(out_s, "CAPACITY_EXCEEDED truncated_kills=", trunc_kills,
                   " truncated_lessons=", trunc_lessons,
                   " evicted_essential=", spill.evicted_essential,
                   " evicted_total=", spill.evicted_total, "\n");
        }
        if charter_txt.len > 0 { out_s.append(charter_txt[..]); }
        if next_i >= 0 {
            let ne = sdlc_st.entities[next_i];
            format(out_s, "NEXT TICKET: [", gfork_mem::sdlc_str(sdlc_st, ne.id), "] (",
                   gfork_mem::sdlc_str(sdlc_st, ne.stage), ", cone=", gfork_mem::sdlc_str(sdlc_st, ne.cone),
                   ", status=", gfork_mem::sdlc_str(sdlc_st, ne.status), ") ", gfork_mem::sdlc_str(sdlc_st, ne.title), "\n");
            let nsum = gfork_mem::sdlc_str(sdlc_st, ne.summary);
            if nsum.len > 0 { format(out_s, "  scope: ", nsum, "\n"); }
        }
        if (role == "researcher" || role == "implementor") && has_sdlc {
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
            as_json: bool, out_s: u8[>..]&) -> i64 {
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
    let nid, ok = gfork_mem::mem_put_node(st, tenant, tier, flags, title, summary, raw_use, ast_h, 0, now_ms_u64(), true);
    if !ok {
        eprint("gmem note: rejected by OWASP ASI06 trust/drift barrier");
        return 1;
    }
    if !save_store(root_dir, st) {
        eprint("gmem note: failed to persist store");
        return 1;
    }
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"note\",\"id\":", nid,
               ",\"ast_hash\":", ast_h, ",\"scrubbed\":", st.scrubbed_writes > 0, "}\n");
    } else {
        format(out_s, "gmem note: saved #", nid, " (", title, ")\n");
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
    var ep: u8[>..] = [];
    mem_edges_path(root_dir, ep);
    var cur: u8[>..] = [];
    let _ = read_file(ep[..], cur);
    format(cur, "{\"src\":", u, ",\"dst\":", v, ",\"kind\":");
    json::format_string(cur, kind_s);
    format(cur, ",\"firewalled\":", if firewalled { "true" } else { "false" }, "}\n");
    let _ = fs::make_dirs(str(root_dir, "/.gfork/mem")[..]);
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
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) { return 1; }
    let key = derive_store_key(root_dir);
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
        fs::join(mdir, root_dir, ".gfork/mem");
        let _ = fs::make_dirs(mdir[..]);
        var fp: u8[>..] = [];
        format(fp, root_dir, "/.gfork/mem/branch_", arg, ".gfmem");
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
                format(fp, root_dir, "/.gfork/mem/branch_", arg, ".gfmem");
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
    var cnt: i64 = 0;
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
        w_gen_reuse: vals[3], w_dx: vals[4],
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
        var cur_head: u8[>..] = [];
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
    var want_eff: u32 = 0;
    var sym_q: const u8[:] = trim(query);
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
    var fhits: gfork_mem::FuzzyHit[>..] = [];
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

fn cmd_sdlc(root_dir_in: const u8[:], av: const (const u8[:])[:], as_json_in: bool, out_s: u8[>..]&) -> i64 {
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
        out_s.append("Usage: gmem sdlc <status|stats|add|claim|submit|verify|merge|charter|apply|drop|revive|fold|hook|plan|leaderboard|ask|reeval|replay-episodes> [options]\nOptions:\n  --dir PATH             Repo root (default .)\n  --json                 Emit JSON output\n  --actor NAME           Actor identity (implementor|verifier|researcher)\n  --summary TEXT         Submission or ticket summary\n  --pass / --mutants=N   Verification verdict & surviving mutant count\n  --since-epoch=N        Epoch threshold for `reeval` (default VERIFIER_EPOCH)\n");
        return 0;
    }
    // Parse shared `gmem sdlc` options (including `--dir` safely so option values never hijack `--dir`!).
    var s_kind: u8[>..] = []; s_kind.append("REQ");
    var s_id: u8[>..] = [];
    var s_status: u8[>..] = [];
    var s_stage: u8[>..] = [];
    var s_cone: u8[>..] = [];
    var s_title: u8[>..] = [];
    var s_summary: u8[>..] = [];
    var s_deps: u8[>..] = [];
    var s_edge: u8[>..] = [];
    var s_actor: u8[>..] = [];
    var s_by: u8[>..] = [];
    var s_prev: u8[>..] = [];
    var s_teach: u8[>..] = [];
    var s_accept: u8[>..] = [];
    var s_skip: u8[>..] = [];
    var s_kill: u8[>..] = [];
    var s_reason: u8[>..] = [];
    var s_supersede: u8[>..] = [];
    var s_weights: u8[>..] = [];
    var s_out_plan: u8[>..] = [];
    var s_what_if: u8[>..] = [];
    var s_cver: u8[>..] = [];
    var s_mutants: i64 = 0;
    var s_since_epoch: i64 = 0;
    var s_vepoch: i64 = 0;
    var s_max_wip: i64 = -1;
    var s_max_vq: i64 = -1;
    var s_pass = false;
    var s_reject = false;
    var s_force_overlap = false;
    var pos: (const u8[:])[>..] = [];
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--json" || a == "--format=json" { as_json = true; }
        else if a == "--format=text" { as_json = false; }
        else if a == "--pass" { s_pass = true; }
        else if a == "--reject" { s_reject = true; }
        else if a == "--force-overlap" { s_force_overlap = true; }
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
        gfork_mem::sdlc_format_status(st, as_json, out_s);
        return 0;
    }
    if sub == "stats" {
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc stats: corrupt ledger"); return 1; }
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
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"add\",\"id\":");
            json::format_string(out_s, ev.id[..]);
            format(out_s, ",\"ev_hash\":\"", eh[..], "\"}\n");
        } else {
            format(out_s, "gmem sdlc add: queued ", ev.kind[..], " ", ev.id[..], " (", eh[..12], ")\n");
        }
        return 0;
    }
    if sub == "claim" || sub == "submit" || sub == "verify" || sub == "merge" || sub == "friction" || sub == "resolve" {
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        if s_id.len == 0 { eprint("gmem sdlc ", sub, ": missing <id>"); return 2; }
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(root_dir, st) { eprint("gmem sdlc ", sub, ": corrupt ledger"); return 1; }
        let idx = gfork_mem::sdlc_find_entity(st, s_id[..]);
        if sub != "friction" && idx < 0 { eprint("gmem sdlc ", sub, ": unknown id ", s_id[..]); return 1; }
        if sub != "friction" && sub != "resolve" && st.entities[idx].n_heads > 1 {
            eprint("gmem sdlc ", sub, ": unresolved MVReg conflict on ", s_id[..], " (run `gmem sdlc resolve` first)");
            return 1;
        }
        var ev = gfork_mem::SdlcEvent { rev: if idx >= 0 { st.entities[idx].rev + 1 } else { 1 } };
        let act_s: const u8[:] = if s_actor.len > 0 { s_actor[..] } else if s_by.len > 0 { s_by[..] } else { "agent" };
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
            let econe = gfork_mem::sdlc_str(st, e.cone);
            let eid = gfork_mem::sdlc_str(st, e.id);
            if econe.len > 0 {
                for oe in st.entities {
                    let oest = gfork_mem::sdlc_str(st, oe.status);
                    if gfork_mem::sdlc_str(st, oe.id) != eid &&
                       (oest == "CLAIMED" || oest == "IMPL_SUBMITTED" || oest == "VERIFIED") {
                        if gfork_mem::sdlc_str(st, oe.cone) == econe {
                            eprint("gmem sdlc claim: cone collision on '", econe, "' with ", gfork_mem::sdlc_str(st, oe.id));
                            return 1;
                        }
                    }
                }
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
            if gfork_mem::sdlc_str(st, e.status) != "IMPL_SUBMITTED" { eprint("gmem sdlc verify: ticket must be IMPL_SUBMITTED"); return 1; }
            if (s_pass && s_reject) || (!s_pass && !s_reject) {
                eprint("gmem sdlc verify: pass exactly one of --pass or --reject");
                return 2;
            }
            let ia = gfork_mem::sdlc_str(st, e.impl_actor);
            if s_pass && (ia.len == 0 || act_s == ia || s_mutants > 0) {
                eprint("gmem sdlc verify: fail-closed (verifier!=impl, impl_actor non-empty, mutants==0 required)");
                return 1;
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
               va.len == 0 || va == ia || (sh.len > 0 && vh != sh) {
                eprint("gmem sdlc merge: fail-closed (requires fresh independent VERIFIED pass with 0 mutants)");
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
        let erew_n: i64 = if nidx >= 0 { st.entities[nidx].rework } else { 0 };
        var seal_hx: u8[>..] = [];
        if sub == "claim" || sub == "submit" {
            let _ = gfork_mem::sdlc_meta_seal_pre(root_dir, s_id[..], econe_s, erew_n, st.open_c0_friction, seal_hx);
        } else if sub == "verify" || sub == "merge" {
            let _ = gfork_mem::sdlc_append_episode(root_dir, sub, s_id[..],
                if nidx >= 0 { gfork_mem::sdlc_str(st, st.entities[nidx].stage) } else { "" },
                ev.status[..], 0, s_teach[..], st.active_charter.rev, st.mmr_root);
            let is_fail = sub == "verify" && !s_pass;
            let bm: u32 = if s_mutants > 0 { gfork_mem::BLAME_MUTANT } else if is_fail { gfork_mem::BLAME_VERDICT } else { 0 };
            let _ = gfork_mem::sdlc_meta_settle_post(root_dir, s_id[..], econe_s, erew_n, st.open_c0_friction,
                                                     if is_fail { 1 } else { 0 }, bm,
                                                     s_teach.len > 0 || s_by[..] == "human", seal_hx);
        }
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"", sub, "\",\"id\":");
            json::format_string(out_s, ev.id[..]);
            format(out_s, ",\"status\":\"", ev.status[..], "\",\"ev_hash\":\"", eh[..], "\"}\n");
        } else {
            format(out_s, "gmem sdlc ", sub, ": ", ev.id[..], " -> ", ev.status[..], "\n");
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
                rev: st.active_charter.rev + 1,
                weights: st.active_charter.weights,
                has_weights: true,
                max_wip: if s_max_wip > 0 { s_max_wip } else { st.active_charter.max_wip },
                max_vq: if s_max_vq > 0 { s_max_vq } else { st.active_charter.max_vq },
                auto_cont: st.active_charter.auto_cont,
                phase_sync: st.active_charter.phase_sync,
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
        var dh: u8[>..] = [];
        var derr: u8[>..] = [];
        let ok = gfork_mem::sdlc_drop(root_dir, s_id[..], why, s_actor[..], s_by[..] == "human", dh, derr);
        if !ok { eprint(derr[..]); return 1; }
        var d_sh: u8[>..] = [];
        let _ = gfork_mem::sdlc_meta_settle_post(root_dir, s_id[..], "", 0, 0, 1, 0,
                                                 s_by[..] == "human", d_sh);
        if as_json {
            format(out_s, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"drop\",\"id\":");
            json::format_string(out_s, s_id[..]);
            format(out_s, ",\"status\":\"DROPPED\",\"ev_hash\":\"", dh[..], "\"}\n");
        } else {
            format(out_s, "gmem sdlc drop: ", s_id[..], " -> DROPPED (", dh[..12], ")\n");
        }
        return 0;
    }
    if sub == "revive" {
        if s_id.len == 0 && pos.len > 0 { s_id.append(pos[0]); }
        let why: const u8[:] = if s_reason.len > 0 { s_reason[..] } else if s_summary.len > 0 { s_summary[..] } else { s_teach[..] };
        var rh: u8[>..] = [];
        var rerr: u8[>..] = [];
        let ok = gfork_mem::sdlc_revive(root_dir, s_id[..], why, s_actor[..], s_by[..] == "human", rh, rerr);
        if !ok { eprint(rerr[..]); return 1; }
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
        // `53A-WAKE-HOOK`: Pure-Goose fail-open Antigravity / Claude Code stdio JSON hook handler!
        // Zero PowerShell / zero Python required in consumer repos. Always emits `{}\n` on skip/error.
        var raw_in: u8[>..] = [];
        var ln_buf: u8[>..] = [];
        while read_line(ln_buf) {
            raw_in.append(ln_buf[..]);
            raw_in.push('\n');
            ln_buf.clear();
            if raw_in.len > 262144 { break; }
        }
        let body = trim(raw_in[..]);
        if body.len < 2 || body[0] != '{' { out_s.append("{}\n"); return 0; }
        var ev_name: u8[>..] = [];
        var h_cwd: u8[>..] = [];
        var h_tp: u8[>..] = [];
        var h_art: u8[>..] = [];
        var h_cid: u8[>..] = [];
        var h_last: u8[>..] = [];
        var h_inv: i64 = 0;
        var jr = json::reader(body);
        var jtmp: u8[>..] = [];
        json::each_member(jr) { k =>
            let pk = json::peek(jr);
            if k == "hookEventName" && pk == '"' { jtmp.clear(); ev_name.append(json::read_string(jr, jtmp)); }
            else if k == "cwd" && pk == '"' { jtmp.clear(); h_cwd.append(json::read_string(jr, jtmp)); }
            else if k == "transcriptPath" && pk == '"' { jtmp.clear(); h_tp.append(json::read_string(jr, jtmp)); }
            else if k == "artifactDirectoryPath" && pk == '"' { jtmp.clear(); h_art.append(json::read_string(jr, jtmp)); }
            else if k == "conversationId" && pk == '"' { jtmp.clear(); h_cid.append(json::read_string(jr, jtmp)); }
            else if k == "lastUserInput" && pk == '"' { jtmp.clear(); h_last.append(json::read_string(jr, jtmp)); }
            else if k == "invocationNum" && (pk == '-' || (pk >= '0' && pk <= '9')) { h_inv = json::read_int(jr); }
            else { json::skip(jr); }
        };
        if !json::finish(jr) { out_s.append("{}\n"); return 0; }
        if ev_name[..] == "PreInvocation" && h_inv > 0 { out_s.append("{}\n"); return 0; }
        var repo_r: u8[>..] = [];
        if h_cwd.len > 0 { repo_r.append(h_cwd[..]); } else { repo_r.append(root_dir); }
        var sdlc_f: u8[>..] = [];
        fs::join(sdlc_f, repo_r[..], ".gfork/sdlc.jsonl");
        if !file_exists(sdlc_f[..]) { out_s.append("{}\n"); return 0; }
        var st = gfork_mem::SdlcState {};
        if !gfork_mem::sdlc_load_state(repo_r[..], st) { out_s.append("{}\n"); return 0; }
        let cur_rev = st.active_charter.rev;
        var ckpt: i64 = 0;
        if h_tp.len > 0 && file_exists(h_tp[..]) {
            var tp_raw: u8[>..] = [];
            if read_file(h_tp[..], tp_raw) {
                var sp: i64 = 0;
                while sp < tp_raw.len {
                    let h1 = find(tp_raw[sp..], "\"type\":\"CHECKPOINT\"");
                    let h2 = find(tp_raw[sp..], "\"type\": \"CHECKPOINT\"");
                    let hit = if h1 >= 0 && (h2 < 0 || h1 < h2) { h1 } else { h2 };
                    if hit < 0 { break; }
                    ckpt += 1;
                    sp += hit + 19;
                }
            }
        }
        var prev_ckpt: i64 = -1;
        var prev_rev: i64 = -1;
        var st_p: u8[>..] = [];
        if h_art.len > 0 {
            var sc_dir: u8[>..] = [];
            fs::join(sc_dir, h_art[..], "scratch");
            var safe_cid: u8[>..] = [];
            sanitize_hook_cid(h_cid[..], safe_cid);
            var fname: u8[>..] = [];
            format(fname, ".gmem_wake_", safe_cid[..], ".json");
            fs::join(st_p, sc_dir[..], fname[..]);
            var old_st: u8[>..] = [];
            if file_exists(st_p[..]) && read_file(st_p[..], old_st) {
                var sr = json::reader(trim(old_st[..]));
                json::each_member(sr) { sk =>
                    let spk = json::peek(sr);
                    if sk == "ckpt" && (spk == '-' || (spk >= '0' && spk <= '9')) { prev_ckpt = json::read_int(sr); }
                    else if sk == "rev" && (spk == '-' || (spk >= '0' && spk <= '9')) { prev_rev = json::read_int(sr); }
                    else { json::skip(sr); }
                };
                let _ = json::finish(sr);
            }
            let _ = fs::make_dirs(sc_dir[..]);
            var nw: u8[>..] = [];
            format(nw, "{\"ckpt\":", ckpt, ",\"rev\":", cur_rev, "}\n");
            let _ = write_file(st_p[..], nw[..]);
        }
        let ltrim = trim(h_last[..]);
        let reason: const u8[:] =
            if ev_name[..] == "SessionStart" { "sessionstart" }
            else if ev_name[..] == "PostCompact" { "postcompact" }
            else if prev_ckpt >= 0 && ckpt > prev_ckpt { "post_compaction" }
            else if has_cmd_prefix_ci(ltrim, "/compact") { "compact_command" }
            else if prev_rev >= 0 && cur_rev > prev_rev { "charter_updated" }
            else if prev_ckpt < 0 && ckpt > 0 { "post_compaction" }
            else { "" };
        if reason.len == 0 { out_s.append("{}\n"); return 0; }
        let is_res = has_cmd_prefix_ci(ltrim, "/btw") || has_cmd_prefix_ci(ltrim, "btw") ||
                     has_cmd_prefix_ci(ltrim, "research");
        let role: const u8[:] = if is_res { "researcher" } else { "implementor" };
        var w_out: u8[>..] = [];
        let _ = cmd_wake(repo_r[..], "", 512, 0, role, !is_res, false, w_out);
        var msg: u8[>..] = [];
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
            if as_json { format(out_s, "{\"ok\":", if ok { "true" } else { "false" }, ",\"verb\":\"sdlc\",\"sub\":\"plan_render\"}\n"); }
            else { format(out_s, "gmem sdlc plan render: ", if ok { "OK" } else { "FAIL" }, "\n"); }
            return if ok { 0 } else { 1 };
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
        var ridxs: i64[>..] = [];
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
    if sub == "replay-episodes" {
        return gfork_mem::sdlc_meta_replay_episodes(root_dir, as_json, out_s);
    }
    eprint("gmem sdlc: unknown subcommand: ", sub);
    return 2;
}

// Stdio MCP JSON-RPC 2.0 server (`gmem serve --mcp`) exposing the 9-verb ~340-tok tool schema (NO 10th verb!).
const MCP_TOOLS_SCHEMA: const u8[:] = "{\"tools\":[{\"name\":\"wake\",\"description\":\"Budgeted trusted wake pack with optional role-sliced CHARTER\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"budget\":{\"type\":\"integer\"},\"role\":{\"type\":\"string\"},\"next\":{\"type\":\"boolean\"}}}},{\"name\":\"find\",\"description\":\"Fuzzy file, multi-grep, sig, and memory search\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"top\":{\"type\":\"integer\"},\"mode\":{\"type\":\"string\"}},\"required\":[\"query\"]}},{\"name\":\"zoom\",\"description\":\"Merkle-Zoom L0-L3 node read\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"level\":{\"type\":\"integer\"}},\"required\":[\"id\"]}},{\"name\":\"note\",\"description\":\"Persist scrubbed verified memory node (defaults to draft tier)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"summary\":{\"type\":\"string\"},\"tier\":{\"type\":\"string\"},\"essential\":{\"type\":\"boolean\"}},\"required\":[\"title\",\"summary\"]}},{\"name\":\"link\",\"description\":\"Add typed edge with PPR trust firewall\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"src\":{\"type\":\"integer\"},\"dst\":{\"type\":\"integer\"},\"kind\":{\"type\":\"string\"}},\"required\":[\"src\",\"dst\"]}},{\"name\":\"nap\",\"description\":\"Zero-LLM fast compaction and optional clone compression\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"compress\":{\"type\":\"boolean\"}}}},{\"name\":\"sync\",\"description\":\"CRDT fork/merge/conflicts/export/import\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sub\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"}},\"required\":[\"sub\"]}},{\"name\":\"verify\",\"description\":\"Verify store integrity and compiler tables\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"file\":{\"type\":\"string\"}}}},{\"name\":\"sdlc\",\"description\":\"Multiplexed SDLC ledger (status|stats|add|claim|submit|verify|merge|charter|apply|drop|revive|fold|hook|plan|leaderboard|ask|reeval|replay-episodes)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sub\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"},\"args\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}},\"required\":[\"sub\"]}}]}";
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
        var id_num: i64 = 0;
        var id_str: u8[>..] = [];
        var method: u8[>..] = [];
        var tool_name: u8[>..] = [];
        var a_query: u8[>..] = [];
        var a_title: u8[>..] = [];
        var a_summary: u8[>..] = [];
        var a_sub: u8[>..] = [];
        var a_arg: u8[>..] = [];
        var a_args_pool: u8[>..] = [];
        var a_args_off: i64[>..] = [];
        var a_args_len: i64[>..] = [];
        var a_tier: u8[>..] = [];
        a_tier.append("draft"); // `CP-211`: default MCP/agent notes to SessionDraft!
        var a_mode: u8[>..] = [];
        a_mode.append("all");
        var a_compress = false;
        var a_kind: u8[>..] = [];
        a_kind.append("rel");
        var a_file: u8[>..] = [];
        var a_role: u8[>..] = [];
        var a_next = false;
        var a_id: i64 = 0;
        var a_lvl: i64 = 1;
        var a_bud: i64 = 256;
        var a_top: i64 = 5;
        var a_src: i64 = -1;
        var a_dst: i64 = -1;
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
            var rc: i64 = 0;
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
                rc = cmd_note(root_dir, a_title[..], a_summary[..], "", a_tier[..], a_ess, a_file[..], 1, true, body);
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
    var handled: i64 = 0;
    var rx_buf: u8[>..] = [];
    var hdr_b: u8[>..] = [];
    var kv_b: u8[>..] = [];
    var resp_b: u8[>..] = [];
    var out_b: u8[>..] = [];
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
    var rx_pos: i64 = 0;
    var hdr_b: u8[>..] = [];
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
              "  note    Record a verified note (`--tier=draft|user|untrusted --essential --ast-file <f>`)\n",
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
    var query: u8[>..] = [];
    var role_s: u8[>..] = [];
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
    var ast_file: u8[>..] = [];
    var target_file: u8[>..] = [];
    var sock_path: u8[>..] = [];
    var budget_tok: i64 = 512;
    var top_k: i64 = 8;
    var level: i64 = 1;
    var tenant: i64 = 1;
    var kh: i64 = 2;
    var kt: i64 = 2;
    var max_reqs: i64 = 0;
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
        else if a.len > 0 && a[0] == '-' {
            eprint("gmem: unknown option: ", a);
            exit(2);
        }
        else { pos_args.push(a); }
        i += 1;
    }

    var out_s: u8[>..] = [];
    var rc: i64 = 0;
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
                      essential, ast_file[..], tenant as! u32, as_json, out_s);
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
