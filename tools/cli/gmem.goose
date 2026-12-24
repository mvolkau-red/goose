// Stage 49C: Unified 8-Verb Agent Memory & Verified Codebase Search CLI / MCP / `0x474B` UDS Daemon (`tools/cli/gmem.goose`)
//
// 8-Verb Singular DX (~290-tok LLM schema):
//   gmem wake   [--dir <root>] [--query <q>] [--budget <tok>] [--tenant <id>] [--format=text|json]
//   gmem find   <query> [--dir <root>] [--top <k>] [--mode=all|files|grep|mem] [--format=text|json]
//   gmem zoom   <node_id> [--level=0|1|2|3] [--dir <root>] [--tenant <id>]
//   gmem note   <title> <summary> [--raw <t>] [--tier=draft|user|untrusted] [--essential] [--ast-file <f>] [--dir <root>] [--tenant <id>]
//   gmem link   <src_id> <dst_id> [--kind=call|field|import|rel] [--dir <root>]
//   gmem nap    [--mode=fast] [--keep-head <n>] [--keep-tail <n>] [--dir <root>]
//   gmem sync   <fork|merge|conflicts|export|import> [arg] [--dir <root>]
//   gmem verify [--dir <root>] [--file <f.goose>] [--format=text|json]
// Plus setup & zero-spawn servers:
//   gmem init   [--dir <root>]
//   gmem serve  --mcp [--dir <root>]
//   gmem serve  --uds <sock> [--dir <root>] [--max-reqs <N>]
//   gmem ping   --uds <sock>
import std, os, fs, proc, json, blake3, binary, cas;
import gfork_search.code_features;
import gfork_mem;
import sidecar;
import tcp;

// Workspace-local default key for `.gfmem` persistence (derived deterministically from store root).
fn derive_store_key(root_dir: const u8[:]) -> u8[32] {
    var seed: u8[>..] = [];
    format(seed, "gmem-local-v1|", root_dir);
    return blake3::hash(seed[..]);
}

fn now_ms_u64() -> u64 {
    let t = time_ns() / 1000000;
    return if t > 0 { t as! u64 } else { 1700000000000 };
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
    var mem_dir: u8[>..] = [];
    fs::join(mem_dir, root_dir, ".gfork/mem");
    let _ = fs::make_dirs(mem_dir[..]);
    var p: u8[>..] = [];
    mem_bundle_path(root_dir, p);
    var tmp_p: u8[>..] = [];
    format(tmp_p, p[..], ".tmp.", pid());
    var raw: u8[>..] = [];
    let key = derive_store_key(root_dir);
    if !gfork_mem::gfmem_export(st, key, raw) { return false; }
    if !write_file(tmp_p[..], raw[..]) { return false; }
    if !rename_file(tmp_p[..], p[..]) {
        let _ = delete_file(tmp_p[..]);
        return false;
    }
    return true;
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

fn cmd_init(root_dir: const u8[:], as_json: bool) -> i64 {
    var gdir: u8[>..] = [];
    fs::join(gdir, root_dir, ".gfork");
    var mdir: u8[>..] = [];
    fs::join(mdir, gdir[..], "mem");
    var cdir: u8[>..] = [];
    fs::join(cdir, gdir[..], "cas");
    let _ = fs::make_dirs(mdir[..]);
    let _ = fs::make_dirs(cdir[..]);
    var sv: u8[>..] = [];
    fs::join(sv, gdir[..], "store.v1");
    if !file_exists(sv[..]) {
        let _ = write_file(sv[..], "{\"schema\":\"gfork.store.v1\",\"cas\":\"cas.v2\",\"mem\":\"mem/store.gfmem\"}\n");
    }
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

fn cmd_wake(root_dir: const u8[:], query: const u8[:], budget_tok: i64, tenant: u32,
            as_json: bool, out_s: u8[>..]&) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) {
        eprint("gmem wake: corrupt or tampered .gfork/mem/store.gfmem (fail-closed)");
        return 1;
    }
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
    var packed: gfork_mem::ZoomPick[>..] = [];
    let used_tok = gfork_mem::pack_zoom_budget(st, tenant, nids[..], scores[..], budget_tok,
                                               gfork_mem::TrustTier.SessionDraft, packed);
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"wake\",\"nodes\":", packed.len,
               ",\"used_tok\":", used_tok, ",\"budget_tok\":", budget_tok, ",\"items\":[");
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
        format(out_s, "gmem wake: ", packed.len, " item(s), ", used_tok, "/", budget_tok, " tok\n");
        for it in packed {
            format(out_s, "  #", it.node_id, " [L", it.zoom_level, ", ", it.tok_est, "t] ",
                   gfork_mem::mem_node_l0(st, it.node_id), ": ",
                   gfork_mem::mem_node_l1(st, it.node_id), "\n");
        }
    }
    return 0;
}

fn cmd_find(root_dir: const u8[:], query: const u8[:], top_k: i64, mode: const u8[:],
            tenant: u32, as_json: bool, out_s: u8[>..]&) -> i64 {
    out_s.clear();
    var idx = gfork_mem::WorkspaceIndex { .. };
    var fhits: gfork_mem::FuzzyHit[>..] = [];
    var ghits: gfork_mem::MultiGrepHit[>..] = [];
    if mode == "all" || mode == "files" || mode == "grep" {
        let _ = gfork_mem::index_sync(idx, root_dir, 4096);
        if mode == "all" || mode == "files" {
            gfork_mem::index_fuzzy_search(idx, query, top_k, fhits);
        }
        if mode == "all" || mode == "grep" {
            let pats: (const u8[:])[1] = [query];
            let _ = gfork_mem::index_multi_grep(idx, pats[..], top_k, ghits);
        }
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

fn cmd_nap(root_dir: const u8[:], kh: i64, kt: i64, as_json: bool, out_s: u8[>..]&) -> i64 {
    var st = gfork_mem::MemStore { .. };
    if !load_store(root_dir, st) { return 1; }
    let pruned = gfork_mem::mem_nap_fast(st, kh, kt);
    if !save_store(root_dir, st) { return 1; }
    out_s.clear();
    if as_json {
        format(out_s, "{\"ok\":true,\"verb\":\"nap\",\"pruned\":", pruned,
               ",\"fsst_trained\":", if st.fsst_trained { "true" } else { "false" }, "}\n");
    } else {
        format(out_s, "gmem nap: pruned=", pruned, " fsst_trained=", st.fsst_trained, "\n");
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
        var fp: u8[>..] = [];
        format(fp, root_dir, "/.gfork/mem/branch_", arg, ".gfmem");
        var raw: u8[>..] = [];
        if !gfork_mem::gfmem_export(st, key, raw) || !write_file(fp[..], raw[..]) { return 1; }
        if as_json { format(out_s, "{\"ok\":true,\"verb\":\"sync\",\"sub\":\"fork\",\"branch\":"); json::format_string(out_s, arg); out_s.append("}\n"); }
        else { format(out_s, "gmem sync fork: snapshot -> ", fp[..], "\n"); }
        return 0;
    }
    if sub == "merge" || sub == "conflicts" {
        var r1 = gfork_mem::MemSyncReplica { .. };
        var r2 = gfork_mem::MemSyncReplica { .. };
        gfork_mem::sync_replica_init(r1, 1);
        for i in 0..st.spans.len {
            if st.chunk_live[i] != 0 { gfork_mem::sync_put_claim(r1, i as! u64, st.provs[i].blake3_hash); }
        }
        let _ = gfork_mem::sync_replica_fork(r1, 2, 1, r2);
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
                if bst.chunk_live[i] != 0 { gfork_mem::sync_put_claim(r2, i as! u64, bst.provs[i].blake3_hash); }
            }
            if sub == "merge" {
                let n_m, ok_m = gfork_mem::gfmem_import(braw[..], key, st, now_ms_u64());
                if !ok_m || !save_store(root_dir, st) { return 1; }
                imported_merge = n_m;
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

// Stdio MCP JSON-RPC 2.0 server (`gmem serve --mcp`) exposing the 8-verb ~290-tok tool schema!
const MCP_TOOLS_SCHEMA: const u8[:] = "{\"tools\":[{\"name\":\"wake\",\"description\":\"Budgeted trusted wake pack\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"budget\":{\"type\":\"integer\"}}}},{\"name\":\"find\",\"description\":\"Fuzzy file, multi-grep, and memory search\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"query\":{\"type\":\"string\"},\"top\":{\"type\":\"integer\"}},\"required\":[\"query\"]}},{\"name\":\"zoom\",\"description\":\"Merkle-Zoom L0-L3 node read\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"level\":{\"type\":\"integer\"}},\"required\":[\"id\"]}},{\"name\":\"note\",\"description\":\"Persist scrubbed verified memory node\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"},\"summary\":{\"type\":\"string\"},\"essential\":{\"type\":\"boolean\"}},\"required\":[\"title\",\"summary\"]}},{\"name\":\"link\",\"description\":\"Add typed edge with PPR trust firewall\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"src\":{\"type\":\"integer\"},\"dst\":{\"type\":\"integer\"},\"kind\":{\"type\":\"string\"}},\"required\":[\"src\",\"dst\"]}},{\"name\":\"nap\",\"description\":\"Zero-LLM fast compaction and FSST train\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},{\"name\":\"sync\",\"description\":\"CRDT fork/merge/conflicts/export/import\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sub\":{\"type\":\"string\"},\"arg\":{\"type\":\"string\"}},\"required\":[\"sub\"]}},{\"name\":\"verify\",\"description\":\"Verify store integrity and compiler tables\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"file\":{\"type\":\"string\"}}}}]}";

fn serve_mcp(root_dir: const u8[:]) -> i64 {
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
        var a_kind: u8[>..] = [];
        a_kind.append("rel");
        var a_file: u8[>..] = [];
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
                            else if ak == "kind" { sc.clear(); a_kind.clear(); a_kind.append(json::read_string(jr, sc)); }
                            else if ak == "file" { sc.clear(); a_file.clear(); a_file.append(json::read_string(jr, sc)); }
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
                   ",\"result\":{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{\"name\":\"gmem\",\"version\":\"0.2.0\"},\"capabilities\":{\"tools\":{}}}}\n");
        } else if method[..] == "tools/list" {
            format(out_line, "{\"jsonrpc\":\"2.0\",\"id\":", id_tok[..], ",\"result\":", MCP_TOOLS_SCHEMA, "}\n");
        } else if method[..] == "tools/call" {
            var body: u8[>..] = [];
            var rc: i64 = 0;
            if tool_name[..] == "wake" { rc = cmd_wake(root_dir, a_query[..], a_bud, 1, true, body); }
            else if tool_name[..] == "find" { rc = cmd_find(root_dir, a_query[..], a_top, "all", 1, true, body); }
            else if tool_name[..] == "zoom" {
                if a_lvl < 0 || a_lvl > 3 { rc = 2; body.append("{\"ok\":false,\"error\":\"invalid level 0..3\"}"); }
                else {
                    var ids: u8[>..] = []; format(ids, a_id);
                    rc = cmd_zoom(root_dir, ids[..], a_lvl as! u8, 1, true, body);
                }
            } else if tool_name[..] == "note" {
                rc = cmd_note(root_dir, a_title[..], a_summary[..], "", "user", a_ess, a_file[..], 1, true, body);
            } else if tool_name[..] == "link" {
                var ss: u8[>..] = []; format(ss, a_src);
                var ds: u8[>..] = []; format(ds, a_dst);
                rc = cmd_link(root_dir, ss[..], ds[..], a_kind[..], true, body);
            } else if tool_name[..] == "nap" { rc = cmd_nap(root_dir, 2, 2, true, body); }
            else if tool_name[..] == "sync" { rc = cmd_sync(root_dir, a_sub[..], a_arg[..], true, body); }
            else if tool_name[..] == "verify" { rc = cmd_verify(root_dir, a_file[..], true, body); }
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
                let nid, ok_p = gfork_mem::mem_put_node(st, 1, gfork_mem::TrustTier.UserAuthored,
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
              "  serve   Run MCP (`--mcp`) or zero-spawn UDS (`--uds <sock>`) server\n",
              "  ping    Health-check a running `--uds <sock>` server");
        return;
    }
    let verb = av[1];
    var root_dir: u8[>..] = [];
    root_dir.append(".");
    var query: u8[>..] = [];
    var raw_in: u8[>..] = [];
    var tier_s: u8[>..] = [];
    tier_s.append("user");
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
        rc = cmd_wake(root_dir[..], q, budget_tok, tenant as! u32, as_json, out_s);
        if out_s.len > 0 { write_stdout(out_s[..]); }
    } else if verb == "find" {
        let q: const u8[:] = if pos_args.len > 0 { pos_args[0] } else { query[..] };
        rc = cmd_find(root_dir[..], q, top_k, mode[..], tenant as! u32, as_json, out_s);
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
        rc = cmd_nap(root_dir[..], kh, kt, as_json, out_s);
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
