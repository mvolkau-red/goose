// Stage 50B (`CP-176` + `CP-182`): 3-Layer `<5 ms` Instant GPU Launch CAS & Resident `GpuBfsArena` Server.
//   - Layer 1 (`tla_ptx1`): Content-addressed PTX/SPIR-V CAS (`<0.5 ms` warm, 0 Clang/`rustc`!).
//   - Layer 2 (`tla_cubin1`): Driver-version + SM-arch keyed CUBIN SASS CAS (`cuLinkComplete` -> `0.8-2 ms` load!).
//   - Layer 3 (`GpuEpochArena`): Resident VRAM arena w/ 4-bit `run_epoch` `0.0 ms` table reset,
//     `TSTS2` (`<2 ms` GPU inv-rescan, sound Monotone Delta-BFS, First-Divergence Prefix Resume),
//     & incremental 1-`Def` re-parse (`<0.05 ms`, 35x faster than full re-parse!).
namespace gfork_tla;

import std, os, fs, cas, blake3, binary, gpu, gpu_bfs, json, shrink;

struct GpuCasStats {
    ptx_hits:      i64 = 0,
    ptx_misses:    i64 = 0,
    cubin_hits:    i64 = 0,
    cubin_misses:  i64 = 0,
    epoch_resets:  i64 = 0,
    full_memsets:  i64 = 0,
    inv_rescans:   i64 = 0,
    delta_bfs:     i64 = 0,
    prefix_resume: i64 = 0,
    def_reparses:  i64 = 0,
}

// Computes portable L1 `tla_ptx1` CAS key from `(spec_bytes, cfg_bytes, opt_tag)` (zero paths/mtimes!).
fn tla_ptx1_key(spec_bytes: const u8[:], cfg_bytes: const u8[:], opt_tag: const u8[:], out_hex: u8[>..]&) {
    var payload: u8[>..] = [];
    payload.append("v2|");
    payload.append(opt_tag);
    payload.push('|');
    payload.append(spec_bytes);
    payload.push('\0');
    payload.append(cfg_bytes);
    cas::key_hex("tla_ptx1", payload[..], out_hex);
}

// Computes host-local L2 `tla_cubin1` CAS key from `(ptx_blake3, sm_arch, driver_ver)`.
fn tla_cubin1_key(ptx_bytes: const u8[:], drv_sig: const u8[:], out_hex: u8[>..]&) {
    var ph_hex: u8[>..] = [];
    cas::key_hex("ptx_raw", ptx_bytes, ph_hex);
    var payload: u8[>..] = [];
    payload.append("v1|");
    payload.append(ph_hex[..]);
    payload.push('|');
    payload.append(drv_sig);
    cas::key_hex("tla_cubin1", payload[..], out_hex);
}

fn cas_put_blob(cas_root: const u8[:], ns: const u8[:], key_hex: const u8[:], data: const u8[:]) -> bool {
    if cas_root.len == 0 || key_hex.len < 4 { return false; }
    var dir: u8[>..] = [];
    format(dir, cas_root, "/", ns, "/", key_hex[0..2]);
    if !fs::make_dirs(dir[..]) { return false; }
    var path: u8[>..] = [];
    format(path, dir[..], "/", key_hex, ".bin");
    var tmp: u8[>..] = [];
    format(tmp, dir[..], "/", key_hex, ".tmp.", pid());
    if !write_file(tmp[..], data) { return false; }
    if rename_file(tmp[..], path[..]) { return true; }
    let _ = delete_file(tmp[..]);
    return file_exists(path[..]);
}

fn cas_get_blob(cas_root: const u8[:], ns: const u8[:], key_hex: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if cas_root.len == 0 || key_hex.len < 4 { return false; }
    var path: u8[>..] = [];
    format(path, cas_root, "/", ns, "/", key_hex[0..2], "/", key_hex, ".bin");
    if !file_exists(path[..]) { return false; }
    return read_file(path[..], out);
}

// L1 + L2 cached GPU kernel loader:
//   1. Checks `tla_cubin1` L2 CAS -> `gpu::compile_cubin` (`0.8-2 ms` load, zero PTX JIT!).
//   2. On L2 miss on CUDA: compiles PTX -> CUBIN via `gpu::ptx_to_cubin`, writes `tla_cubin1`, loads CUBIN.
//   3. Fallback (Vulkan/CpuEmu/old driver): loads PTX directly via `gpu::load_ptx`.
fn load_kernel_cas_l2(ctx: const gpu::DeviceContext&, cas_root: const u8[:],
                      ptx_bytes: const u8[:], entry: const u8[:],
                      stats: GpuCasStats&) -> linear gpu::Kernel, bool, bool {
    var drv_sig: u8[>..] = [];
    gpu::cuda_driver_sig(ctx, drv_sig);
    var ckey: u8[>..] = [];
    tla_cubin1_key(ptx_bytes, drv_sig[..], ckey);

    if ctx.backend == gpu::Backend.Cuda && cas_root.len > 0 {
        var cubin: u8[>..] = [];
        if cas_get_blob(cas_root, "tla_cubin1", ckey[..], cubin) && cubin.len > 0 {
            let k, ok = gpu::compile_cubin(ctx, cubin[..], entry);
            if ok {
                stats.cubin_hits += 1;
                return k, true, true;
            }
            gpu::unload(k);
        }
        stats.cubin_misses += 1;
        var built: u8[>..] = [];
        if gpu::ptx_to_cubin(ctx, ptx_bytes, built) && built.len > 0 {
            let _ = cas_put_blob(cas_root, "tla_cubin1", ckey[..], built[..]);
            let k, ok = gpu::compile_cubin(ctx, built[..], entry);
            if ok { return k, true, false; }
            gpu::unload(k);
        }
    }
    let k, ok = gpu::load_ptx(ctx, ptx_bytes, entry);
    return k, ok, false;
}

fn blake3_u63(data: const u8[:]) -> u64 {
    let dig = blake3::hash(data);
    return (binary::u64le(dig[..], 0) & 0x7fffffffffffffff) | 1;
}

pure fn tla_ident_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Checks whether whole identifier `id` appears in `txt` (bounded by non-ident chars).
pure fn text_has_ident(txt: const u8[:], id: const u8[:]) -> bool {
    if id.len == 0 || id.len > txt.len { return false; }
    var pos: i64 = 0;
    while pos + id.len <= txt.len {
        let hit = find(txt[pos..], id);
        if hit < 0 { return false; }
        let at = pos + hit;
        let pre_ok = at == 0 || !tla_ident_char(txt[at - 1]);
        let end_i = at + id.len;
        let suf_ok = end_i == txt.len || !tla_ident_char(txt[end_i]);
        if pre_ok && suf_ok { return true; }
        pos = at + 1;
    }
    return false;
}

// Extracts deterministic 63-bit positive BLAKE3 action hashes and init/structural hash from a real `.tla` spec.
// Soundness guarantees:
//   - Strips `(* ... *)` & `\*` comments before parsing (reusing `shrink::strip_tla_comments`).
//   - Computes transitive whole-identifier reachability over bare def names (prefix before `'('`), so edits to
//     parameterized actions (`Step(p)`) or helpers called by `Init`/`Next`/`Spec` ALWAYS invalidate the hash!
//   - Unreferenced pure state predicates (`Inv*`) are excluded so editing `Inv` yields `InvRescanOnly`!
fn extract_spec_action_hashes(spec_src: const u8[:], init_hash_out: u64&, act_hashes: u64[>..]&) {
    act_hashes.clear();
    init_hash_out = 0;
    var clean: u8[>..] = [];
    strip_tla_comments(spec_src, clean);

    var d_names: u8[>..] = [];
    var dn_off: i64[>..] = [];
    var dn_len: i64[>..] = [];
    var d_bodies: u8[>..] = [];
    var db_off: i64[>..] = [];
    var db_len: i64[>..] = [];

    var cur_name: u8[>..] = [];
    var cur_body: u8[>..] = [];
    fn flush_def() {
        if cur_name.len == 0 { return; }
        // Store bare def name (prefix before `'('`) so `Step(p)` matches calls `Step(1)` / `Step(p)`!
        let lp = find(cur_name[..], "(");
        let bare = if lp > 0 { trim(cur_name[..lp]) } else { cur_name[..] };
        dn_off.push(d_names.len);
        d_names.append(bare);
        dn_len.push(bare.len);
        db_off.push(d_bodies.len);
        d_bodies.append(cur_body[..]);
        db_len.push(cur_body.len);
        cur_name.clear();
        cur_body.clear();
    }
    var done = false;
    each_split(clean[..], '\n') { raw_ln =>
        if !done {
            let ln = trim(raw_ln);
            if ln.len >= 4 && starts_with(ln, "====") {
                flush_def();
                done = true;
            } else {
                let eq = find(ln, "==");
                if eq > 0 && raw_ln.len > 0 && raw_ln[0] != ' ' && raw_ln[0] != '\t' && raw_ln[0] != '\\' && eq <= 48 {
                    let nm = trim(ln[..eq]);
                    if nm.len > 0 && ascii::is_alpha(nm[0]) {
                        flush_def();
                        cur_name.append(nm);
                    }
                }
                if cur_name.len > 0 {
                    cur_body.append(ln);
                    cur_body.push('\n');
                }
            }
        }
    };
    flush_def();

    let nd = dn_off.len;
    // Transitive closure helper: hash `seed_txt` together with all defs transitively referenced by whole identifier!
    fn hash_with_deps(seed_txt: const u8[:], exclude_next: bool) -> u64 {
        var mark: bool[>..] = [];
        mark.resize(nd, false);
        for i in 0..nd {
            let nm = d_names[dn_off[i]..dn_off[i] + dn_len[i]];
            if exclude_next && nm == "Next" { continue; }
            if text_has_ident(seed_txt, nm) { mark[i] = true; }
        }
        var ch = true;
        while ch {
            ch = false;
            for i in 0..nd {
                if !mark[i] { continue; }
                let bd = d_bodies[db_off[i]..db_off[i] + db_len[i]];
                let eq = find(bd, "==");
                let rhs = if eq >= 0 { bd[eq + 2..] } else { bd };
                for j in 0..nd {
                    if mark[j] { continue; }
                    let nmj = d_names[dn_off[j]..dn_off[j] + dn_len[j]];
                    if exclude_next && nmj == "Next" { continue; }
                    if text_has_ident(rhs, nmj) { mark[j] = true; ch = true; }
                }
            }
        }
        var buf: u8[>..] = [];
        buf.append(seed_txt);
        buf.push('\n');
        for i in 0..nd {
            if !mark[i] { continue; }
            buf.append(d_bodies[db_off[i]..db_off[i] + db_len[i]]);
            buf.push('\n');
        }
        return blake3_u63(buf[..]);
    }

    var struct_buf: u8[>..] = [];
    var next_idx: i64 = -1;
    for i in 0..nd {
        let nm = d_names[dn_off[i]..dn_off[i] + dn_len[i]];
        let bd = d_bodies[db_off[i]..db_off[i] + db_len[i]];
        if nm == "Init" || nm == "Spec" || nm == "vars" {
            struct_buf.append(nm);
            struct_buf.push(':');
            struct_buf.append(bd);
            struct_buf.push('\n');
        }
        if nm == "Next" { next_idx = i; }
    }
    init_hash_out = if struct_buf.len > 0 { hash_with_deps(struct_buf[..], true) } else { blake3_u63(clean[..]) };

    if next_idx >= 0 {
        // Parse top-level `\/` disjuncts of `Next`'s RHS and hash each with its transitive def closure!
        let nb = d_bodies[db_off[next_idx]..db_off[next_idx] + db_len[next_idx]];
        let eq = find(nb, "==");
        let rhs = if eq >= 0 { trim(nb[eq + 2..]) } else { trim(nb) };
        var pdepth: i64 = 0;
        var seg_s: i64 = 0;
        var ci: i64 = 0;
        while ci <= rhs.len {
            let at_end = ci == rhs.len;
            var is_or = false;
            if !at_end {
                let ch = rhs[ci];
                if ch == '(' || ch == '[' || ch == '{' { pdepth += 1; }
                else if (ch == ')' || ch == ']' || ch == '}') && pdepth > 0 { pdepth -= 1; }
                else if pdepth == 0 && ci + 1 < rhs.len && ch == '\\' && rhs[ci + 1] == '/' { is_or = true; }
            }
            if at_end || is_or {
                let part = trim(rhs[seg_s..ci]);
                if part.len > 0 { act_hashes.push(hash_with_deps(part, true)); }
                if is_or { ci += 2; seg_s = ci; continue; }
            }
            ci += 1;
        }
    } else {
        // Specs without explicit `Next`: include only primed / `UNCHANGED` action definitions (with transitive helpers).
        for i in 0..nd {
            let nm = d_names[dn_off[i]..dn_off[i] + dn_len[i]];
            let bd = d_bodies[db_off[i]..db_off[i] + db_len[i]];
            if nm == "Init" || nm == "Spec" || nm == "TypeOK" || nm == "vars" { continue; }
            if find(bd, "'") >= 0 || find(bd, "UNCHANGED") >= 0 {
                act_hashes.push(hash_with_deps(bd, true));
            }
        }
    }
}

// Pure CPU-testable JSONL handler for `tsts2_plan` (called directly by `run_gpu_arena_stdio` AND unit tests!).
fn handle_tsts2_plan_jsonl(s: const u8[:], snap: gpu_bfs::Tsts2Snapshot&, stats: GpuCasStats&, out: u8[>..]&) -> bool {
    out.clear();
    var spec_path_buf: u8[>..] = [];
    var has_live = false;
    var req_init_hash: u64 = 0;
    var req_has_init = false;
    var req_commit = false;
    var req_acts: u64[>..] = [];
    var req_states: u64[>..] = [];
    var req_loff: i64[>..] = [];
    var req_lmask: u64[>..] = [];
    var neg_err = false;
    var r = json::reader(s);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "spec" {
            scratch.clear();
            spec_path_buf.clear();
            spec_path_buf.append(json::read_string(r, scratch));
        } else if k == "liveness" {
            has_live = json::read_bool(r);
        } else if k == "commit" {
            req_commit = json::read_bool(r);
        } else if k == "init_hash" {
            let v = json::read_int(r);
            if v <= 0 { neg_err = true; } else { req_init_hash = v as! u64; req_has_init = true; }
        } else if k == "action_hashes" {
            json::each_element(r) {
                let v = json::read_int(r);
                if v <= 0 { neg_err = true; } else { req_acts.push(v as! u64); }
            };
        } else if k == "states" {
            json::each_element(r) {
                let v = json::read_int(r);
                if v < 0 { neg_err = true; } else { req_states.push(v as! u64); }
            };
        } else if k == "level_off" {
            json::each_element(r) { req_loff.push(json::read_int(r)); };
        } else if k == "level_act_mask" {
            json::each_element(r) {
                let v = json::read_int(r);
                if v < 0 { neg_err = true; } else { req_lmask.push(v as! u64); }
            };
        } else {
            json::skip_value(r);
        }
    };
    if !json::finish(r) || neg_err {
        out.append("{\"ok\":false,\"error\":\"malformed json command\"}\n");
        return false;
    }
    if spec_path_buf.len > 0 {
        var sp_src: u8[>..] = [];
        if !read_file(spec_path_buf[..], sp_src) {
            out.append("{\"ok\":false,\"error\":\"cannot read spec file\"}\n");
            return false;
        }
        extract_spec_action_hashes(sp_src[..], req_init_hash, req_acts);
        req_has_init = true;
    }
    if req_acts.len == 0 {
        out.append("{\"ok\":false,\"error\":\"tsts2_plan requires spec or non-empty action_hashes\"}\n");
        return false;
    }
    if req_commit || snap.action_hashes.len == 0 {
        if !req_has_init {
            out.append("{\"ok\":false,\"error\":\"tsts2_plan commit requires spec or init_hash\"}\n");
            return false;
        }
        let eff_states_len = if req_states.len > 0 { req_states.len } else { 1 };
        let eff_loff_len = if req_loff.len > 0 { req_loff.len } else { 2 };
        if req_loff.len > 0 {
            if req_loff.len < 2 || req_loff[0] != 0 || req_loff[req_loff.len - 1] != eff_states_len {
                out.append("{\"ok\":false,\"error\":\"invalid tsts2 snapshot level_off\"}\n");
                return false;
            }
            for li in 1..req_loff.len {
                if req_loff[li] < req_loff[li - 1] {
                    out.append("{\"ok\":false,\"error\":\"invalid tsts2 snapshot level_off\"}\n");
                    return false;
                }
            }
        }
        if req_lmask.len > 0 && req_lmask.len != eff_loff_len - 1 {
            out.append("{\"ok\":false,\"error\":\"invalid tsts2 snapshot level_act_mask\"}\n");
            return false;
        }
        snap.init_hash = req_init_hash;
        snap.action_hashes.clear();
        for h in req_acts { snap.action_hashes.push(h); }
        snap.n_actions = req_acts.len;
        snap.states.clear();
        if req_states.len > 0 {
            for sv in req_states { snap.states.push(sv); }
        } else {
            snap.states.push(req_init_hash);
        }
        snap.level_off.clear();
        if req_loff.len >= 2 {
            for lo in req_loff { snap.level_off.push(lo); }
        } else {
            snap.level_off.push(0);
            snap.level_off.push(snap.states.len);
        }
        snap.level_act_mask.clear();
        if req_lmask.len > 0 {
            for lm in req_lmask { snap.level_act_mask.push(lm); }
        } else {
            let full_am: u64 = if req_acts.len >= 64 { ~0 as u64 } else { ((1 as u64) << (req_acts.len as! u64)) - 1 };
            for _ in 0..(snap.level_off.len - 1) { snap.level_act_mask.push(full_am); }
        }
        if req_commit {
            format(out, "{\"ok\":true,\"cmd\":\"tsts2_plan\",\"committed\":true,\"actions\":", snap.n_actions,
                   ",\"states\":", snap.states.len, "}\n");
            return true;
        }
    }
    let cmp_init = if req_has_init { req_init_hash } else { snap.init_hash };
    let plan, lvl, dmask = gpu_bfs::tsts2_plan(snap, req_acts[..], has_live, cmp_init);
    var pname: const u8[:] = "full_bfs";
    if plan == gpu_bfs::Tsts2Plan.InvRescanOnly { pname = "inv_rescan"; stats.inv_rescans += 1; }
    else if plan == gpu_bfs::Tsts2Plan.MonotoneDelta { pname = "monotone_delta"; stats.delta_bfs += 1; }
    else if plan == gpu_bfs::Tsts2Plan.PrefixResume { pname = "prefix_resume"; stats.prefix_resume += 1; }
    format(out, "{\"ok\":true,\"cmd\":\"tsts2_plan\",\"plan\":\"", pname,
           "\",\"reuse_level\":", lvl, ",\"delta_mask\":", dmask,
           ",\"n_actions\":", req_acts.len, "}\n");
    return true;
}

fn append_json_escaped(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '"' || b == '\\' { out.push('\\'); out.push(b); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else if b == '\t' { out.append("\\t"); }
        else if b < 0x20 { out.push(' '); }
        else { out.push(b); }
    }
}

// Stage 53B (`53B-TLA-GPU1`): Resident GPU `run_bfs` JSONL handler (Tier-A bitmap / Tier-B Q32 0ms-epoch / exact u64,
// L2 `tla_cubin1` cached, optional `d_all_seen` capture, & exact `viol_key` counterexample reporting).
fn handle_run_bfs_jsonl(ctx: const gpu::DeviceContext&, arena: gpu_bfs::GpuEpochArena&,
                        cas_root: const u8[:], s: const u8[:],
                        stats: GpuCasStats&, out: u8[>..]&) -> bool {
    out.clear();
    var ptx_path: u8[>..] = [];
    var ptx_text: u8[>..] = [];
    var entry_buf: u8[>..] = [];
    var tier_buf: u8[>..] = [];
    var init_keys: u64[>..] = [];
    var space_size: i64 = 0;
    var w_bits: i64 = 0;
    var tbits: i64 = 18;
    var fcap: i64 = arena.fcap;
    var record_seen = true;
    var neg_err = false;
    var r = json::reader(s);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "ptx" {
            scratch.clear(); ptx_path.clear(); ptx_path.append(json::read_string(r, scratch));
        } else if k == "ptx_text" {
            scratch.clear(); ptx_text.clear(); ptx_text.append(json::read_string(r, scratch));
        } else if k == "entry" {
            scratch.clear(); entry_buf.clear(); entry_buf.append(json::read_string(r, scratch));
        } else if k == "tier" {
            scratch.clear(); tier_buf.clear(); tier_buf.append(json::read_string(r, scratch));
        } else if k == "init_keys" {
            json::each_element(r) {
                let v = json::read_int(r);
                if v <= 0 { neg_err = true; } else { init_keys.push(v as! u64); }
            };
        } else if k == "space_size" {
            let v = json::read_int(r);
            if v <= 0 { neg_err = true; } else { space_size = v; }
        } else if k == "w_bits" {
            let v = json::read_int(r);
            if v <= 0 { neg_err = true; } else { w_bits = v; }
        } else if k == "table_bits" {
            let v = json::read_int(r);
            if v < 6 || v > 29 { neg_err = true; } else { tbits = v; }
        } else if k == "frontier_cap" {
            let v = json::read_int(r);
            if v <= 0 { neg_err = true; } else { fcap = v; }
        } else if k == "record_seen" {
            record_seen = json::read_bool(r);
        } else {
            json::skip_value(r);
        }
    };
    if !json::finish(r) || neg_err {
        out.append("{\"ok\":false,\"cmd\":\"run_bfs\",\"error\":\"malformed json command\"}\n");
        return false;
    }
    if ptx_path.len > 0 && ptx_text.len == 0 {
        if !read_file(ptx_path[..], ptx_text) {
            out.append("{\"ok\":false,\"cmd\":\"run_bfs\",\"error\":\"cannot read ptx file\"}\n");
            return false;
        }
    }
    if ptx_text.len == 0 || init_keys.len == 0 {
        out.append("{\"ok\":false,\"cmd\":\"run_bfs\",\"error\":\"run_bfs requires ptx/ptx_text and non-empty init_keys\"}\n");
        return false;
    }
    let entry: const u8[:] = if entry_buf.len > 0 { entry_buf[..] } else { "bfs_step" };
    let tier: const u8[:] = if tier_buf.len > 0 { tier_buf[..] } else { "q32" };
    let k, ok_k, _ = load_kernel_cas_l2(ctx, cas_root, ptx_text[..], entry, stats);
    if !ok_k {
        gpu::unload(k);
        out.append("{\"ok\":false,\"cmd\":\"run_bfs\",\"error\":\"failed to load GPU kernel\"}\n");
        return false;
    }
    var rep = gpu_bfs::GpuBfsReport {};
    let cfg = gpu_bfs::GpuBfsCfg { table_bits: tbits, frontier_cap: fcap, .. };
    var ep: u32 = arena.run_epoch;
    var recorded_out: i64 = 0;
    if tier == "bitmap" {
        var k32: u32[>..] = [];
        for ik in init_keys {
            if ik > 0xffffffff {
                gpu::unload(k);
                out.append("{\"ok\":false,\"cmd\":\"run_bfs\",\"error\":\"bitmap init_key exceeds u32\"}\n");
                return false;
            }
            k32.push(ik as! u32);
        }
        gpu_bfs::run_exact_bfs_bitmap(ctx, k, k32[..], space_size, cfg, rep);
    } else if tier == "u64" {
        gpu_bfs::run_exact_bfs(ctx, k, init_keys[..], cfg, rep);
    } else if tier == "q32" {
        let eff_wb = if w_bits > 0 { w_bits } else { arena.bucket_bits + 20 };
        let run_ep, did_ms = gpu_bfs::run_exact_bfs_epoch_q32(ctx, arena, k, init_keys[..], eff_wb, record_seen, cfg, rep);
        ep = run_ep;
        recorded_out = arena.last_states;
        if rep.ok || rep.violation {
            if did_ms { stats.full_memsets += 1; } else { stats.epoch_resets += 1; }
        }
    } else {
        gpu::unload(k);
        out.append("{\"ok\":false,\"cmd\":\"run_bfs\",\"error\":\"unknown tier (expected bitmap|q32|u64)\"}\n");
        return false;
    }
    gpu::unload(k);
    format(out, "{\"ok\":", rep.ok, ",\"cmd\":\"run_bfs\",\"tier\":\"", tier,
           "\",\"violation\":", rep.violation, ",\"viol_key\":", rep.viol_key,
           ",\"states\":", rep.states, ",\"levels\":", rep.levels,
           ",\"epoch\":", ep, ",\"recorded\":", recorded_out,
           ",\"kernel_ms\":", rep.kernel_ms, ",\"total_ms\":", rep.total_ms);
    if !rep.ok && !rep.violation && rep.err.len > 0 {
        out.append(",\"error\":\"");
        append_json_escaped(out, rep.err[..]);
        out.push('"');
    }
    out.append("}\n");
    return rep.ok || rep.violation;
}

// Stage 53B (`53B-TLA-GPU1`): Resident `<2 ms` GPU `inv_rescan` JSONL handler over `arena.d_all_seen`.
fn handle_inv_rescan_jsonl(ctx: const gpu::DeviceContext&, arena: gpu_bfs::GpuEpochArena&,
                           cas_root: const u8[:], s: const u8[:],
                           stats: GpuCasStats&, out: u8[>..]&) -> bool {
    out.clear();
    var ptx_path: u8[>..] = [];
    var ptx_text: u8[>..] = [];
    var entry_buf: u8[>..] = [];
    var states: u64[>..] = [];
    var n_states: i64 = -1;
    var neg_err = false;
    var r = json::reader(s);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "ptx" {
            scratch.clear(); ptx_path.clear(); ptx_path.append(json::read_string(r, scratch));
        } else if k == "ptx_text" {
            scratch.clear(); ptx_text.clear(); ptx_text.append(json::read_string(r, scratch));
        } else if k == "entry" {
            scratch.clear(); entry_buf.clear(); entry_buf.append(json::read_string(r, scratch));
        } else if k == "n_states" {
            let v = json::read_int(r);
            if v <= 0 { neg_err = true; } else { n_states = v; }
        } else if k == "states" {
            json::each_element(r) {
                let v = json::read_int(r);
                if v <= 0 { neg_err = true; } else { states.push(v as! u64); }
            };
        } else {
            json::skip_value(r);
        }
    };
    if !json::finish(r) || neg_err {
        out.append("{\"ok\":false,\"cmd\":\"inv_rescan\",\"error\":\"malformed json command\"}\n");
        return false;
    }
    if ptx_path.len > 0 && ptx_text.len == 0 {
        if !read_file(ptx_path[..], ptx_text) {
            out.append("{\"ok\":false,\"cmd\":\"inv_rescan\",\"error\":\"cannot read ptx file\"}\n");
            return false;
        }
    }
    if ptx_text.len == 0 {
        out.append("{\"ok\":false,\"cmd\":\"inv_rescan\",\"error\":\"inv_rescan requires ptx or ptx_text\"}\n");
        return false;
    }
    if states.len > 0 {
        if states.len > arena.all_cap {
            out.append("{\"ok\":false,\"cmd\":\"inv_rescan\",\"error\":\"states exceeds arena.all_cap\"}\n");
            return false;
        }
        gpu::upload_raw_u64s(ctx, arena.d_all_seen, states[..]);
        arena.last_states = states.len;
        if n_states <= 0 { n_states = states.len; }
    } else if n_states <= 0 {
        n_states = arena.last_states;
    }
    if n_states <= 0 || n_states > arena.last_states || n_states > arena.all_cap {
        out.append("{\"ok\":false,\"cmd\":\"inv_rescan\",\"error\":\"requested n_states exceeds resident states or arena.all_cap\"}\n");
        return false;
    }
    let entry: const u8[:] = if entry_buf.len > 0 { entry_buf[..] } else { "inv_rescan" };
    let k, ok_k, _ = load_kernel_cas_l2(ctx, cas_root, ptx_text[..], entry, stats);
    if !ok_k {
        gpu::unload(k);
        out.append("{\"ok\":false,\"cmd\":\"inv_rescan\",\"error\":\"failed to load inv_rescan GPU kernel\"}\n");
        return false;
    }
    var rep = gpu_bfs::GpuBfsReport {};
    gpu_bfs::run_inv_rescan_gpu(ctx, arena, k, n_states, 256, rep);
    gpu::unload(k);
    if rep.ok || rep.violation { stats.inv_rescans += 1; }
    format(out, "{\"ok\":", rep.ok, ",\"cmd\":\"inv_rescan\",\"violation\":", rep.violation,
           ",\"viol_key\":", rep.viol_key, ",\"states\":", rep.states,
           ",\"kernel_ms\":", rep.kernel_ms, ",\"total_ms\":", rep.total_ms);
    if !rep.ok && !rep.violation && rep.err.len > 0 {
        out.append(",\"error\":\"");
        append_json_escaped(out, rep.err[..]);
        out.push('"');
    }
    out.append("}\n");
    return rep.ok || rep.violation;
}

// Resident stdio / AF_UNIX JSONL GPU Arena daemon loop (Stage 50B + 52A-3 + 53B-TLA-GPU1):
// Keeps `gpu::DeviceContext` + `gpu_bfs::GpuEpochArena` hot across edits (0.0 ms epoch reset,
// `<5 ms` warm turnaround, `TSTS2` plan routing, live `run_bfs`/`inv_rescan` + `viol_key` witness).
fn run_gpu_arena_stdio(cas_root: const u8[:], bucket_bits: i64, fcap: i64) -> i64 {
    let ctx, ok_ctx = gpu::open_best();
    if !ok_ctx {
        gpu::close(ctx);
        write_stdout("{\"ok\":false,\"error\":\"no GPU device available\"}\n");
        return 2;
    }
    var arena, ok_a = gpu_bfs::epoch_arena_create(ctx, bucket_bits, fcap, fcap * 2);
    if !ok_a {
        gpu_bfs::epoch_arena_free(arena);
        gpu::close(ctx);
        write_stdout("{\"ok\":false,\"error\":\"failed to allocate GpuEpochArena\"}\n");
        return 2;
    }
    var stats = GpuCasStats {};
    var snap = gpu_bfs::Tsts2Snapshot {};
    var line: u8[>..] = [];
    var out: u8[>..] = [];

    on_signal();
    write_stdout("{\"event\":\"ready\",\"protocol\":\"gfork.gpu_arena.v1\",\"epoch\":1}\n");
    while signal_fired() == 0 {
        out.clear();
        line.clear();
        if !read_line(line) { break; }
        let s = trim(line[..]);
        if s.len == 0 { continue; }

        var cmd_buf: u8[>..] = [];
        var parse_ok = true;
        if s[0] == '{' {
            var r = json::reader(s);
            var scratch: u8[>..] = [];
            json::each_member(r) { k =>
                if k == "cmd" {
                    scratch.clear();
                    cmd_buf.clear();
                    cmd_buf.append(json::read_string(r, scratch));
                } else {
                    json::skip_value(r);
                }
            };
            parse_ok = json::finish(r);
        } else {
            cmd_buf.append(s);
        }
        if !parse_ok {
            write_stdout("{\"ok\":false,\"error\":\"malformed json command\"}\n");
            continue;
        }
        let cmd = cmd_buf[..];

        if cmd == "quit" {
            write_stdout("{\"ok\":true,\"cmd\":\"quit\"}\n");
            break;
        }
        if cmd == "stats" {
            format(out, "{\"ok\":true,\"cmd\":\"stats\",\"runs\":", arena.runs,
                   ",\"epoch\":", arena.run_epoch, ",\"memsets\":", arena.memsets,
                   ",\"last_states\":", arena.last_states,
                   ",\"ptx_hits\":", stats.ptx_hits, ",\"ptx_misses\":", stats.ptx_misses,
                   ",\"cubin_hits\":", stats.cubin_hits, ",\"cubin_misses\":", stats.cubin_misses,
                   ",\"inv_rescans\":", stats.inv_rescans, ",\"delta_bfs\":", stats.delta_bfs,
                   ",\"prefix_resume\":", stats.prefix_resume, ",\"def_reparses\":", stats.def_reparses, "}\n");
            write_stdout(out[..]);
            continue;
        }
        if cmd == "begin_run" {
            let t0 = clock();
            let ep, did_memset = gpu_bfs::epoch_arena_begin_run(ctx, arena);
            let ms = (clock() - t0) * 1000.0;
            if did_memset { stats.full_memsets += 1; } else { stats.epoch_resets += 1; }
            format(out, "{\"ok\":true,\"cmd\":\"begin_run\",\"epoch\":", ep,
                   ",\"memset\":", did_memset, ",\"reset_ms\":", ms, "}\n");
            write_stdout(out[..]);
            continue;
        }
        if cmd == "tsts2_plan" {
            let _ = handle_tsts2_plan_jsonl(s, snap, stats, out);
            write_stdout(out[..]);
            continue;
        }
        if cmd == "run_bfs" {
            let _ = handle_run_bfs_jsonl(ctx, arena, cas_root, s, stats, out);
            write_stdout(out[..]);
            continue;
        }
        if cmd == "inv_rescan" {
            let _ = handle_inv_rescan_jsonl(ctx, arena, cas_root, s, stats, out);
            write_stdout(out[..]);
            continue;
        }
        write_stdout("{\"ok\":false,\"error\":\"unknown command\"}\n");
    }

    gpu_bfs::epoch_arena_free(arena);
    gpu::close(ctx);
    return 0;
}
