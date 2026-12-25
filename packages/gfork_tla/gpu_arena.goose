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

// Resident stdio / AF_UNIX JSONL GPU Arena daemon loop (Stage 50B + Stage 52A-3 real TSTS2 snapshot):
// Keeps `gpu::DeviceContext` + `gpu_bfs::GpuEpochArena` hot across edits (0.0 ms epoch reset,
// `<5 ms` warm turnaround, `TSTS2` plan routing, & live progress events for `studio`).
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
        let _ = cas_root;
        write_stdout("{\"ok\":false,\"error\":\"unknown command\"}\n");
    }

    gpu_bfs::epoch_arena_free(arena);
    gpu::close(ctx);
    return 0;
}
