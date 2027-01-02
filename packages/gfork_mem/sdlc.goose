// Step 52-0 (`CP-210a`): Zero-Loss Append-Only SDLC Ledger, Atomic Inbox, MVReg Sibling Conflicts,
// Editable `UserAuthored` CHARTER + `CharterWeights` + TOC Drum-Buffer-Rope, 7-Step Auto-Fold,
// Deterministic UTF-8 LF Plan Render/Check, Role-Sliced `wake`, & Passive Raw Episode Capture.
// (`packages/gfork_mem/sdlc.goose`, 0 C/C++, 0 new `stdlib/` files, +0 `docs/agents.md`).
namespace gfork_mem;

import std, os, fs, cas, json, blake3, binary, csr, dictionary, gfork_columns;
import mem_store;

// 8-byte POD string span into a flat `pool: u8[>..]` (zero nested heap allocations!).
struct StrSpan {
    off: i32 = 0,
    len: i32 = 0,
}

fn span_put(pool: u8[>..]&, s: const u8[:]) -> StrSpan {
    if s.len == 0 { return StrSpan { off: 0, len: 0 }; }
    let o = pool.len as! i32;
    pool.append(s);
    return StrSpan { off: o, len: s.len as! i32 };
}

pure inline fn span_get(pool: const u8[:], sp: StrSpan) -> const u8[:] {
    if sp.len <= 0 { return ""; }
    let s: i64 = sp.off;
    let e: i64 = s + sp.len;
    if s < 0 || e > pool.len { return ""; }
    return pool[s..e];
}

pure fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

// 20-byte POD `CharterWeights` (`w_safety >= 0.20` hard floor, sum ~= 1.0, NaN-proof!).
struct CharterWeights {
    w_simplicity:   f32 = 0.25,
    w_perf_enabler: f32 = 0.25,
    w_safety:       f32 = 0.25,
    w_gen_reuse:    f32 = 0.15,
    w_dx:           f32 = 0.10,
}

pure fn charter_weights_valid(w: CharterWeights) -> bool {
    // Negated comparisons fail closed on NaN/Inf!
    if !(w.w_simplicity >= 0.0 && w.w_simplicity <= 1.0) { return false; }
    if !(w.w_perf_enabler >= 0.0 && w.w_perf_enabler <= 1.0) { return false; }
    if !(w.w_safety >= 0.20 && w.w_safety <= 1.0) { return false; }
    if !(w.w_gen_reuse >= 0.0 && w.w_gen_reuse <= 1.0) { return false; }
    if !(w.w_dx >= 0.0 && w.w_dx <= 1.0) { return false; }
    let sum: f64 = (w.w_simplicity as f64) + w.w_perf_enabler + w.w_safety + w.w_gen_reuse + w.w_dx;
    if !(sum >= 0.99 && sum <= 1.01) { return false; }
    return true;
}

// ---- Worktree-Aware Shared State Root, Per-Worktree Worker Identity & Cross-Platform Atomic Lock ----
// Resolves `<root_dir>/.git` worktree pointers to the main repository root so linked worktrees share
// ONE `.gfork/{sdlc.jsonl,mem/,local/,episodes/,episodes.roots.jsonl}` (zero split-brain!).
// Fail-closed: if `<root_dir>/.git` is a file (worktree pointer) that cannot be resolved, returns `false`.
fn sdlc_resolve_state_root(root_dir: const u8[:], out_root: u8[>..]&) -> bool {
    out_root.clear();
    if root_dir.len == 0 { return false; }
    var dotgit: u8[>..] = [];
    fs::join(dotgit, root_dir, ".git");
    if file_exists(dotgit[..]) && !is_dir(dotgit[..]) {
        if !cas::resolve_worktree_main_repo(root_dir, out_root) || out_root.len == 0 || !is_dir(out_root[..]) {
            out_root.clear();
            return false;
        }
        var main_git: u8[>..] = [];
        fs::join(main_git, out_root[..], ".git");
        if !is_dir(main_git[..]) {
            out_root.clear();
            return false;
        }
        return true;
    }
    out_root.append(root_dir);
    return true;
}

// Resolves the worktree-private git metadata directory (`<main>/.git` or `<main>/.git/worktrees/<wt>`).
// Returns `false` for non-git dirs (preserving non-git test semantics) or malformed `.git` pointer files.
fn sdlc_resolve_wt_gitdir(root_dir: const u8[:], out_gitdir: u8[>..]&, out_is_linked: bool&) -> bool {
    out_gitdir.clear();
    out_is_linked = false;
    if root_dir.len == 0 { return false; }
    var dotgit: u8[>..] = [];
    fs::join(dotgit, root_dir, ".git");
    if is_dir(dotgit[..]) {
        out_gitdir.append(dotgit[..]);
        return true;
    }
    if !file_exists(dotgit[..]) { return false; }
    var raw: u8[>..] = [];
    if !read_file(dotgit[..], raw) || raw.len == 0 { return false; }
    let pos = find_bytes(raw[..], "gitdir:");
    if pos < 0 { return false; }
    let after = raw[pos + 7..];
    let nl = find_byte(after, '\n');
    let gd = trim(if nl >= 0 { after[..nl] } else { after });
    if gd.len == 0 { return false; }
    var joined: u8[>..] = [];
    let is_abs_gd = gd[0] == '/' || gd[0] == '\\' ||
                    (gd.len >= 3 && gd[1] == ':' && (gd[2] == '/' || gd[2] == '\\'));
    if is_abs_gd { joined.append(gd); }
    else { fs::join(joined, root_dir, gd); }
    if !fs::abs(out_gitdir, joined[..]) {
        out_gitdir.clear();
        out_gitdir.append(joined[..]);
    }
    if !is_dir(out_gitdir[..]) {
        out_gitdir.clear();
        return false;
    }
    out_is_linked = true;
    return true;
}

fn sdlc_write_worker_identity(root_dir: const u8[:], actor: const u8[:],
                              ticket: const u8[:], lane: const u8[:]) -> bool {
    var gdir: u8[>..] = [];
    var is_linked = false;
    if !sdlc_resolve_wt_gitdir(root_dir, gdir, is_linked) { return false; }
    var wp: u8[>..] = [];
    fs::join(wp, gdir[..], "gfork_worker.json");
    var buf: u8[>..] = [];
    buf.append("{\"actor\":"); json::format_string(buf, actor);
    buf.append(",\"ticket\":"); json::format_string(buf, ticket);
    buf.append(",\"lane\":"); json::format_string(buf, lane);
    format(buf, ",\"pid\":", pid(), ",\"ts_ms\":", sdlc_now_ms(), "}\n");
    return write_file_atomic(wp[..], buf[..]);
}

fn sdlc_read_worker_identity(root_dir: const u8[:], out_actor: u8[>..]&,
                             out_ticket: u8[>..]&, out_lane: u8[>..]&,
                             out_is_linked: bool&) -> bool {
    out_actor.clear(); out_ticket.clear(); out_lane.clear();
    out_is_linked = false;
    var gdir: u8[>..] = [];
    if !sdlc_resolve_wt_gitdir(root_dir, gdir, out_is_linked) { return false; }
    var wp: u8[>..] = [];
    fs::join(wp, gdir[..], "gfork_worker.json");
    var raw: u8[>..] = [];
    if !read_file(wp[..], raw) || raw.len < 4 { return false; }
    var jr = json::reader(trim(raw[..]));
    var tmp: u8[>..] = [];
    json::each_member(jr) { k =>
        if k == "actor" && json::peek(jr) == '"' { tmp.clear(); out_actor.clear(); out_actor.append(json::read_string(jr, tmp)); }
        else if k == "ticket" && json::peek(jr) == '"' { tmp.clear(); out_ticket.clear(); out_ticket.append(json::read_string(jr, tmp)); }
        else if k == "lane" && json::peek(jr) == '"' { tmp.clear(); out_lane.clear(); out_lane.append(json::read_string(jr, tmp)); }
        else { json::skip(jr); }
    };
    return json::finish(jr) && (out_actor.len > 0 || out_ticket.len > 0);
}

fn sdlc_clear_worker_identity(root_dir: const u8[:], match_ticket: const u8[:] = "") -> bool {
    var gdir: u8[>..] = [];
    var is_linked = false;
    if !sdlc_resolve_wt_gitdir(root_dir, gdir, is_linked) { return false; }
    var wp: u8[>..] = [];
    fs::join(wp, gdir[..], "gfork_worker.json");
    if !file_exists(wp[..]) { return true; }
    if match_ticket.len > 0 {
        var a: u8[>..] = []; var t: u8[>..] = []; var l: u8[>..] = []; var lk = false;
        if sdlc_read_worker_identity(root_dir, a, t, l, lk) && t.len > 0 && t[..] != match_ticket {
            return true;
        }
    }
    return delete_file(wp[..]);
}

pure fn sdlc_valid_lock_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 48 { return false; }
    for b in name {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
                 (b >= '0' && b <= '9') || b == '_' || b == '-';
        if !ok { return false; }
    }
    return true;
}

var g_sdlc_lock_seq: u64 = 0;

// Kernel-atomic cross-platform directory mutex (`rename_file(nonempty_stage_dir, lock_dir)`):
// Windows `MoveFileExW` refuses replacing an existing directory; POSIX `rename(2)` refuses replacing a
// non-empty directory (`ENOTEMPTY`). Zero C++ edits, clock-skew safe (`lmt >= now_ns` stays active),
// atomic stale-lock eviction via `rename_file(lock_dir, stale_dir)`.
fn sdlc_dir_lock_acquire(root_dir: const u8[:], lock_name: const u8[:], timeout_ms: i64,
                         stale_ms: i64, out_token: u8[>..]&, out_wait_ms: i64&) -> bool {
    out_token.clear();
    out_wait_ms = 0;
    if !sdlc_valid_lock_name(lock_name) { return false; }
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot[..], ".gfork/local");
    if !fs::make_dirs(ldir[..]) { return false; }

    var lock_d: u8[>..] = [];
    format(lock_d, ldir[..], "/", lock_name, ".lock.d");
    var lock_owner: u8[>..] = [];
    fs::join(lock_owner, lock_d[..], "owner.json");

    g_sdlc_lock_seq += 1;
    let seq = g_sdlc_lock_seq;
    let p_id = pid();
    let t0_ns = clock_ns();
    format(out_token, p_id, ":", seq, ":", t0_ns);

    var stage_d: u8[>..] = [];
    format(stage_d, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", t0_ns, ".stage.d");
    var stage_owner: u8[>..] = [];
    fs::join(stage_owner, stage_d[..], "owner.json");
    if !make_dir(stage_d[..]) { out_token.clear(); return false; }
    var obuf: u8[>..] = [];
    format(obuf, "{\"token\":\"", out_token[..], "\",\"pid\":", p_id, ",\"ts_ns\":", time_ns(), "}\n");
    if !write_file(stage_owner[..], obuf[..]) {
        let _ = delete_dir(stage_d[..]);
        out_token.clear();
        return false;
    }

    let stale_ns: i64 = max(1000, stale_ms) * 1000000;
    let lim_ns:   i64 = max(0, timeout_ms) * 1000000;
    var backoff: i64 = 10;
    var last_touch_ns = t0_ns;
    var evict_d: u8[>..] = [];
    format(evict_d, ldir[..], "/", lock_name, "_evict.lock.d");
    var evict_owner: u8[>..] = [];
    fs::join(evict_owner, evict_d[..], "owner.json");
    while true {
        // Refresh private `stage_owner` mtime before acquire after waiting >=500ms so a long waiter
        // never acquires `lock_d` with an already-stale mtime!
        let loop_ns = clock_ns();
        if loop_ns - last_touch_ns >= 500000000 {
            obuf.clear();
            format(obuf, "{\"token\":\"", out_token[..], "\",\"pid\":", p_id, ",\"ts_ns\":", time_ns(), "}\n");
            let _ = write_file(stage_owner[..], obuf[..]);
            last_touch_ns = loop_ns;
        }
        if rename_file(stage_d[..], lock_d[..]) {
            let dt = clock_ns() - t0_ns;
            out_wait_ms = if dt > 0 { dt / 1000000 } else { 0 };
            return true;
        }
        // Check stale-lock recovery (clock-skew safe: future `lmt >= now_ns` is ALWAYS active!).
        // Serialized via non-recursive `<name>_evict.lock.d` + re-stat + atomic handoff (`lock->stale`, `stage->lock`)
        // so two rescuers can NEVER evict a peer's brand-new live lock!
        let now_ns = time_ns();
        var lsz: i64 = 0; var lmt: i64 = 0; var lkd: u8 = 0;
        var has_st = stat_raw(lock_owner[..], lsz, lmt, lkd);
        if !has_st { has_st = stat_raw(lock_d[..], lsz, lmt, lkd); }
        if has_st && lmt > 0 && lmt < now_ns && (now_ns - lmt) >= stale_ns {
            let ev_ns = clock_ns();
            var ev_st: u8[>..] = [];
            format(ev_st, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", ev_ns, ".evst.d");
            var ev_st_o: u8[>..] = [];
            fs::join(ev_st_o, ev_st[..], "owner.json");
            if make_dir(ev_st[..]) && write_file(ev_st_o[..], obuf[..]) {
                var got_ev = rename_file(ev_st[..], evict_d[..]);
                if !got_ev {
                    // Self-heal crashed eviction guard only if stale itself.
                    var esz: i64 = 0; var emt: i64 = 0; var ekd: u8 = 0;
                    if stat_raw(evict_owner[..], esz, emt, ekd) && emt > 0 && emt < now_ns && (now_ns - emt) >= stale_ns {
                        var ev_old: u8[>..] = [];
                        format(ev_old, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", ev_ns, ".evold.d");
                        if rename_file(evict_d[..], ev_old[..]) {
                            var eo: u8[>..] = []; fs::join(eo, ev_old[..], "owner.json");
                            let _ = delete_file(eo[..]); let _ = delete_dir(ev_old[..]);
                            got_ev = rename_file(ev_st[..], evict_d[..]);
                        }
                    }
                }
                if got_ev {
                    // Re-stat `lock_d` under `evict_d` exclusivity before touching it!
                    let now2 = time_ns();
                    var s2: i64 = 0; var m2: i64 = 0; var k2: u8 = 0;
                    var hs2 = stat_raw(lock_owner[..], s2, m2, k2);
                    if !hs2 { hs2 = stat_raw(lock_d[..], s2, m2, k2); }
                    var won_handoff = false;
                    if hs2 && m2 > 0 && m2 < now2 && (now2 - m2) >= stale_ns {
                        var stale_d: u8[>..] = [];
                        format(stale_d, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", ev_ns, ".stale.d");
                        if rename_file(lock_d[..], stale_d[..]) {
                            obuf.clear();
                            format(obuf, "{\"token\":\"", out_token[..], "\",\"pid\":", p_id, ",\"ts_ns\":", time_ns(), "}\n");
                            let _ = write_file(stage_owner[..], obuf[..]);
                            last_touch_ns = clock_ns();
                            won_handoff = rename_file(stage_d[..], lock_d[..]);
                            var stale_o: u8[>..] = [];
                            fs::join(stale_o, stale_d[..], "owner.json");
                            let _ = delete_file(stale_o[..]);
                            let _ = delete_dir(stale_d[..]);
                        }
                    }
                    // Release `evict_d` atomically via rename-before-unlink!
                    var ev_rel: u8[>..] = [];
                    format(ev_rel, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", clock_ns(), ".evrel.d");
                    if rename_file(evict_d[..], ev_rel[..]) {
                        var ero: u8[>..] = []; fs::join(ero, ev_rel[..], "owner.json");
                        let _ = delete_file(ero[..]); let _ = delete_dir(ev_rel[..]);
                    }
                    if won_handoff {
                        let dt = clock_ns() - t0_ns;
                        out_wait_ms = if dt > 0 { dt / 1000000 } else { 0 };
                        return true;
                    }
                } else {
                    let _ = delete_file(ev_st_o[..]);
                    let _ = delete_dir(ev_st[..]);
                }
            }
        }
        let elapsed = clock_ns() - t0_ns;
        if elapsed >= lim_ns {
            let _ = delete_file(stage_owner[..]);
            let _ = delete_dir(stage_d[..]);
            out_token.clear();
            out_wait_ms = if elapsed > 0 { elapsed / 1000000 } else { 0 };
            return false;
        }
        sleep_ms(backoff + (p_id & 7));
        if backoff < 80 { backoff = min(80, backoff * 2); }
    }
    return false;
}

fn sdlc_dir_lock_release(root_dir: const u8[:], lock_name: const u8[:], token: const u8[:]) -> bool {
    if !sdlc_valid_lock_name(lock_name) || token.len == 0 { return false; }
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot[..], ".gfork/local");
    var lock_d: u8[>..] = [];
    format(lock_d, ldir[..], "/", lock_name, ".lock.d");
    var lock_owner: u8[>..] = [];
    fs::join(lock_owner, lock_d[..], "owner.json");
    var raw: u8[>..] = [];
    if !read_file(lock_owner[..], raw) { return false; }
    var want: u8[>..] = [];
    format(want, "\"token\":\"", token, "\"");
    if find_bytes(raw[..], want[..]) < 0 { return false; }
    g_sdlc_lock_seq += 1;
    var rel_d: u8[>..] = [];
    format(rel_d, ldir[..], "/", lock_name, ".", pid(), ".", g_sdlc_lock_seq, ".", clock_ns(), ".rel.d");
    if !rename_file(lock_d[..], rel_d[..]) { return false; }
    var rel_o: u8[>..] = [];
    fs::join(rel_o, rel_d[..], "owner.json");
    let _ = delete_file(rel_o[..]);
    let _ = delete_dir(rel_d[..]);
    return true;
}

// Serialized stale-lock eviction using `<lock_name>_evict.lock.d` + re-stat under exclusivity
// (prevents TOCTOU eviction of a peer's brand-new live lock!).
fn sdlc_dir_lock_evict_if_stale(root_dir: const u8[:], lock_name: const u8[:], stale_ms: i64) -> bool {
    if !sdlc_valid_lock_name(lock_name) || ends_with(lock_name, "_evict") || stale_ms <= 0 { return false; }
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot[..], ".gfork/local");
    var lock_d: u8[>..] = [];
    format(lock_d, ldir[..], "/", lock_name, ".lock.d");
    var lock_owner: u8[>..] = [];
    fs::join(lock_owner, lock_d[..], "owner.json");
    var evict_d: u8[>..] = [];
    format(evict_d, ldir[..], "/", lock_name, "_evict.lock.d");
    var evict_owner: u8[>..] = [];
    fs::join(evict_owner, evict_d[..], "owner.json");
    let stale_ns = stale_ms * 1000000;
    let now0 = time_ns();
    var s0: i64 = 0; var m0: i64 = 0; var k0: u8 = 0;
    var hs0 = stat_raw(lock_owner[..], s0, m0, k0);
    if !hs0 { hs0 = stat_raw(lock_d[..], s0, m0, k0); }
    if !hs0 || !sdlc_is_stale_mtime_ns(m0, now0, stale_ns) { return false; }

    let p_id = pid();
    g_sdlc_lock_seq += 1;
    let seq = g_sdlc_lock_seq;
    let ev_ns = clock_ns();
    var ev_st: u8[>..] = [];
    format(ev_st, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", ev_ns, ".evst.d");
    var ev_st_o: u8[>..] = [];
    fs::join(ev_st_o, ev_st[..], "owner.json");
    var obuf: u8[>..] = [];
    format(obuf, "{\"evict\":true,\"pid\":", p_id, ",\"ts_ns\":", now0, "}\n");
    if !make_dir(ev_st[..]) || !write_file(ev_st_o[..], obuf[..]) {
        let _ = delete_file(ev_st_o[..]);
        let _ = delete_dir(ev_st[..]);
        return false;
    }
    var got_ev = rename_file(ev_st[..], evict_d[..]);
    if !got_ev {
        var esz: i64 = 0; var emt: i64 = 0; var ekd: u8 = 0;
        if stat_raw(evict_owner[..], esz, emt, ekd) && sdlc_is_stale_mtime_ns(emt, time_ns(), stale_ns) {
            var ev_old: u8[>..] = [];
            format(ev_old, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", ev_ns, ".evold.d");
            if rename_file(evict_d[..], ev_old[..]) {
                var eo: u8[>..] = []; fs::join(eo, ev_old[..], "owner.json");
                let _ = delete_file(eo[..]); let _ = delete_dir(ev_old[..]);
                got_ev = rename_file(ev_st[..], evict_d[..]);
            }
        }
    }
    if !got_ev {
        let _ = delete_file(ev_st_o[..]);
        let _ = delete_dir(ev_st[..]);
        return false;
    }
    var evicted = false;
    let now2 = time_ns();
    var s2: i64 = 0; var m2: i64 = 0; var k2: u8 = 0;
    var hs2 = stat_raw(lock_owner[..], s2, m2, k2);
    if !hs2 { hs2 = stat_raw(lock_d[..], s2, m2, k2); }
    if hs2 && sdlc_is_stale_mtime_ns(m2, now2, stale_ns) {
        var stale_d: u8[>..] = [];
        format(stale_d, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", ev_ns, ".stale.d");
        if rename_file(lock_d[..], stale_d[..]) {
            var stale_o: u8[>..] = [];
            fs::join(stale_o, stale_d[..], "owner.json");
            let _ = delete_file(stale_o[..]);
            let _ = delete_dir(stale_d[..]);
            evicted = true;
        }
    }
    var ev_rel: u8[>..] = [];
    format(ev_rel, ldir[..], "/", lock_name, ".", p_id, ".", seq, ".", clock_ns(), ".evrel.d");
    if rename_file(evict_d[..], ev_rel[..]) {
        var ero: u8[>..] = []; fs::join(ero, ev_rel[..], "owner.json");
        let _ = delete_file(ero[..]); let _ = delete_dir(ev_rel[..]);
    }
    return evicted;
}

// ---- Portable `.gfork/store.v1` `store_id` & Key Derivation (delegates to canonical `cas::ensure_gfork_store`) ----

fn read_store_id(root_dir: const u8[:], out: u8[>..]&) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var gdir: u8[>..] = [];
    fs::join(gdir, sroot[..], ".gfork");
    return cas::read_store_id_from_dir(gdir[..], out);
}

fn ensure_store_v1(root_dir: const u8[:], out_id: u8[>..]&) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var gdir: u8[>..] = [];
    fs::join(gdir, sroot[..], ".gfork");
    let _, ok = cas::ensure_gfork_store(gdir[..], true, out_id);
    return ok;
}

// Portable store key: keyed strictly on `.gfork/store.v1` `"store_id"` so `--dir .`, `--dir <abs>`,
// WSL2 `/mnt/...`, and git worktrees all derive the EXACT same 32-byte key!
fn derive_portable_store_key(root_dir: const u8[:]) -> u8[32] {
    var sid: u8[>..] = [];
    if read_store_id(root_dir, sid) {
        var seed: u8[>..] = [];
        format(seed, "gmem-store-v1|", sid[..]);
        return blake3::hash(seed[..]);
    }
    var sroot: u8[>..] = [];
    let has_sr = sdlc_resolve_state_root(root_dir, sroot);
    let base_r: const u8[:] = if has_sr { sroot[..] } else { root_dir };
    var abs_p: u8[>..] = [];
    if !fs::abs(abs_p, base_r) { abs_p.append(base_r); }
    for i in 0..abs_p.len { if abs_p[i] == '\\' { abs_p[i] = '/'; } }
    while abs_p.len > 1 && abs_p[abs_p.len - 1] == '/' { let _ = abs_p.pop(); }
    var seed: u8[>..] = [];
    format(seed, "gmem-local-v1|", abs_p[..]);
    return blake3::hash(seed[..]);
}

// ---- SDLC Event, Entity, Edge & State Definitions ----

pure fn is_valid_sdlc_kind(k: const u8[:]) -> bool {
    return k == "REQ" || k == "SPEC" || k == "KILL" || k == "IMPL" ||
           k == "VERIFY" || k == "FRICTION" || k == "LESSON" || k == "CHARTER";
}

pure fn is_valid_sdlc_status(s: const u8[:]) -> bool {
    return s == "PROPOSED" || s == "EXPERIMENT" || s == "DRAFT" || s == "CONTRACTED" ||
           s == "CLAIMED" || s == "IMPL_SUBMITTED" || s == "VERIFIED" || s == "MERGED" ||
           s == "REJECTED" || s == "KILLED" || s == "DROPPED";
}

pure fn is_valid_sdlc_edge(e: const u8[:]) -> bool {
    return e.len == 0 || e == "DEPENDS_ON" || e == "IMPLEMENTS" || e == "VERIFIES" ||
           e == "BLOCKS" || e == "SUPERSEDES" || e == "LEARNED_FROM";
}

pure fn is_valid_sdlc_tier(t: const u8[:]) -> bool {
    // OWASP ASI06: UntrustedTool ("untrusted") and unknown tiers are NEVER admitted into SDLC state!
    return t == "user" || t == "draft" || t == "verifier";
}

fn sdlc_now_ms() -> u64 {
    let t = time_ns() / 1000000;
    return if t > 0 { t as! u64 } else { 1766611200000 };
}

fn sanitize_fname_tok(s: const u8[:], out: u8[>..]&) {
    out.clear();
    let lim = min(s.len, 24);
    for i in 0..lim {
        let c = s[i];
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-';
        out.push(if ok { c } else { '_' });
    }
    if out.len == 0 { out.append("agent"); }
}

fn append_u64_zpad16(out: u8[>..]&, v: u64) {
    var tmp: u8[>..] = [];
    format(tmp, v);
    var zpad = 16 - tmp.len;
    while zpad > 0 { out.push('0'); zpad -= 1; }
    out.append(tmp[..]);
}

// Calendar YYYYMM from Unix epoch milliseconds (Howard Hinnant civil-from-days, 0 C deps).
fn yyyymm_from_ms(ts_ms: u64, out: u8[>..]&) {
    out.clear();
    let days = (ts_ms / 86400000) as i64;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    let y = y0 + (if m <= 2 { 1 } else { 0 });
    format(out, y);
    if m < 10 { out.push('0'); }
    format(out, m);
}

root struct SdlcEvent {
    v:              i64            = 1,
    kind:           u8[>..]        = [],
    id:             u8[>..]        = [],
    rev:            i64            = 1,
    status:         u8[>..]        = [],
    stage:          u8[>..]        = [],
    cone:           u8[>..]        = [],
    actor:          u8[>..]        = [],
    tier:           u8[>..]        = [], // "user" | "draft" | "verifier"
    hlc:            u64            = 0,
    prev:           u8[>..]        = [],
    title:          u8[>..]        = [],
    summary:        u8[>..]        = [],
    deps:           u8[>..]        = [],
    edge:           u8[>..]        = [],
    spec_hash:      u8[>..]        = [],
    mutants:        i64            = 0,
    verifier_epoch: i64            = 0,
    compiler_ver:   u8[>..]        = [],
    teach:          u8[>..]        = [],
    weights:        CharterWeights = CharterWeights {},
    has_weights:    bool           = false,
    max_wip:        i64            = 2,
    max_vq:         i64            = 2,
    auto_cont:      bool           = true,
    phase_sync:     bool           = true,
    ev_hash:        u8[>..]        = [],
}

fn sdlc_reset_event(ev: SdlcEvent&) {
    ev.v = 1; ev.rev = 1; ev.hlc = 0; ev.mutants = 0; ev.verifier_epoch = 0;
    ev.weights = CharterWeights {}; ev.has_weights = false;
    ev.max_wip = 2; ev.max_vq = 2; ev.auto_cont = true; ev.phase_sync = true;
    ev.kind.clear(); ev.id.clear(); ev.status.clear(); ev.stage.clear();
    ev.cone.clear(); ev.actor.clear(); ev.tier.clear(); ev.prev.clear();
    ev.title.clear(); ev.summary.clear(); ev.deps.clear(); ev.edge.clear();
    ev.spec_hash.clear(); ev.compiler_ver.clear(); ev.teach.clear(); ev.ev_hash.clear();
}

pure fn clamp_weight_milli(x: f32) -> i64 {
    if !(x >= 0.0 && x <= 1.0) { return -1; }
    return ((x as f64) * 1000.0 + 0.5) as! i64;
}

fn feed_i64_le(h: blake3::Hasher&, v: i64) {
    var b: u8[8] = [0; 8];
    store_le64(b[..], 0, v as! u64);
    blake3::update(h, b[..]);
}

// Domain-separated, length-prefixed BLAKE3-256 event hash (0 delimiter-collision surface!).
fn sdlc_compute_ev_hash(ev: const SdlcEvent&, out_hex: u8[>..]&) {
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "gfork.sdlc.ev.v1");
    feed_i64_le(h, ev.v);
    cas::feed_len_prefixed(h, ev.kind[..]);
    cas::feed_len_prefixed(h, ev.id[..]);
    feed_i64_le(h, ev.rev);
    cas::feed_len_prefixed(h, ev.status[..]);
    cas::feed_len_prefixed(h, ev.stage[..]);
    cas::feed_len_prefixed(h, ev.cone[..]);
    cas::feed_len_prefixed(h, ev.actor[..]);
    cas::feed_len_prefixed(h, ev.tier[..]);
    feed_i64_le(h, ev.hlc as! i64);
    cas::feed_len_prefixed(h, ev.prev[..]);
    cas::feed_len_prefixed(h, ev.title[..]);
    cas::feed_len_prefixed(h, ev.summary[..]);
    cas::feed_len_prefixed(h, ev.deps[..]);
    cas::feed_len_prefixed(h, ev.edge[..]);
    cas::feed_len_prefixed(h, ev.spec_hash[..]);
    feed_i64_le(h, ev.mutants);
    cas::feed_len_prefixed(h, ev.teach[..]);
    let inc_charter = ev.has_weights || ev.kind[..] == "CHARTER";
    feed_i64_le(h, if inc_charter { 1 } else { 0 });
    if inc_charter {
        feed_i64_le(h, clamp_weight_milli(ev.weights.w_simplicity));
        feed_i64_le(h, clamp_weight_milli(ev.weights.w_perf_enabler));
        feed_i64_le(h, clamp_weight_milli(ev.weights.w_safety));
        feed_i64_le(h, clamp_weight_milli(ev.weights.w_gen_reuse));
        feed_i64_le(h, clamp_weight_milli(ev.weights.w_dx));
        feed_i64_le(h, ev.max_wip);
        feed_i64_le(h, ev.max_vq);
        feed_i64_le(h, if ev.auto_cont { 1 } else { 0 });
        feed_i64_le(h, if ev.phase_sync { 1 } else { 0 });
    }
    // Backward-compatible `53C-REGIMES-EPOCH-IMMUNE` extension: only folded into BLAKE3 when present!
    if ev.verifier_epoch > 0 || ev.compiler_ver.len > 0 {
        blake3::update(h, "ve1");
        feed_i64_le(h, ev.verifier_epoch);
        cas::feed_len_prefixed(h, ev.compiler_ver[..]);
    }
    cas::finish_hex(h, out_hex);
}

fn sdlc_serialize_event(ev: const SdlcEvent&, out: u8[>..]&) {
    var eh: u8[>..] = [];
    if ev.ev_hash.len == 64 { eh.append(ev.ev_hash[..]); }
    else { sdlc_compute_ev_hash(ev, eh); }
    out.append("{\"v\":"); format(out, ev.v);
    out.append(",\"kind\":"); json::format_string(out, ev.kind[..]);
    out.append(",\"id\":"); json::format_string(out, ev.id[..]);
    out.append(",\"rev\":"); format(out, ev.rev);
    out.append(",\"status\":"); json::format_string(out, ev.status[..]);
    if ev.stage.len > 0 { out.append(",\"stage\":"); json::format_string(out, ev.stage[..]); }
    if ev.cone.len > 0 { out.append(",\"cone\":"); json::format_string(out, ev.cone[..]); }
    out.append(",\"actor\":"); json::format_string(out, ev.actor[..]);
    out.append(",\"tier\":"); json::format_string(out, ev.tier[..]);
    out.append(",\"hlc\":"); format(out, ev.hlc);
    if ev.prev.len > 0 { out.append(",\"prev\":"); json::format_string(out, ev.prev[..]); }
    if ev.title.len > 0 { out.append(",\"title\":"); json::format_string(out, ev.title[..]); }
    if ev.summary.len > 0 { out.append(",\"summary\":"); json::format_string(out, ev.summary[..]); }
    if ev.deps.len > 0 { out.append(",\"deps\":"); json::format_string(out, ev.deps[..]); }
    if ev.edge.len > 0 { out.append(",\"edge\":"); json::format_string(out, ev.edge[..]); }
    if ev.spec_hash.len > 0 { out.append(",\"spec_hash\":"); json::format_string(out, ev.spec_hash[..]); }
    if ev.mutants != 0 { out.append(",\"mutants\":"); format(out, ev.mutants); }
    if ev.verifier_epoch > 0 { out.append(",\"verifier_epoch\":"); format(out, ev.verifier_epoch); }
    if ev.compiler_ver.len > 0 { out.append(",\"compiler_ver\":"); json::format_string(out, ev.compiler_ver[..]); }
    if ev.teach.len > 0 { out.append(",\"teach\":"); json::format_string(out, ev.teach[..]); }
    if ev.has_weights || ev.kind[..] == "CHARTER" {
        format(out, ",\"weights\":[", ev.weights.w_simplicity, ",", ev.weights.w_perf_enabler, ",",
               ev.weights.w_safety, ",", ev.weights.w_gen_reuse, ",", ev.weights.w_dx, "]");
        format(out, ",\"wip\":[", ev.max_wip, ",", ev.max_vq, "]");
        out.append(",\"auto_continue\":"); out.append(if ev.auto_cont { "true" } else { "false" });
        out.append(",\"phase_close_sync\":"); out.append(if ev.phase_sync { "true" } else { "false" });
    }
    out.append(",\"ev_hash\":"); json::format_string(out, eh[..]);
    out.append("}\n");
}

// Fail-closed JSONL event parser: REQUIRES exact 64-hex `ev_hash` match & valid array lengths!
fn sdlc_parse_event(line: const u8[:], ev: SdlcEvent&) -> bool {
    let tr = trim(line);
    if tr.len < 2 || tr[0] != '{' { return false; }
    sdlc_reset_event(ev);
    var r = json::reader(tr);
    var sc:  u8[>..] = [];
    var wi:  i64     = 0;
    var wpi: i64     = 0;
    var has_wip = false;
    var bad_arr = false;
    json::each_member(r) { k =>
        if k == "v" { ev.v = json::read_int(r); }
        else if k == "kind" { sc.clear(); ev.kind.clear(); ev.kind.append(json::read_string(r, sc)); }
        else if k == "id" { sc.clear(); ev.id.clear(); ev.id.append(json::read_string(r, sc)); }
        else if k == "rev" { ev.rev = json::read_int(r); }
        else if k == "status" { sc.clear(); ev.status.clear(); ev.status.append(json::read_string(r, sc)); }
        else if k == "stage" { sc.clear(); ev.stage.clear(); ev.stage.append(json::read_string(r, sc)); }
        else if k == "cone" { sc.clear(); ev.cone.clear(); ev.cone.append(json::read_string(r, sc)); }
        else if k == "actor" { sc.clear(); ev.actor.clear(); ev.actor.append(json::read_string(r, sc)); }
        else if k == "tier" { sc.clear(); ev.tier.clear(); ev.tier.append(json::read_string(r, sc)); }
        else if k == "hlc" { let hv = json::read_int(r); ev.hlc = if hv > 0 { hv as! u64 } else { 0 }; }
        else if k == "prev" { sc.clear(); ev.prev.clear(); ev.prev.append(json::read_string(r, sc)); }
        else if k == "title" { sc.clear(); ev.title.clear(); ev.title.append(json::read_string(r, sc)); }
        else if k == "summary" { sc.clear(); ev.summary.clear(); ev.summary.append(json::read_string(r, sc)); }
        else if k == "deps" { sc.clear(); ev.deps.clear(); ev.deps.append(json::read_string(r, sc)); }
        else if k == "edge" { sc.clear(); ev.edge.clear(); ev.edge.append(json::read_string(r, sc)); }
        else if k == "spec_hash" { sc.clear(); ev.spec_hash.clear(); ev.spec_hash.append(json::read_string(r, sc)); }
        else if k == "mutants" { ev.mutants = json::read_int(r); }
        else if k == "verifier_epoch" { ev.verifier_epoch = json::read_int(r); }
        else if k == "compiler_ver" { sc.clear(); ev.compiler_ver.clear(); ev.compiler_ver.append(json::read_string(r, sc)); }
        else if k == "teach" { sc.clear(); ev.teach.clear(); ev.teach.append(json::read_string(r, sc)); }
        else if k == "ev_hash" { sc.clear(); ev.ev_hash.clear(); ev.ev_hash.append(json::read_string(r, sc)); }
        else if k == "auto_continue" { ev.auto_cont = json::read_bool(r); }
        else if k == "phase_close_sync" { ev.phase_sync = json::read_bool(r); }
        else if k == "weights" {
            ev.has_weights = true;
            wi = 0;
            json::each_element(r) {
                let fv = json::read_number(r) as f32;
                if wi == 0 { ev.weights.w_simplicity = fv; }
                else if wi == 1 { ev.weights.w_perf_enabler = fv; }
                else if wi == 2 { ev.weights.w_safety = fv; }
                else if wi == 3 { ev.weights.w_gen_reuse = fv; }
                else if wi == 4 { ev.weights.w_dx = fv; }
                wi += 1;
            };
            if wi != 5 { bad_arr = true; }
        } else if k == "wip" {
            has_wip = true;
            wpi = 0;
            json::each_element(r) {
                let iv = json::read_int(r);
                if wpi == 0 { ev.max_wip = iv; }
                else if wpi == 1 { ev.max_vq = iv; }
                wpi += 1;
            };
            if wpi != 2 { bad_arr = true; }
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || bad_arr { return false; }
    if has_wip && (ev.max_wip < 1 || ev.max_vq < 1) { return false; }
    if ev.id.len == 0 || !is_valid_sdlc_kind(ev.kind[..]) { return false; }
    if ev.status.len > 0 && !is_valid_sdlc_status(ev.status[..]) { return false; }
    if !is_valid_sdlc_edge(ev.edge[..]) { return false; }
    if ev.verifier_epoch < 0 { return false; }
    // Mandatory cryptographic ev_hash verification (no omission or truncation allowed!).
    if ev.ev_hash.len != 64 { return false; }
    var expect: u8[>..] = [];
    sdlc_compute_ev_hash(ev, expect);
    return expect[..] == ev.ev_hash[..];
}

// Full OWASP ASI06 admission barrier: validates schema, trust tier, CHARTER UserAuthored, weights & TOC caps!
pure fn sdlc_event_admitted(ev: const SdlcEvent&) -> bool {
    if ev.id.len == 0 || !is_valid_sdlc_kind(ev.kind[..]) { return false; }
    if ev.status.len > 0 && !is_valid_sdlc_status(ev.status[..]) { return false; }
    if !is_valid_sdlc_edge(ev.edge[..]) { return false; }
    if !is_valid_sdlc_tier(ev.tier[..]) { return false; }
    if ev.verifier_epoch < 0 { return false; }
    if ev.kind[..] == "CHARTER" {
        if ev.tier[..] != "user" { return false; }
        if !charter_weights_valid(ev.weights) { return false; }
        if ev.max_wip < 1 || ev.max_vq < 1 { return false; }
    } else if ev.has_weights && !charter_weights_valid(ev.weights) {
        return false;
    }
    return true;
}

// ---- Materialized POD Entity, Edge & Ledger State (Flat String Pool!) ----

struct SdlcEntity {
    id:            StrSpan = StrSpan {},
    kind:          StrSpan = StrSpan {},
    status:        StrSpan = StrSpan {},
    stage:         StrSpan = StrSpan {},
    cone:          StrSpan = StrSpan {},
    title:         StrSpan = StrSpan {},
    summary:       StrSpan = StrSpan {},
    deps:          StrSpan = StrSpan {},
    spec_hash:     StrSpan = StrSpan {},
    impl_actor:    StrSpan = StrSpan {},
    verify_actor:  StrSpan = StrSpan {},
    verify_hash:   StrSpan = StrSpan {},
    verify_ok:     bool    = false,
    verify_hlc:    u64     = 0,
    verify_epoch:  i64     = 0,
    verify_cver:   StrSpan = StrSpan {},
    verify_stale:  bool    = false,
    stale_cause:   StrSpan = StrSpan {},
    mutants:       i64     = 0,
    rework:        i64     = 0,
    rev:           i64     = 0,
    hlc:           u64     = 0,
    teach:         StrSpan = StrSpan {},
    head_hashes:   StrSpan = StrSpan {}, // newline-separated active MVReg head hashes
    sibling_notes: StrSpan = StrSpan {}, // newline-separated concurrent sibling summaries
    n_heads:       i64     = 0,
}

struct SdlcEdgeRec {
    src:  StrSpan = StrSpan {},
    dst:  StrSpan = StrSpan {},
    kind: StrSpan = StrSpan {},
}

struct SdlcCharterRev {
    rev:        i64            = 0,
    ev_hash:    StrSpan        = StrSpan {},
    actor:      StrSpan        = StrSpan {},
    hlc:        u64            = 0,
    title:      StrSpan        = StrSpan {},
    summary:    StrSpan        = StrSpan {},
    weights:    CharterWeights = CharterWeights {},
    max_wip:    i64            = 2,
    max_vq:     i64            = 2,
    auto_cont:  bool           = true,
    phase_sync: bool           = true,
}

root struct SdlcState {
    pool:           u8[>..]                     = [],
    events_total:   i64                         = 0,
    mmr:            gfork_columns::RgCompactMmr = gfork_columns::RgCompactMmr {},
    mmr_root:       u8[32]                      = [0; 32],
    entities:       SdlcEntity[>..]             = [],
    edges:          SdlcEdgeRec[>..]            = [],
    charter_revs:   SdlcCharterRev[>..]         = [],
    active_charter: SdlcCharterRev              = SdlcCharterRev {},
    // 3 O(delta) DBSP incremental counters:
    unverified_done:  i64 = 0,
    killed_revival:   i64 = 0,
    open_c0_friction: i64 = 0,
    // Live TOC Drum-Buffer-Rope & MVReg counts:
    wip_claimed:      i64 = 0,
    wip_verify_queue: i64 = 0,
    conflict_count:   i64 = 0,
}

pure inline fn sdlc_str(st: const SdlcState&, sp: StrSpan) -> const u8[:] {
    return span_get(st.pool[..], sp);
}

fn sdlc_reset_state(st: SdlcState&) {
    st.pool.clear();
    st.events_total = 0;
    gfork_columns::rg_mmr_init(st.mmr);
    st.mmr_root = [0; 32];
    st.entities.clear();
    st.edges.clear();
    st.charter_revs.clear();
    st.active_charter = SdlcCharterRev {};
    st.unverified_done = 0;
    st.killed_revival = 0;
    st.open_c0_friction = 0;
    st.wip_claimed = 0;
    st.wip_verify_queue = 0;
    st.conflict_count = 0;
}

fn sdlc_find_entity(st: const SdlcState&, id: const u8[:]) -> i64 {
    for i in 0..st.entities.len {
        if sdlc_str(st, st.entities[i].id) == id { return i; }
    }
    return -1;
}

pure fn entity_is_unverified_done(pool: const u8[:], e: const SdlcEntity&) -> bool {
    if span_get(pool, e.kind) != "REQ" || span_get(pool, e.status) != "MERGED" { return false; }
    if !e.verify_ok || e.mutants != 0 { return true; }
    let va = span_get(pool, e.verify_actor);
    if va.len == 0 || va == span_get(pool, e.impl_actor) { return true; }
    let sh = span_get(pool, e.spec_hash);
    if sh.len > 0 && span_get(pool, e.verify_hash) != sh { return true; }
    return false;
}

pure fn entity_is_open_friction(pool: const u8[:], e: const SdlcEntity&) -> bool {
    if span_get(pool, e.kind) != "FRICTION" { return false; }
    let s = span_get(pool, e.status);
    return s != "MERGED" && s != "KILLED" && s != "DROPPED";
}

// Incremental O(delta) state fold for ONE validated event (strict MVReg head preservation!).
fn sdlc_apply_event(st: SdlcState&, ev: const SdlcEvent&) {
    var eh: u8[>..] = [];
    if ev.ev_hash.len == 64 { eh.append(ev.ev_hash[..]); }
    else { sdlc_compute_ev_hash(ev, eh); }
    var dig: u8[32] = [0; 32];
    blake3::hash_into(eh[..], dig);
    let _ = gfork_columns::rg_mmr_append(st.mmr, dig);
    st.mmr_root = gfork_columns::rg_mmr_root(st.mmr);
    st.events_total += 1;

    if ev.deps.len > 0 {
        let ek: const u8[:] = if ev.edge.len > 0 { ev.edge[..] } else { "DEPENDS_ON" };
        let sp_src = span_put(st.pool, ev.id[..]);
        let sp_ek = span_put(st.pool, ek);
        each_split(ev.deps[..], ',') { d_raw =>
            let d = trim(d_raw);
            if d.len > 0 {
                st.edges.push(SdlcEdgeRec { src: sp_src, dst: span_put(st.pool, d), kind: sp_ek });
            }
        };
    }

    let idx = sdlc_find_entity(st, ev.id[..]);
    if idx < 0 {
        let init_st: const u8[:] = if ev.kind[..] == "KILL" {
            if ev.status[..] == "DROPPED" { "DROPPED" } else { "KILLED" }
        } else if ev.status.len > 0 { ev.status[..] }
                                   else { "DRAFT" };
        let sh_s: const u8[:] = if ev.spec_hash.len > 0 { ev.spec_hash[..] }
                                else if ev.kind[..] == "KILL" { "" }
                                else { eh[..16] };
        let ent = SdlcEntity {
            id:          span_put(st.pool, ev.id[..]),
            kind:        span_put(st.pool, ev.kind[..]),
            status:      span_put(st.pool, init_st),
            stage:       span_put(st.pool, ev.stage[..]),
            cone:        span_put(st.pool, ev.cone[..]),
            title:       span_put(st.pool, ev.title[..]),
            summary:     span_put(st.pool, ev.summary[..]),
            deps:        span_put(st.pool, ev.deps[..]),
            spec_hash:   span_put(st.pool, sh_s),
            rev:         ev.rev,
            hlc:         ev.hlc,
            teach:       span_put(st.pool, ev.teach[..]),
            head_hashes: span_put(st.pool, eh[..]),
            n_heads:     1,
        };
        if entity_is_open_friction(st.pool[..], ent) { st.open_c0_friction += 1; }
        if init_st == "CLAIMED" { st.wip_claimed += 1; }
        if init_st == "IMPL_SUBMITTED" { st.wip_verify_queue += 1; }
        if entity_is_unverified_done(st.pool[..], ent) { st.unverified_done += 1; }
        st.entities.push(ent);
        if ev.kind[..] == "CHARTER" {
            let cr = SdlcCharterRev {
                rev:        if ev.rev > 0 { ev.rev } else { 1 },
                ev_hash:    span_put(st.pool, eh[..]),
                actor:      span_put(st.pool, ev.actor[..]),
                hlc:        ev.hlc,
                title:      span_put(st.pool, ev.title[..]),
                summary:    span_put(st.pool, ev.summary[..]),
                weights:    ev.weights,
                max_wip:    ev.max_wip,
                max_vq:     ev.max_vq,
                auto_cont:  ev.auto_cont,
                phase_sync: ev.phase_sync,
            };
            st.charter_revs.push(cr);
            st.active_charter = cr;
        }
        return;
    }

    // O(delta) subtract old contributions before updating entity `idx`.
    let was_unv = entity_is_unverified_done(st.pool[..], st.entities[idx]);
    let was_fric = entity_is_open_friction(st.pool[..], st.entities[idx]);
    let old_st = sdlc_str(st, st.entities[idx].status);
    let was_claimed = old_st == "CLAIMED";
    let was_vq = old_st == "IMPL_SUBMITTED";
    let was_conf = st.entities[idx].n_heads > 1;
    let was_killed = old_st == "KILLED" || old_st == "DROPPED";

    // True multi-head MVReg causal tracking:
    //   - `ev.prev == "*"` explicitly resolves all siblings -> single head `{eh}`.
    //   - Otherwise keep EVERY unseen existing head `h != ev.prev && h != eh`, then add `eh`!
    //   - Non-resolve lifecycle events (`IMPL`/`VERIFY`) never silently clear an existing conflict!
    let cur_heads = sdlc_str(st, st.entities[idx].head_hashes);
    var new_heads:   u8[>..] = [];
    var new_n_heads: i64     = 0;
    if ev.prev[..] == "*" {
        new_heads.append(eh[..]);
        new_n_heads = 1;
        st.entities[idx].sibling_notes = StrSpan {};
    } else if ev.kind[..] == "REQ" || ev.kind[..] == "SPEC" || ev.kind[..] == "CHARTER" {
        each_split(cur_heads, '\n') { h =>
            if h.len > 0 && h != ev.prev[..] && h != eh[..] {
                if new_heads.len > 0 { new_heads.push('\n'); }
                new_heads.append(h);
                new_n_heads += 1;
            }
        };
        if new_heads.len > 0 { new_heads.push('\n'); }
        new_heads.append(eh[..]);
        new_n_heads += 1;
        if new_n_heads > 1 {
            var sn: u8[>..] = [];
            let old_sn = sdlc_str(st, st.entities[idx].sibling_notes);
            if old_sn.len > 0 {
                sn.append(old_sn);
            } else {
                let old_sum = sdlc_str(st, st.entities[idx].summary);
                if old_sum.len > 0 { sn.append(old_sum); }
            }
            if ev.summary.len > 0 {
                if sn.len > 0 { sn.push('\n'); }
                sn.append(ev.summary[..]);
            }
            st.entities[idx].sibling_notes = span_put(st.pool, sn[..]);
        } else {
            st.entities[idx].sibling_notes = StrSpan {};
        }
    } else {
        // Lifecycle event (`IMPL`/`VERIFY`/`KILL`): preserve existing conflict if `was_conf`, else advance head!
        if was_conf {
            new_heads.append(cur_heads);
            new_n_heads = st.entities[idx].n_heads;
        } else {
            new_heads.append(eh[..]);
            new_n_heads = 1;
        }
    }
    st.entities[idx].head_hashes = span_put(st.pool, new_heads[..]);
    st.entities[idx].n_heads = new_n_heads;

    // `53A-DROP-REVIVE`: Blind or spoofed revival of KILLED/DROPPED trips `killed_revival`;
    // ONLY strict reason-gated REQ revivals (`PROPOSED`, or `user`-tier `CONTRACTED`, with >=4-char reason) pass!
    let valid_revival = was_killed && ev.kind[..] == "REQ" &&
                        (ev.status[..] == "PROPOSED" || (ev.status[..] == "CONTRACTED" && ev.tier[..] == "user")) &&
                        starts_with(ev.teach[..], "revive:") && trim(ev.teach[7..]).len >= 4;
    if was_killed && ev.status.len > 0 && ev.status[..] != "KILLED" && ev.status[..] != "DROPPED" &&
       ev.kind[..] != "KILL" && !valid_revival {
        st.killed_revival += 1;
    }

    // Only mutate canonical fields when NOT conflicted (preserves both siblings safely until resolved!).
    if new_n_heads <= 1 {
        if ev.kind[..] == "CHARTER" {
            let cr = SdlcCharterRev {
                rev:        if ev.rev > 0 { ev.rev } else { st.charter_revs.len + 1 },
                ev_hash:    span_put(st.pool, eh[..]),
                actor:      span_put(st.pool, ev.actor[..]),
                hlc:        ev.hlc,
                title:      span_put(st.pool, ev.title[..]),
                summary:    span_put(st.pool, ev.summary[..]),
                weights:    if ev.has_weights { ev.weights } else { st.active_charter.weights },
                max_wip:    ev.max_wip,
                max_vq:     ev.max_vq,
                auto_cont:  ev.auto_cont,
                phase_sync: ev.phase_sync,
            };
            st.charter_revs.push(cr);
            st.active_charter = cr;
        }
        if ev.kind[..] == "IMPL" {
            st.entities[idx].impl_actor = span_put(st.pool, ev.actor[..]);
            if ev.status.len > 0 { st.entities[idx].status = span_put(st.pool, ev.status[..]); }
        } else if ev.kind[..] == "VERIFY" {
            st.entities[idx].verify_actor = span_put(st.pool, ev.actor[..]);
            st.entities[idx].verify_hash = span_put(st.pool, ev.spec_hash[..]);
            st.entities[idx].mutants = ev.mutants;
            if ev.status[..] == "VERIFIED" {
                st.entities[idx].verify_ok = true;
                st.entities[idx].verify_hlc = ev.hlc;
                if ev.verifier_epoch > 0 { st.entities[idx].verify_epoch = ev.verifier_epoch; }
                if ev.compiler_ver.len > 0 { st.entities[idx].verify_cver = span_put(st.pool, ev.compiler_ver[..]); }
                st.entities[idx].verify_stale = false;
                st.entities[idx].stale_cause = StrSpan {};
                st.entities[idx].status = span_put(st.pool, "VERIFIED");
            } else if ev.status[..] == "REJECTED" {
                st.entities[idx].verify_ok = false;
                st.entities[idx].verify_stale = false;
                st.entities[idx].stale_cause = StrSpan {};
                st.entities[idx].rework += 1;
                st.entities[idx].status = span_put(st.pool, "REJECTED");
            }
        } else if ev.kind[..] == "KILL" {
            st.entities[idx].status = span_put(st.pool, if ev.status[..] == "DROPPED" { "DROPPED" } else { "KILLED" });
            if ev.spec_hash.len == 0 { st.entities[idx].spec_hash = StrSpan {}; }
        } else {
            if valid_revival && sdlc_str(st, st.entities[idx].kind) == "KILL" {
                st.entities[idx].kind = span_put(st.pool, "REQ");
            }
            if ev.status.len > 0 { st.entities[idx].status = span_put(st.pool, ev.status[..]); }
            if ev.spec_hash.len > 0 { st.entities[idx].spec_hash = span_put(st.pool, ev.spec_hash[..]); }
        }
        if ev.stage.len > 0 { st.entities[idx].stage = span_put(st.pool, ev.stage[..]); }
        if ev.cone.len > 0 { st.entities[idx].cone = span_put(st.pool, ev.cone[..]); }
        if ev.title.len > 0 { st.entities[idx].title = span_put(st.pool, ev.title[..]); }
        if ev.summary.len > 0 { st.entities[idx].summary = span_put(st.pool, ev.summary[..]); }
        if ev.deps.len > 0 { st.entities[idx].deps = span_put(st.pool, ev.deps[..]); }
        if ev.teach.len > 0 { st.entities[idx].teach = span_put(st.pool, ev.teach[..]); }
    }
    if ev.rev > st.entities[idx].rev { st.entities[idx].rev = ev.rev; }
    if ev.hlc > st.entities[idx].hlc { st.entities[idx].hlc = ev.hlc; }

    // O(delta) add updated contributions.
    let now_unv = entity_is_unverified_done(st.pool[..], st.entities[idx]);
    let now_fric = entity_is_open_friction(st.pool[..], st.entities[idx]);
    let new_st = sdlc_str(st, st.entities[idx].status);
    let now_claimed = new_st == "CLAIMED";
    let now_vq = new_st == "IMPL_SUBMITTED";
    let now_conf = st.entities[idx].n_heads > 1;
    if !was_unv && now_unv { st.unverified_done += 1; }
    else if was_unv && !now_unv { st.unverified_done -= 1; }
    if !was_fric && now_fric { st.open_c0_friction += 1; }
    else if was_fric && !now_fric { st.open_c0_friction -= 1; }
    if !was_claimed && now_claimed { st.wip_claimed += 1; }
    else if was_claimed && !now_claimed { st.wip_claimed -= 1; }
    if !was_vq && now_vq { st.wip_verify_queue += 1; }
    else if was_vq && !now_vq { st.wip_verify_queue -= 1; }
    if !was_conf && now_conf { st.conflict_count += 1; }
    else if was_conf && !now_conf { st.conflict_count -= 1; }
}

// ---- Atomic Inbox Write, O_APPEND Flush & O(N) Dictionary-Deduped Replay ----

var g_sdlc_seq: i64 = 0;

fn sdlc_emit_inbox(root_dir: const u8[:], ev_in: const SdlcEvent&, out_hash: u8[>..]&) -> bool {
    out_hash.clear();
    var ev = SdlcEvent {
        v:           ev_in.v, rev: ev_in.rev,
        hlc:         if ev_in.hlc > 0 { ev_in.hlc } else { sdlc_now_ms() },
        mutants:     ev_in.mutants, verifier_epoch: ev_in.verifier_epoch, weights: ev_in.weights,
        has_weights: ev_in.has_weights || ev_in.kind[..] == "CHARTER",
        max_wip:     ev_in.max_wip, max_vq: ev_in.max_vq,
        auto_cont:   ev_in.auto_cont, phase_sync: ev_in.phase_sync,
    };
    ev.kind.append(ev_in.kind[..]);
    ev.id.append(ev_in.id[..]);
    ev.status.append(ev_in.status[..]);
    ev.stage.append(ev_in.stage[..]);
    ev.cone.append(ev_in.cone[..]);
    ev.actor.append(if ev_in.actor.len > 0 { ev_in.actor[..] } else { "agent" });
    ev.tier.append(if ev_in.tier.len > 0 { ev_in.tier[..] } else { "draft" });
    ev.prev.append(ev_in.prev[..]);
    ev.title.append(ev_in.title[..]);
    ev.summary.append(ev_in.summary[..]);
    ev.deps.append(ev_in.deps[..]);
    ev.edge.append(ev_in.edge[..]);
    ev.spec_hash.append(ev_in.spec_hash[..]);
    ev.compiler_ver.append(ev_in.compiler_ver[..]);
    ev.teach.append(ev_in.teach[..]);
    if !sdlc_event_admitted(ev) { return false; }
    sdlc_compute_ev_hash(ev, ev.ev_hash);
    out_hash.append(ev.ev_hash[..]);

    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var inbox_dir: u8[>..] = [];
    fs::join(inbox_dir, sroot[..], ".gfork/mem/inbox");
    if !fs::make_dirs(inbox_dir[..]) { return false; }

    var act_tok: u8[>..] = [];
    sanitize_fname_tok(ev.actor[..], act_tok);
    g_sdlc_seq += 1;
    var fname: u8[>..] = [];
    fname.append(inbox_dir[..]);
    fname.push('/');
    append_u64_zpad16(fname, ev.hlc);
    format(fname, "_", act_tok[..], "_", pid(), "_", g_sdlc_seq, ".ev.jsonl");
    var line: u8[>..] = [];
    sdlc_serialize_event(ev, line);
    return write_file_atomic(fname[..], line[..]);
}

// Fail-closed, race-free O_APPEND inbox flusher (lock-serialized, ENOENT-tolerant, O(N) dict dedup,
// never re-signs invalid files, invalidates 64B `mmr.tip` on append!).
fn sdlc_flush_inbox(root_dir: const u8[:]) -> i64, bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return 0, false; }
    var inbox_dir: u8[>..] = [];
    fs::join(inbox_dir, sroot[..], ".gfork/mem/inbox");
    if !is_dir(inbox_dir[..]) { return 0, true; }

    var pre_list: u8[>..] = [];
    if !list_dir(inbox_dir[..], pre_list) { return 0, true; }
    var any_ev = false;
    each_split(pre_list[..], '\n') { nm_raw =>
        if !any_ev {
            let nm = trim(nm_raw);
            if ends_with(nm, ".ev.jsonl") && find(nm, ".tmp.") < 0 { any_ev = true; }
        }
    };
    if !any_ev { return 0, true; }

    var ltok:  u8[>..] = [];
    var lwait: i64     = 0;
    let locked = sdlc_dir_lock_acquire(sroot[..], "inbox", 5000, 60000, ltok, lwait);
    if !locked { return 0, false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "inbox", ltok[..]); };

    var listing: u8[>..] = [];
    if !list_dir(inbox_dir[..], listing) { return 0, true; }

    var files = csr::CsrBytes {};
    each_split(listing[..], '\n') { nm_raw =>
        let nm = trim(nm_raw);
        if ends_with(nm, ".ev.jsonl") && find(nm, ".tmp.") < 0 {
            let _ = csr::csr_push(files, nm);
        }
    };
    let nfiles = csr::csr_len(files);
    if nfiles == 0 { return 0, true; }

    var ord: i64[>..] = [];
    for i in 0..nfiles { ord.push(i); }
    sort(ord[..]) { a, b => bytes_lt(csr::csr_get(files, a), csr::csr_get(files, b)) };

    var log_p: u8[>..] = [];
    fs::join(log_p, sroot[..], ".gfork/sdlc.jsonl");
    var cur_log: u8[>..] = [];
    let _ = read_file(log_p[..], cur_log);

    var seen = dictionary<u64, u8> {};
    var pev = SdlcEvent {};
    each_split(cur_log[..], '\n') { ln =>
        if sdlc_parse_event(ln, pev) {
            let hk = claim_ledger_fnv1a64(pev.ev_hash[..]);
            let _ = insert(seen, hk, 1);
        }
    };

    var delta:   u8[>..] = [];
    var flushed: i64     = 0;
    var bad_inbox = false;
    var to_del = csr::CsrBytes {};
    var fbuf: u8[>..] = [];
    var ev = SdlcEvent {};
    for oi in 0..ord.len {
        var fp: u8[>..] = [];
        fs::join(fp, inbox_dir[..], csr::csr_get(files, ord[oi]));
        fbuf.clear();
        if !read_file(fp[..], fbuf) {
            // Concurrent flusher already unlinked this file (`ENOENT`): NOT corrupt!
            if file_exists(fp[..]) { bad_inbox = true; }
            continue;
        }
        var file_ok = true;
        each_split(fbuf[..], '\n') { ln =>
            let tr = trim(ln);
            if tr.len > 0 {
                if !sdlc_parse_event(tr, ev) || !sdlc_event_admitted(ev) {
                    file_ok = false;
                } else {
                    let hk = claim_ledger_fnv1a64(ev.ev_hash[..]);
                    if insert(seen, hk, 1) {
                        sdlc_serialize_event(ev, delta);
                        flushed += 1;
                    }
                }
            }
        };
        if file_ok { let _ = csr::csr_push(to_del, fp[..]); }
        else { bad_inbox = true; }
    }

    if delta.len > 0 {
        var gdir: u8[>..] = [];
        fs::join(gdir, sroot[..], ".gfork");
        let _ = fs::make_dirs(gdir[..]);
        // M1 Dan Luu durability fix: atomic O_APPEND/FILE_APPEND_DATA + fsync + dir-sync BEFORE inbox unlink!
        if !append_file_sync(log_p[..], delta[..]) { return 0, false; }
        var tip_p: u8[>..] = [];
        fs::join(tip_p, sroot[..], ".gfork/local/mmr.tip");
        if file_exists(tip_p[..]) { let _ = delete_file(tip_p[..]); }
    }
    for di in 0..csr::csr_len(to_del) { let _ = delete_file(csr::csr_get(to_del, di)); }
    return flushed, !bad_inbox;
}

fn sdlc_write_mmr_tip(sroot: const u8[:], mmr_root: const u8[32]&, sz: i64, mt: i64, ev_count: i64) {
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot, ".gfork/local");
    let _ = fs::make_dirs(ldir[..]);
    var tip_p: u8[>..] = [];
    fs::join(tip_p, ldir[..], "mmr.tip");
    var hx: u8[>..] = [];
    blake3::to_hex(mmr_root, hx);
    if hx.len < 16 { return; }
    var buf: u8[>..] = [];
    format(buf, "v2\t", hx[..16], "\t", sz, "\t", mt, "\t", ev_count, "\n");
    let _ = write_file_atomic(tip_p[..], buf[..]);
}

fn sdlc_load_state(root_dir: const u8[:], st: SdlcState&, flush_inbox: bool = true) -> bool {
    sdlc_reset_state(st);
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    if flush_inbox {
        let _, ok_f = sdlc_flush_inbox(sroot[..]);
        if !ok_f { return false; }
    }
    var seen = dictionary<u64, u8> {};
    var ok_all = true;
    var ev = SdlcEvent {};
    var log_p: u8[>..] = [];
    fs::join(log_p, sroot[..], ".gfork/sdlc.jsonl");
    var sz1: i64 = 0; var mt1: i64 = 0; var kd1: u8 = 0;
    let has_log1 = stat_raw(log_p[..], sz1, mt1, kd1) && kd1 == 1;
    if has_log1 {
        var raw: u8[>..] = [];
        if !read_file(log_p[..], raw) { return false; }
        each_split(raw[..], '\n') { ln =>
            let tr = trim(ln);
            if tr.len > 0 {
                if !sdlc_parse_event(tr, ev) || !sdlc_event_admitted(ev) {
                    ok_all = false;
                } else {
                    let hk = claim_ledger_fnv1a64(ev.ev_hash[..]);
                    if insert(seen, hk, 1) {
                        sdlc_apply_event(st, ev);
                    }
                }
            }
        };
    }
    if !flush_inbox {
        // Strict 0-write read-only path: replay sorted `.gfork/mem/inbox/*.ev.jsonl` in-memory without touching disk!
        var inbox_dir: u8[>..] = [];
        fs::join(inbox_dir, sroot[..], ".gfork/mem/inbox");
        var listing: u8[>..] = [];
        if is_dir(inbox_dir[..]) && list_dir(inbox_dir[..], listing) {
            var files = csr::CsrBytes {};
            each_split(listing[..], '\n') { nm_raw =>
                let nm = trim(nm_raw);
                if ends_with(nm, ".ev.jsonl") && find(nm, ".tmp.") < 0 {
                    let _ = csr::csr_push(files, nm);
                }
            };
            let nfiles = csr::csr_len(files);
            if nfiles > 0 {
                var ord: i64[>..] = [];
                for i in 0..nfiles { ord.push(i); }
                sort(ord[..]) { a, b => bytes_lt(csr::csr_get(files, a), csr::csr_get(files, b)) };
                var fbuf: u8[>..] = [];
                var fp:   u8[>..] = [];
                for oi in 0..ord.len {
                    fp.clear();
                    fs::join(fp, inbox_dir[..], csr::csr_get(files, ord[oi]));
                    fbuf.clear();
                    if !read_file(fp[..], fbuf) {
                        if file_exists(fp[..]) { ok_all = false; }
                        continue;
                    }
                    each_split(fbuf[..], '\n') { ln =>
                        let tr = trim(ln);
                        if tr.len > 0 {
                            if !sdlc_parse_event(tr, ev) || !sdlc_event_admitted(ev) {
                                ok_all = false;
                            } else {
                                let hk = claim_ledger_fnv1a64(ev.ev_hash[..]);
                                if insert(seen, hk, 1) {
                                    sdlc_apply_event(st, ev);
                                }
                            }
                        }
                    };
                }
            }
        }
    } else if ok_all && has_log1 && st.events_total > 0 {
        // Seqlock check: only write `mmr.tip` if `(sz, mt)` stayed identical and inbox remained empty!
        var sz2:   i64     = 0; var mt2: i64 = 0; var kd2: u8 = 0;
        var tip_p: u8[>..] = [];
        fs::join(tip_p, sroot[..], ".gfork/local/mmr.tip");
        if !file_exists(tip_p[..]) && stat_raw(log_p[..], sz2, mt2, kd2) && kd2 == 1 &&
           sz1 == sz2 && mt1 == mt2 && sdlc_inbox_is_empty(sroot[..]) {
            sdlc_write_mmr_tip(sroot[..], st.mmr_root, sz2, mt2, st.events_total);
        }
    }
    sdlc_propagate_jtms_stale(st);
    return ok_all;
}

// `53C-GRAPH-JTMS-V3`: Hoisted BLAKE3-deduped `.gfork/mem/inbox/` FRICTION emitter shared across
// `sdlc_verify.goose` and `gfork_mem` (replaces duplicate `emit_verif_friction_dedup`).
fn sdlc_emit_friction_dedup(root_dir: const u8[:], axis: const u8[:], kind: const u8[:],
                            target: const u8[:], detail: const u8[:], out_id: u8[>..]&) -> bool {
    out_id.clear();
    var mat: u8[>..] = [];
    format(mat, axis, "|", kind, "|", target, "|", detail);
    let dig = blake3::hash(mat[..]);
    out_id.append("friction:verif:");
    binary::append_hex(out_id, dig[..6]);
    var needle: u8[>..] = [];
    format(needle, "\"id\":\"", out_id[..], "\"");
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var log_p: u8[>..] = [];
    fs::join(log_p, sroot[..], ".gfork/sdlc.jsonl");
    var raw: u8[>..] = [];
    if file_exists(log_p[..]) && read_file(log_p[..], raw) && find_bytes(raw[..], needle[..]) >= 0 {
        return false;
    }
    var inbox_d: u8[>..] = [];
    fs::join(inbox_d, sroot[..], ".gfork/mem/inbox");
    var fl: u8[>..] = [];
    var dup = false;
    if list_dir(inbox_d[..], fl) {
        each_split(fl[..], '\n') { nm_raw =>
            if !dup {
                let nm = trim(nm_raw);
                if ends_with(nm, ".ev.jsonl") {
                    var fp: u8[>..] = []; fs::join(fp, inbox_d[..], nm);
                    var fb: u8[>..] = [];
                    if read_file(fp[..], fb) && find_bytes(fb[..], needle[..]) >= 0 { dup = true; }
                }
            }
        };
    }
    if dup { return false; }
    var ev = SdlcEvent {};
    ev.kind.append("FRICTION");
    ev.id.append(out_id[..]);
    ev.status.append("PROPOSED");
    ev.actor.append("sdlc_verify");
    ev.tier.append("verifier");
    ev.hlc = sdlc_now_ms();
    format(ev.title, "[", axis, "] ", kind, " on ", target);
    let cut = utf8_floor_cut(detail, 240);
    format(ev.summary, kind, " (", axis, ", ", target, "): ", detail[..cut]);
    var eh: u8[>..] = [];
    return sdlc_emit_inbox(root_dir, ev, eh);
}

// ---- Passive Raw Episode Capture (`.gfork/episodes/ep_YYYYMM.jsonl`, O_APPEND, 0 ML, 0.0% tax) ----

fn sdlc_append_episode(root_dir: const u8[:], op: const u8[:], req_id: const u8[:],
                       stage: const u8[:], verdict: const u8[:], steer_tier: i64,
                       teach: const u8[:], charter_rev: i64, mmr_root: const u8[32]&) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ep_dir: u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    if !fs::make_dirs(ep_dir[..]) { return false; }
    let ts = sdlc_now_ms();
    var ym: u8[>..] = [];
    yyyymm_from_ms(ts, ym);
    var ep_p: u8[>..] = [];
    format(ep_p, ep_dir[..], "/ep_", ym[..], ".jsonl");
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(mmr_root, mmr_hx);
    var t_tag: u8[>..] = [];
    var t_why: u8[>..] = [];
    let colon = find_byte(teach, ':');
    if colon > 0 {
        t_tag.append(trim(teach[..colon]));
        t_why.append(trim(teach[colon + 1..]));
    } else if teach.len > 0 {
        t_tag.append("general");
        t_why.append(trim(teach));
    }
    var line: u8[>..] = [];
    format(line, "{\"v\":1,\"ts_ms\":", ts, ",\"op\":");
    json::format_string(line, op);
    line.append(",\"req_id\":"); json::format_string(line, req_id);
    line.append(",\"stage\":"); json::format_string(line, stage);
    line.append(",\"verdict\":"); json::format_string(line, verdict);
    format(line, ",\"steer_tier\":", steer_tier, ",\"charter_rev\":", charter_rev);
    if t_tag.len > 0 {
        line.append(",\"teach_tag\":"); json::format_string(line, t_tag[..]);
        line.append(",\"teach_why\":"); json::format_string(line, t_why[..]);
    }
    line.append(",\"mmr\":"); json::format_string(line, mmr_hx[..16]);
    line.append("}\n");
    return append_file_sync(ep_p[..], line[..]);
}

// `54A-PARALLEL-SWARM-READY`: Append atomic parallel-worker velocity telemetry episode (`op="swarm_land"`).
fn sdlc_append_velocity_episode(root_dir: const u8[:], req_id: const u8[:], worker_id: const u8[:],
                                lane:   const u8[:], verdict: const u8[:], active_k: i64,
                                wall_s: i64, wait_s: i64, rebase_cnt: i64,
                                conflict_files: i64) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ep_dir: u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    if !fs::make_dirs(ep_dir[..]) { return false; }
    let ts = sdlc_now_ms();
    var ym: u8[>..] = [];
    yyyymm_from_ms(ts, ym);
    var ep_p: u8[>..] = [];
    format(ep_p, ep_dir[..], "/ep_", ym[..], ".jsonl");
    var line: u8[>..] = [];
    format(line, "{\"v\":1,\"ts_ms\":", ts, ",\"op\":\"swarm_land\",\"req_id\":");
    json::format_string(line, req_id);
    line.append(",\"worker\":"); json::format_string(line, worker_id);
    line.append(",\"lane\":"); json::format_string(line, lane);
    line.append(",\"verdict\":"); json::format_string(line, verdict);
    format(line, ",\"steer_tier\":0,\"active_k\":", max(1, active_k),
           ",\"wall_s\":", max(0, wall_s), ",\"wait_s\":", max(0, wait_s),
           ",\"rebase_cnt\":", max(0, rebase_cnt), ",\"conflict_files\":", max(0, conflict_files), "}\n");
    return append_file_sync(ep_p[..], line[..]);
}

// `54A-0-META-SIGNAL`: Deduped `verify_round`/`mutate_round` signal episode emitter (`<=1` per `(op, req_id, diff_h16, tier, verdict)`).
// NEVER writes to `.gfork/episodes.roots.jsonl` (preserves canonical 1-PRE/1-POST ticket seals!).
fn sdlc_append_signal_episode(root_dir: const u8[:], op: const u8[:], req_id: const u8[:],
                              verdict:  const u8[:], blame_mask: u32, tier: i64,
                              diff_h16: const u8[:], zstd_bpl: f64, del_ratio: f64,
                              slab_fns: i64, slab_kc: i64, cone: const u8[:]) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot[..], ".gfork/local");
    let _ = fs::make_dirs(ldir[..]);
    var dlog: u8[>..] = [];
    fs::join(dlog, ldir[..], "verify_ep_dedup.log");
    var dkey: u8[>..] = [];
    format(dkey, op, "|", req_id, "|", diff_h16, "|", tier, "|", verdict, "\n");
    let dkey_line = dkey[..dkey.len - 1];
    var prev: u8[>..] = [];
    if read_file(dlog[..], prev) && prev.len > 0 {
        var dup = false;
        each_split(prev[..], '\n') { ln =>
            if !dup && trim(ln) == dkey_line { dup = true; }
        };
        if dup { return false; }
    }
    let safe_bpl: f64 = if is_finite(zstd_bpl) { zstd_bpl } else { -1.0 };
    let safe_dr:  f64 = if is_finite(del_ratio) { clamp(del_ratio, 0.0, 1.0) } else { 0.0 };
    var ep_dir: u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    if !fs::make_dirs(ep_dir[..]) { return false; }
    let ts = sdlc_now_ms();
    var ym: u8[>..] = [];
    yyyymm_from_ms(ts, ym);
    var ep_p: u8[>..] = [];
    format(ep_p, ep_dir[..], "/ep_", ym[..], ".jsonl");
    var line: u8[>..] = [];
    format(line, "{\"v\":1,\"ts_ms\":", ts, ",\"op\":");
    json::format_string(line, op);
    line.append(",\"req_id\":"); json::format_string(line, req_id);
    line.append(",\"verdict\":"); json::format_string(line, verdict);
    format(line, ",\"steer_tier\":0,\"blame_mask\":", blame_mask, ",\"tier\":", tier, ",\"diff_h16\":");
    json::format_string(line, diff_h16);
    line.append(",\"zstd_bpl\":"); json::format_number(line, safe_bpl);
    line.append(",\"del_ratio\":"); json::format_number(line, safe_dr);
    format(line, ",\"slab_fns\":", slab_fns, ",\"slab_kc\":", slab_kc, ",\"cone\":");
    json::format_string(line, cone);
    line.append("}\n");
    if !append_file_sync(ep_p[..], line[..]) { return false; }
    // Cap dedup log at 64 KiB so it never grows unbounded.
    if prev.len > 65536 {
        let cut_off = prev.len - 32768;
        let nl = find_byte(prev[cut_off..], '\n');
        var trimmed: u8[>..] = [];
        if nl >= 0 { trimmed.append(prev[cut_off + nl + 1..]); }
        if trimmed.len > 0 && trimmed[trimmed.len - 1] != '\n' { trimmed.push('\n'); }
        trimmed.append(dkey[..]);
        let _ = write_file_atomic(dlog[..], trimmed[..]);
    } else if prev.len > 0 && prev[prev.len - 1] != '\n' {
        var padded: u8[>..] = [];
        padded.push('\n');
        padded.append(dkey[..]);
        let _ = append_file_sync(dlog[..], padded[..]);
    } else {
        let _ = append_file_sync(dlog[..], dkey[..]);
    }
    return true;
}

// `54A-0-META-SIGNAL` + `54A-PARALLEL-SWARM-READY`: Inbox-safe `<8 KiB` `.gfork/local/locks.cache`
// (includes `VERIFIED` to close pre-merge race window!) for `<2 ms` `PreToolUse` locked-cone checks!
root struct SdlcLocksSnapshot {
    pool:   u8[>..]      = [],
    id:     StrSpan[>..] = [],
    status: StrSpan[>..] = [],
    actor:  StrSpan[>..] = [],
    cone:   StrSpan[>..] = [],
}

fn sdlc_locks_str(ls: const SdlcLocksSnapshot&, sp: StrSpan) -> const u8[:] {
    if sp.len <= 0 || sp.off < 0 || sp.off + sp.len > ls.pool.len { return ""; }
    return ls.pool[sp.off..sp.off + sp.len];
}

fn sdlc_locks_clear(ls: SdlcLocksSnapshot&) {
    ls.pool.clear();
    ls.id.clear();
    ls.status.clear();
    ls.actor.clear();
    ls.cone.clear();
}

fn sdlc_locks_intern(ls: SdlcLocksSnapshot&, s: const u8[:]) -> StrSpan {
    let off = ls.pool.len as! i32;
    ls.pool.append(s);
    return StrSpan { off: off, len: s.len as! i32 };
}

fn sdlc_inbox_is_empty(root_dir: const u8[:]) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var idir: u8[>..] = [];
    fs::join(idir, sroot[..], ".gfork/mem/inbox");
    if !is_dir(idir[..]) { return true; }
    var listing: u8[>..] = [];
    if !list_dir(idir[..], listing) { return false; } // fail-closed!
    var empty = true;
    each_split(listing[..], '\n') { nm_raw =>
        if empty {
            let nm = trim(nm_raw);
            if ends_with(nm, ".ev.jsonl") { empty = false; }
        }
    };
    return empty;
}

fn sdlc_tail_blake3_hex16(log_p: const u8[:], sz: i64, out_hex: u8[>..]&) -> bool {
    out_hex.clear();
    if sz <= 0 {
        out_hex.append("0000000000000000");
        return true;
    }
    let off = max(0, sz - 4096);
    let len = sz - off;
    var tail_buf: u8[>..] = [];
    if read_file(log_p, off, len, tail_buf) != len { return false; }
    let dig = blake3::hash(tail_buf[..]);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    if hx.len < 16 { return false; }
    out_hex.append(hx[..16]);
    return true;
}

pure fn has_cache_delim(s: const u8[:]) -> bool {
    return find_byte(s, '\t') >= 0 || find_byte(s, '\n') >= 0 || find_byte(s, '\r') >= 0;
}

fn sdlc_load_locked_cones_cached(root_dir: const u8[:], out: SdlcLocksSnapshot&, out_hit: bool&) -> bool {
    sdlc_locks_clear(out);
    out_hit = false;
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var log_p: u8[>..] = [];
    fs::join(log_p, sroot[..], ".gfork/sdlc.jsonl");
    let inbox_empty0 = sdlc_inbox_is_empty(sroot[..]);
    var sz: i64 = 0; var mt: i64 = 0; var kd: u8 = 0;
    let has_log0 = stat_raw(log_p[..], sz, mt, kd) && kd == 1;
    if !has_log0 && inbox_empty0 { return true; }

    var cache_p: u8[>..] = [];
    fs::join(cache_p, sroot[..], ".gfork/local/locks.cache");
    var tail_hx: u8[>..] = [];
    if has_log0 && inbox_empty0 && sdlc_tail_blake3_hex16(log_p[..], sz, tail_hx) {
        var cbuf: u8[>..] = [];
        if read_file(cache_p[..], cbuf) && cbuf.len > 0 && cbuf.len < 8192 {
            var expect_hdr: u8[>..] = [];
            format(expect_hdr, "v1\t", sz, "\t", mt, "\t", tail_hx[..]);
            let nl0 = find_byte(cbuf[..], '\n');
            if nl0 > 0 && cbuf[..nl0] == expect_hdr[..] {
                var parse_ok = true;
                var pos = nl0 + 1;
                while pos < cbuf.len {
                    let rel_nl = find_byte(cbuf[pos..], '\n');
                    if rel_nl < 0 { parse_ok = false; break; }
                    let eol = pos + rel_nl;
                    let ln = cbuf[pos..eol];
                    pos = eol + 1;
                    if ln.len == 0 { parse_ok = false; break; }
                    let t1 = find_byte(ln, '\t');
                    if t1 <= 0 || t1 + 1 >= ln.len { parse_ok = false; break; }
                    let t2r = find_byte(ln[t1 + 1..], '\t');
                    if t2r <= 0 { parse_ok = false; break; }
                    let t2 = t1 + 1 + t2r;
                    let st_s = ln[t1 + 1..t2];
                    if st_s != "CLAIMED" && st_s != "IMPL_SUBMITTED" && st_s != "VERIFIED" { parse_ok = false; break; }
                    let t3r = find_byte(ln[t2 + 1..], '\t');
                    if t3r < 0 { parse_ok = false; break; }
                    let t3 = t2 + 1 + t3r;
                    out.id.push(sdlc_locks_intern(out, ln[..t1]));
                    out.status.push(sdlc_locks_intern(out, st_s));
                    out.actor.push(sdlc_locks_intern(out, ln[t2 + 1..t3]));
                    out.cone.push(sdlc_locks_intern(out, ln[t3 + 1..]));
                }
                if parse_ok {
                    out_hit = true;
                    return true;
                }
                sdlc_locks_clear(out);
            }
        }
    }

    // Cache miss or non-empty inbox: seqlock double-check around `sdlc_load_state` (flushes inbox!) so a concurrent
    // writer cannot stamp a newer `V2` header onto older `V1` locks!
    let _, ok_f = sdlc_flush_inbox(sroot[..]);
    var sz1:      i64     = 0; var mt1: i64 = 0; var kd1: u8 = 0;
    var tail_hx1: u8[>..] = [];
    let ok_pre = ok_f && stat_raw(log_p[..], sz1, mt1, kd1) && kd1 == 1 &&
                 sdlc_tail_blake3_hex16(log_p[..], sz1, tail_hx1);
    var st = SdlcState {};
    if !sdlc_load_state(sroot[..], st) { return false; }
    var sz2:      i64     = 0; var mt2: i64 = 0; var kd2: u8 = 0;
    var tail_hx2: u8[>..] = [];
    var can_write = ok_pre && stat_raw(log_p[..], sz2, mt2, kd2) && kd2 == 1 &&
                    sz1 == sz2 && mt1 == mt2 &&
                    sdlc_inbox_is_empty(sroot[..]) && sdlc_tail_blake3_hex16(log_p[..], sz2, tail_hx2) &&
                    tail_hx1[..] == tail_hx2[..];
    var wbuf: u8[>..] = [];
    if can_write { format(wbuf, "v1\t", sz2, "\t", mt2, "\t", tail_hx2[..], "\n"); }
    for e in st.entities {
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if es != "CLAIMED" && es != "IMPL_SUBMITTED" && es != "VERIFIED" { continue; }
        let eid = sdlc_str(st, e.id);
        let eact = sdlc_str(st, e.impl_actor);
        let ec = sdlc_str(st, e.cone);
        out.id.push(sdlc_locks_intern(out, eid));
        out.status.push(sdlc_locks_intern(out, es));
        out.actor.push(sdlc_locks_intern(out, eact));
        out.cone.push(sdlc_locks_intern(out, ec));
        if can_write {
            if eid.len == 0 || has_cache_delim(eid) || has_cache_delim(eact) || has_cache_delim(ec) {
                can_write = false;
            } else {
                format(wbuf, eid, "\t", es, "\t", eact, "\t", ec, "\n");
            }
        }
    }
    if can_write && wbuf.len > 0 && wbuf.len < 8192 {
        var ldir: u8[>..] = [];
        fs::join(ldir, sroot[..], ".gfork/local");
        let _ = fs::make_dirs(ldir[..]);
        let _ = write_file_atomic(cache_p[..], wbuf[..]);
    } else if file_exists(cache_p[..]) {
        let _ = delete_file(cache_p[..]);
    }
    return true;
}

// ---- AGENTS.md User-Prose Hash Sync & Role-Sliced CHARTER Injection (<= 195 tokens) ----

fn sdlc_agents_prose_hash(root_dir: const u8[:], out_hex: u8[>..]&) -> bool {
    out_hex.clear();
    var ap: u8[>..] = [];
    fs::join(ap, root_dir, "AGENTS.md");
    var raw: u8[>..] = [];
    if !read_file(ap[..], raw) || raw.len == 0 { return false; }
    let mark = find(raw[..], "<!-- gfork:agentic:start");
    let prose = if mark >= 0 { trim(raw[..mark]) } else { trim(raw[..]) };
    let dig = blake3::hash(prose);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    if hx.len >= 16 { out_hex.append(hx[..16]); }
    return true;
}

pure fn utf8_floor_cut(s: const u8[:], max_b: i64) -> i64 {
    if s.len <= max_b { return s.len; }
    var n = max_b;
    while n > 0 && (s[n] & 0xC0) == 0x80 { n -= 1; }
    return n;
}

// Emits role-sliced CHARTER strictly bounded to `<= 195` tokens (`<= 780` bytes, UTF-8 safe)!
fn sdlc_format_charter_slice(st: const SdlcState&, role: const u8[:], agents_hx: const u8[:],
                             out: u8[>..]&) -> i64 {
    out.clear();
    let cr = st.active_charter;
    var tmp: u8[>..] = [];
    format(tmp, "CHARTER rev=", cr.rev, " wip=", cr.max_wip, "/", cr.max_vq,
           " w=[", (cr.weights.w_simplicity * 100.0 + 0.5) as! i64, ",",
           (cr.weights.w_perf_enabler * 100.0 + 0.5) as! i64, ",",
           (cr.weights.w_safety * 100.0 + 0.5) as! i64, ",",
           (cr.weights.w_gen_reuse * 100.0 + 0.5) as! i64, ",",
           (cr.weights.w_dx * 100.0 + 0.5) as! i64, "]");
    if agents_hx.len > 0 { format(tmp, " agents=", agents_hx); }
    tmp.push('\n');
    let csum = sdlc_str(st, cr.summary);
    if csum.len > 0 {
        // `53A-STATS`: Raise wake ethos cap 300 -> 400 B (UTF-8 safe, still <= 195 tok total CHARTER).
        let cap = utf8_floor_cut(csum, 400);
        format(tmp, "  ethos: ", csum[..cap], "\n");
    } else {
        tmp.append("  ethos: DX 95/5; synergy/fusion; no bench-tricking; remote_exp=auto-for-metal; 0 kw/0 new stdlib; apply/drop (revivable); run till queue empty.\n");
    }
    if role == "researcher" {
        tmp.append("  role[researcher]: 3-Spectre+Judge (synergy/fusion/supersede/revive, remote_exp=auto-for-metal); NEVER touch locked cones; 4-Tag(Seam:sym@file, Reuse/Del<=8f/600ch, Fail-closed, Hazard); apply/drop Card.\n");
    } else if role == "verifier" {
        tmp.append("  role[verifier]: independent (verifier!=impl), fresh spec_hash/charter_hash, 0 mutants, 0 unwired islands, Layer-0 frozen, emit GEPA blame bits on reject.\n");
    } else {
        tmp.append("  role[implementor]: claim disjoint cone, log FRICTION on real-metal blocks, 3-rd /ponytails+Gen+5-10 mutants (0 survivors), run till queue empty via `gmem wake --role=implementor --next`.\n");
    }
    let max_b: i64 = 780;
    if tmp.len > max_b {
        let cut = utf8_floor_cut(tmp[..], max_b - 4);
        out.append(tmp[..cut]);
        out.append("...\n");
    } else {
        out.append(tmp[..]);
    }
    return (out.len + 3) / 4;
}

// ---- Priority Scoring, Topological Realignment & 7-Step Deterministic Auto-Fold ----

fn sdlc_priority_score(st: const SdlcState&, e: const SdlcEntity&, w: CharterWeights) -> f64 {
    let eid = sdlc_str(st, e.id);
    let estg = sdlc_str(st, e.stage);
    let etit = sdlc_str(st, e.title);
    let esum = sdlc_str(st, e.summary);
    // `54A-SDLC-ANTI-GAMING-GATE`: Lexicographic stage bands (`>=100.0` separation across every stage/sub-wave)
    // guarantee intra-stage bonuses (`<=49.0`) can NEVER prose-stuff a ticket across a stage boundary!
    var sc: f64 = 10.0;
    if starts_with(eid, "52-0") || starts_with(estg, "52-0") { sc += 1900.0; }
    else if starts_with(eid, "52A-0") { sc += 1800.0; }
    else if starts_with(eid, "52A-1") { sc += 1700.0; }
    else if starts_with(eid, "52A-2") { sc += 1600.0; }
    else if starts_with(eid, "52A-3") { sc += 1500.0; }
    else if starts_with(estg, "52A") { sc += 1400.0; }
    else if starts_with(estg, "52B") { sc += 1300.0; }
    else if starts_with(estg, "53A") { sc += 1200.0; }
    else if starts_with(estg, "53B") { sc += 1100.0; }
    else if starts_with(estg, "53C") { sc += 1000.0; }
    else {
        let s54 = if estg.len == 0 || estg == "54" { eid } else { estg };
        if starts_with(s54, "54A") { sc += 600.0; }
        else if starts_with(s54, "54B") { sc += 500.0; }
        else if starts_with(s54, "54C") { sc += 400.0; }
        else if starts_with(s54, "54D") { sc += 300.0; }
        else if starts_with(estg, "54") { sc += 200.0; }
    }

    var intra: f64 = 0.0;
    if find(etit, "Soundness") >= 0 || find(etit, "Fortress") >= 0 || find(esum, "C0") >= 0 {
        intra += (w.w_safety as f64) * 20.0;
    }
    if find(etit, "PAC") >= 0 || find(etit, "Perf") >= 0 || find(esum, "enabler") >= 0 {
        intra += (w.w_perf_enabler as f64) * 18.0;
    }
    if find(etit, "Diet") >= 0 || find(esum, "dedup") >= 0 {
        intra += (w.w_simplicity as f64) * 15.0;
    }
    if find(etit, "DX") >= 0 || find(esum, "DX") >= 0 {
        intra += (w.w_dx as f64) * 12.0;
    }
    // Structural `w_gen_reuse`: unforgeable human-accepted active-REQ fan-out in the DAG
    // (excludes PROPOSED Sybil spam, FRICTION, MERGED, KILLED, DROPPED).
    if eid.len > 0 && is_finite(w.w_gen_reuse) && w.w_gen_reuse > 0.0 {
        var dep_fanout: i64 = 0;
        for oe in st.entities {
            if dep_fanout >= 5 { break; }
            if sdlc_str(st, oe.kind) != "REQ" { continue; }
            let oest = sdlc_str(st, oe.status);
            let is_active = oest == "CONTRACTED" || oest == "CLAIMED" || oest == "IMPL_SUBMITTED" ||
                            oest == "VERIFIED" || oest == "REJECTED";
            if !is_active { continue; }
            if sdlc_str(st, oe.id) == eid { continue; }
            let odeps = sdlc_str(st, oe.deps);
            if odeps.len == 0 { continue; }
            var hit_dep = false;
            each_split(odeps, ',') { d_raw =>
                if !hit_dep && trim(d_raw) == eid { hit_dep = true; }
            };
            if hit_dep { dep_fanout += 1; }
        }
        intra += (dep_fanout as f64) * 4.0 * w.w_gen_reuse;
    }
    if is_finite(intra) {
        sc += clamp(intra, 0.0, 49.0);
    }
    return sc;
}

// ---- `53C-GRAPH-JTMS-V3`: Canonical CSR JTMS-Lite (Transitive Deps, Cycle Rejection, STALE Receipt Propagation & `sdlc_explain`) ----

fn sdlc_build_dep_csr(st: const SdlcState&, g: csr::CsrSlice<u32>&, gs: csr::GraphScratch&) -> bool {
    let n = st.entities.len;
    if n <= 0 {
        csr::slice_clear(g);
        return false;
    }
    var src: u32[>..] = [];
    var dst: u32[>..] = [];
    for i in 0..n {
        let deps = sdlc_str(st, st.entities[i].deps);
        if deps.len == 0 { continue; }
        each_split(deps, ',') { d_raw =>
            let d = trim(d_raw);
            if d.len > 0 {
                let di = sdlc_find_entity(st, d);
                if di >= 0 {
                    src.push(i as! u32);
                    dst.push(di as! u32);
                }
            }
        };
    }
    return csr::csr_build_directed(g, gs, n, src[..], dst[..]);
}

// Automatically marks downstream unmerged `VERIFIED` receipts `STALE` whenever an upstream dependency
// was `KILLED`/`DROPPED` or modified (`hlc > verify_hlc`), or when the active `CHARTER` bumped past `verify_hlc`.
fn sdlc_propagate_jtms_stale(st: SdlcState&) {
    let n = st.entities.len;
    if n <= 0 { return; }
    for i in 0..n {
        st.entities[i].verify_stale = false;
        st.entities[i].stale_cause = StrSpan {};
    }
    var g = csr::CsrSlice<u32> {};
    var rev = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    if !sdlc_build_dep_csr(st, g, gs) { return; }
    csr::csr_transpose(g, rev, gs);
    var stop_merged: u8[>..] = [];
    stop_merged.resize(n, 0);
    for i in 0..n {
        if sdlc_str(st, st.entities[i].status) == "MERGED" { stop_merged[i] = 1; }
    }
    let empty_stop: u8[>..] = [];
    var cone:          u32[>..]  = [];
    var seeds:         u32[1]    = [0];
    var stale_is_kill: bool[>..] = [];
    stale_is_kill.resize(n, false);
    for u in 0..n {
        let ust = sdlc_str(st, st.entities[u].status);
        let u_killed = ust == "KILLED" || ust == "DROPPED";
        let u_hlc = st.entities[u].hlc;
        if !u_killed && u_hlc == 0 { continue; }
        seeds[0] = u as! u32;
        // Closed-milestone firewall (matches `sdlc_entity_deps_satisfied_csr` & `sdlc_find_deadlocked_deps_ex`):
        // already-`MERGED` stages shield downstream `VERIFIED` tickets from historical `KILLED`/`DROPPED` deps.
        csr::csr_bfs_cone(rev, gs, seeds[..], if u_killed { stop_merged[..] } else { empty_stop[..] }, cone);
        for wi_u in cone {
            let w = wi_u as i64;
            if w == u || w < 0 || w >= n { continue; }
            let wst = sdlc_str(st, st.entities[w].status);
            if wst != "VERIFIED" || !st.entities[w].verify_ok { continue; }
            let stale_by_hlc = st.entities[w].verify_hlc > 0 && u_hlc > st.entities[w].verify_hlc;
            if u_killed || stale_by_hlc {
                if !st.entities[w].verify_stale || (u_killed && !stale_is_kill[w]) {
                    st.entities[w].verify_stale = true;
                    st.entities[w].stale_cause = st.entities[u].id;
                    if u_killed { stale_is_kill[w] = true; }
                }
            }
        }
    }
    let ch_hlc = st.active_charter.hlc;
    if ch_hlc > 0 {
        var ch_span = StrSpan {};
        var ch_interned = false;
        for w in 0..n {
            let wst = sdlc_str(st, st.entities[w].status);
            if wst == "VERIFIED" && st.entities[w].verify_ok && !st.entities[w].verify_stale &&
               st.entities[w].verify_hlc > 0 && ch_hlc > st.entities[w].verify_hlc {
                if !ch_interned {
                    ch_span = span_put(st.pool, "CHARTER");
                    ch_interned = true;
                }
                st.entities[w].verify_stale = true;
                st.entities[w].stale_cause = ch_span;
            }
        }
    }
}

// Helper: checks if vertex `u` lies in a directed cycle in `g` (SCC size > 1 or self-loop).
fn sdlc_csr_node_in_cycle(g: const csr::CsrSlice<u32>&, comp_id: const u32[:], comp_sizes: const u32[:], u: i64) -> bool {
    if u < 0 || u >= comp_id.len { return false; }
    let cid = comp_id[u] as i64;
    if cid >= 0 && cid < comp_sizes.len && comp_sizes[cid] > 1 { return true; }
    let lo = g.offs[u];
    let hi = g.offs[u + 1];
    for ei in lo..hi {
        if g.data[ei] == (u as! u32) { return true; }
    }
    return false;
}

// Finds the exact shortest directed cycle `start -> v1 -> ... -> start` in `g` (P0-1: handles both self-loops and multi-node cycles!).
fn sdlc_find_node_cycle(g: const csr::CsrSlice<u32>&, gs: csr::GraphScratch&, start: i64, cyc_out: u32[>..]&) -> bool {
    cyc_out.clear();
    let n = csr::slice_len(g);
    if start < 0 || start >= n { return false; }
    csr::scratch_next_gen(gs, n);
    let gen = gs.gen;
    let nu = n as! u32;
    let su = start as! u32;
    gs.queue.clear();
    let s_lo = g.offs[start];
    let s_hi = g.offs[start + 1];
    for ei in s_lo..s_hi {
        let v = g.data[ei];
        if v == su {
            cyc_out.push(su);
            cyc_out.push(su);
            return true;
        }
        if v < nu && gs.vis[v] != gen {
            gs.vis[v] = gen;
            gs.parent[v] = -1; // direct out-neighbor of `start`
            gs.queue.push(v);
        }
    }
    var qh: i64 = 0;
    while qh < gs.queue.len {
        let u = gs.queue[qh];
        qh += 1;
        let lo = g.offs[u];
        let hi = g.offs[u + 1];
        for ei in lo..hi {
            let w = g.data[ei];
            if w == su {
                var rev: u32[>..] = [];
                var cur: i64      = u;
                while cur >= 0 {
                    rev.push(cur as! u32);
                    cur = gs.parent[cur];
                }
                cyc_out.push(su);
                var ri = rev.len - 1;
                while ri >= 0 {
                    cyc_out.push(rev[ri]);
                    ri -= 1;
                }
                cyc_out.push(su);
                return true;
            }
            if w < nu && gs.vis[w] != gen {
                gs.vis[w] = gen;
                gs.parent[w] = u as! i32;
                gs.queue.push(w);
            }
        }
    }
    return false;
}

// Helper: checks if entity `e_idx`'s `deps` CSV references any unknown/unregistered entity ID (`P1-3` fail-closed).
fn sdlc_first_missing_dep(st: const SdlcState&, deps_csv: const u8[:], missing_out: u8[>..]&) -> bool {
    missing_out.clear();
    if deps_csv.len == 0 { return false; }
    var found_miss = false;
    each_split(deps_csv, ',') { d_raw =>
        if !found_miss {
            let d = trim(d_raw);
            if d.len > 0 && sdlc_find_entity(st, d) < 0 {
                missing_out.append(d);
                found_miss = true;
            }
        }
    };
    return found_miss;
}

fn sdlc_entity_deps_satisfied_csr(st: const SdlcState&, g: const csr::CsrSlice<u32>&,
                                  gs: csr::GraphScratch&, comp_id: const u32[:],
                                  comp_sizes: const u32[:], ent_idx: i64) -> bool {
    if ent_idx < 0 || ent_idx >= st.entities.len { return false; }
    let deps_csv = sdlc_str(st, st.entities[ent_idx].deps);
    if deps_csv.len == 0 { return true; }
    var miss: u8[>..] = [];
    if sdlc_first_missing_dep(st, deps_csv, miss) { return false; }
    if sdlc_csr_node_in_cycle(g, comp_id, comp_sizes, ent_idx) { return false; }
    // Closed-milestone firewall: every direct dep `v` must be `MERGED` and cycle-free (`O(deg)`).
    // Already-`MERGED` stages shield downstream phases from historical `DROPPED` deps of closed stages.
    let lo = g.offs[ent_idx];
    let hi = g.offs[ent_idx + 1];
    for ei in lo..hi {
        let vi = g.data[ei] as i64;
        if vi == ent_idx || vi < 0 || vi >= st.entities.len { return false; }
        if sdlc_str(st, st.entities[vi].status) != "MERGED" { return false; }
        if sdlc_csr_node_in_cycle(g, comp_id, comp_sizes, vi) { return false; }
    }
    return true;
}

// Transitive CSR JTMS dependency check: rejects unmet transitive deps, unknown deps, KILLED/DROPPED blockers, and cycles!
fn sdlc_deps_satisfied(st: const SdlcState&, deps_csv: const u8[:]) -> bool {
    if deps_csv.len == 0 { return true; }
    var seeds: u32[>..] = [];
    var has_missing = false;
    each_split(deps_csv, ',') { d_raw =>
        let d = trim(d_raw);
        if d.len > 0 {
            let di = sdlc_find_entity(st, d);
            if di >= 0 { seeds.push(di as! u32); } else { has_missing = true; }
        }
    };
    if has_missing { return false; }
    if seeds.len == 0 { return true; }
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    if !sdlc_build_dep_csr(st, g, gs) { return true; }
    var cone: u32[>..] = [];
    let empty_stop: u8[>..] = [];
    csr::csr_bfs_cone(g, gs, seeds[..], empty_stop[..], cone);
    var comp_id:    u32[>..] = [];
    var comp_sizes: u32[>..] = [];
    let _ = csr::csr_tarjan_scc(g, gs, comp_id, comp_sizes);
    var miss: u8[>..] = [];
    for vi_u in cone {
        let vi = vi_u as i64;
        if sdlc_str(st, st.entities[vi].status) != "MERGED" { return false; }
        if sdlc_csr_node_in_cycle(g, comp_id[..], comp_sizes[..], vi) { return false; }
        if sdlc_first_missing_dep(st, sdlc_str(st, st.entities[vi].deps), miss) { return false; }
    }
    return true;
}

fn sdlc_entity_deps_satisfied(st: const SdlcState&, ent_idx: i64) -> bool {
    if ent_idx < 0 || ent_idx >= st.entities.len { return false; }
    let deps_csv = sdlc_str(st, st.entities[ent_idx].deps);
    if deps_csv.len == 0 { return true; }
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    if !sdlc_build_dep_csr(st, g, gs) { return false; }
    var comp_id:    u32[>..] = [];
    var comp_sizes: u32[>..] = [];
    let _ = csr::csr_tarjan_scc(g, gs, comp_id, comp_sizes);
    return sdlc_entity_deps_satisfied_csr(st, g, gs, comp_id[..], comp_sizes[..], ent_idx);
}

// Emits a minimal 1-line JTMS justification/blocker chain (`CYCLE` | `KILLED_BLOCKER` | `MISSING_DEP` | `BLOCKED` | `STALE_VERIFY` | `OK`).
fn sdlc_explain(st: const SdlcState&, id: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let idx = sdlc_find_entity(st, id);
    if idx < 0 { return false; }
    let n = st.entities.len;
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    if sdlc_build_dep_csr(st, g, gs) {
        var comp_id:    u32[>..] = [];
        var comp_sizes: u32[>..] = [];
        let _ = csr::csr_tarjan_scc(g, gs, comp_id, comp_sizes);
        var cyc: u32[>..] = [];
        // 1. Direct cycle containing `idx` (P0-1: exact elementary cycle `X -> Y -> X`!).
        if sdlc_csr_node_in_cycle(g, comp_id[..], comp_sizes[..], idx) {
            out.append("CYCLE: ");
            if sdlc_find_node_cycle(g, gs, idx, cyc) && cyc.len > 0 {
                for ci in 0..cyc.len {
                    if ci > 0 { out.append(" -> "); }
                    out.append(sdlc_str(st, st.entities[cyc[ci] as i64].id));
                }
            } else {
                format(out, id, " -> ", id);
            }
            return true;
        }
        // 2. Indirect reachable cycle `idx -> ... -> c0 -> ... -> c0` (P0-2: 1:1 parity with `sdlc_entity_deps_satisfied`!).
        var is_cyc:   u8[>..] = []; is_cyc.resize(n, 0);
        var is_kill:  u8[>..] = []; is_kill.resize(n, 0);
        var is_unmet: u8[>..] = []; is_unmet.resize(n, 0);
        var is_miss:  u8[>..] = []; is_miss.resize(n, 0);
        var mtmp:     u8[>..] = [];
        for i in 0..n {
            if sdlc_first_missing_dep(st, sdlc_str(st, st.entities[i].deps), mtmp) { is_miss[i] = 1; }
            if i == idx { continue; }
            if sdlc_csr_node_in_cycle(g, comp_id[..], comp_sizes[..], i) { is_cyc[i] = 1; }
            let es = sdlc_str(st, st.entities[i].status);
            if es == "KILLED" || es == "DROPPED" { is_kill[i] = 1; }
            if es != "MERGED" { is_unmet[i] = 1; }
        }
        var path: u32[>..] = [];
        if csr::csr_bfs_shortest(g, gs, idx as! u32, is_kill[..], path, false) && path.len > 0 {
            out.append("KILLED_BLOCKER: ");
            for pi in 0..path.len {
                if pi > 0 { out.append(" -> "); }
                out.append(sdlc_str(st, st.entities[path[pi] as i64].id));
            }
            let last = path[path.len - 1] as i64;
            format(out, " [", sdlc_str(st, st.entities[last].status), "]");
            return true;
        }
        if csr::csr_bfs_shortest(g, gs, idx as! u32, is_cyc[..], path, false) && path.len > 0 {
            out.append("CYCLE: ");
            for pi in 0..path.len {
                if pi > 0 { out.append(" -> "); }
                out.append(sdlc_str(st, st.entities[path[pi] as i64].id));
            }
            let entry = path[path.len - 1] as i64;
            if sdlc_find_node_cycle(g, gs, entry, cyc) && cyc.len > 1 {
                for ci in 1..cyc.len {
                    out.append(" -> ");
                    out.append(sdlc_str(st, st.entities[cyc[ci] as i64].id));
                }
            }
            return true;
        }
        if csr::csr_bfs_shortest(g, gs, idx as! u32, is_miss[..], path, true) && path.len > 0 {
            out.append("MISSING_DEP: ");
            for pi in 0..path.len {
                if pi > 0 { out.append(" -> "); }
                out.append(sdlc_str(st, st.entities[path[pi] as i64].id));
            }
            let last = path[path.len - 1] as i64;
            let _ = sdlc_first_missing_dep(st, sdlc_str(st, st.entities[last].deps), mtmp);
            format(out, " -> ", mtmp[..], " [UNKNOWN]");
            return true;
        }
        if csr::csr_bfs_shortest(g, gs, idx as! u32, is_unmet[..], path, false) && path.len > 0 {
            out.append("BLOCKED: ");
            for pi in 0..path.len {
                if pi > 0 { out.append(" -> "); }
                out.append(sdlc_str(st, st.entities[path[pi] as i64].id));
            }
            let last = path[path.len - 1] as i64;
            format(out, " [", sdlc_str(st, st.entities[last].status), "]");
            return true;
        }
    }
    if st.entities[idx].verify_stale {
        format(out, "STALE_VERIFY: ", id, " (upstream ", sdlc_str(st, st.entities[idx].stale_cause), " updated)");
        return true;
    }
    format(out, "OK: ", id, " [", sdlc_str(st, st.entities[idx].status), "] (deps satisfied)");
    return true;
}

// `54A-PARALLEL-SWARM-READY`: Deterministic lane classifier (`cpp` | `gpu` | `goose`).
pure fn sdlc_infer_lane(cone: const u8[:]) -> const u8[:] {
    var has_gpu = false;
    var pos: i64 = 0;
    while pos <= cone.len {
        var end = pos;
        while end < cone.len && cone[end] != ',' { end += 1; }
        let tok = trim(cone[pos..end]);
        pos = end + 1;
        if tok.len == 0 { continue; }
        if find_bytes(tok, "src/") >= 0 || find_bytes(tok, "src\\") >= 0 ||
           find_bytes(tok, "runtime/") >= 0 || find_bytes(tok, "runtime\\") >= 0 ||
           ends_with(tok, ".cpp") || ends_with(tok, ".h") || ends_with(tok, ".hpp") ||
           find_bytes(tok, "CMakeLists.txt") >= 0 {
            return "cpp";
        }
        if find_bytes(tok, "gpu") >= 0 || find_bytes(tok, "cuda_rt") >= 0 ||
           find_bytes(tok, "vk_rt") >= 0 || ends_with(tok, ".wgsl") || ends_with(tok, ".spv") {
            has_gpu = true;
        }
    }
    return if has_gpu { "gpu" } else { "goose" };
}

// Greedy Weighted Disjoint MIS picker (`K >= 1`) with active-cone exclusion, dep-DAG gate,
// stage-band-safe downstream unblock fanout bonus, and optional `<=1` active `cpp`/`gpu` lane cap.
fn sdlc_pick_disjoint_top_k(st: const SdlcState&, k: i64, lane_filter: const u8[:],
                            respect_lane_caps: bool, out_idxs: i64[>..]&) {
    out_idxs.clear();
    if k <= 0 || st.entities.len == 0 { return; }
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    let has_g = sdlc_build_dep_csr(st, g, gs);
    var comp_id:    u32[>..] = [];
    var comp_sizes: u32[>..] = [];
    if has_g { let _ = csr::csr_tarjan_scc(g, gs, comp_id, comp_sizes); }

    // Count active tickets per lane + active cone indices + active human-accepted REQ downstream fanout
    // (excludes PROPOSED/DRAFT spam to preserve `54A-SDLC-ANTI-GAMING-GATE` stage-band firewall!).
    var active_idxs: i64[>..] = [];
    var act_cpp:     i64      = 0;
    var act_gpu:     i64      = 0;
    var unblock_deg: i64[>..] = [];
    unblock_deg.resize(st.entities.len, 0);
    for i in 0..st.entities.len {
        let e = st.entities[i];
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if es == "CLAIMED" || es == "IMPL_SUBMITTED" || es == "VERIFIED" {
            active_idxs.push(i);
            let ln = sdlc_infer_lane(sdlc_str(st, e.cone));
            if ln == "cpp" { act_cpp += 1; }
            else if ln == "gpu" { act_gpu += 1; }
        }
        if es == "CONTRACTED" || es == "CLAIMED" || es == "IMPL_SUBMITTED" ||
           es == "VERIFIED" || es == "REJECTED" {
            each_split(sdlc_str(st, e.deps), ',') { dr =>
                let d = trim(dr);
                if d.len > 0 {
                    let di = sdlc_find_entity(st, d);
                    if di >= 0 && di < unblock_deg.len { unblock_deg[di] += 1; }
                }
            };
        }
    }

    var cands:  i64[>..] = [];
    var bands:  i64[>..] = [];
    var scores: f64[>..] = [];
    bands.resize(st.entities.len, -1000000);
    scores.resize(st.entities.len, -1.0e9);
    for i in 0..st.entities.len {
        let e = st.entities[i];
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if es != "CONTRACTED" && es != "REJECTED" { continue; }
        if e.n_heads > 1 { continue; }
        if has_g && !sdlc_entity_deps_satisfied_csr(st, g, gs, comp_id[..], comp_sizes[..], i) { continue; }
        let ec = sdlc_str(st, e.cone);
        let elane = sdlc_infer_lane(ec);
        if lane_filter.len > 0 && lane_filter != "any" && elane != lane_filter { continue; }
        var collides = false;
        if ec.len > 0 {
            for ai in active_idxs {
                if sdlc_cones_overlap(ec, sdlc_str(st, st.entities[ai].cone)) {
                    collides = true;
                    break;
                }
            }
        }
        if collides { continue; }
        let base_sc = sdlc_priority_score(st, e, st.active_charter.weights);
        // Lexicographic stage band (`floor(base / 100)`) guarantees unblock bonus can NEVER cross stage bands!
        bands[i] = (base_sc / 100.0) as! i64;
        scores[i] = base_sc + min(unblock_deg[i], 10) * 0.5;
        cands.push(i);
    }
    if cands.len > 1 {
        sort(cands[..]) { a, b =>
            if bands[a] != bands[b] { bands[a] > bands[b] }
            else if scores[a] != scores[b] { scores[a] > scores[b] }
            else { bytes_lt(sdlc_str(st, st.entities[a].id), sdlc_str(st, st.entities[b].id)) }
        };
    }

    var pick_cpp = act_cpp;
    var pick_gpu = act_gpu;
    for ci in cands {
        if out_idxs.len >= k { break; }
        let ec = sdlc_str(st, st.entities[ci].cone);
        let elane = sdlc_infer_lane(ec);
        if respect_lane_caps {
            if elane == "cpp" && pick_cpp >= 1 { continue; }
            if elane == "gpu" && pick_gpu >= 1 { continue; }
        }
        var ov = false;
        if ec.len > 0 {
            for pi in out_idxs {
                if sdlc_cones_overlap(ec, sdlc_str(st, st.entities[pi].cone)) { ov = true; break; }
            }
        }
        if ov { continue; }
        out_idxs.push(ci);
        if elane == "cpp" { pick_cpp += 1; }
        else if elane == "gpu" { pick_gpu += 1; }
    }
}

fn sdlc_pick_next_contracted(st: const SdlcState&) -> i64 {
    var picks: i64[>..] = [];
    sdlc_pick_disjoint_top_k(st, 1, "", false, picks);
    return if picks.len > 0 { picks[0] } else { -1 };
}

// ---- Strict RFC 3629 UTF-8 + Mojibake + LF Validator & Plan Render/Check ----

fn utf8_lf_clean(raw: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var i: i64 = 0;
    while i < raw.len {
        let b = raw[i];
        if b == 0 { err_out.append("NUL byte detected"); return false; }
        if b == '\r' { err_out.append("CRLF detected"); return false; }
        if b < 0x80 { i += 1; continue; }
        if b >= 0xC2 && b <= 0xDF {
            if i + 1 >= raw.len || (raw[i + 1] & 0xC0) != 0x80 {
                err_out.append("invalid 2-byte UTF-8"); return false;
            }
            // CP1251 mojibake (`вЂ` = D0 B2 D0 82, `вњ` = D0 B2 D1 9A)
            if i + 3 < raw.len && b == 0xD0 && raw[i + 1] == 0xB2 &&
               ((raw[i + 2] == 0xD0 && raw[i + 3] == 0x82) || (raw[i + 2] == 0xD1 && raw[i + 3] == 0x9A)) {
                err_out.append("CP1251 mojibake detected"); return false;
            }
            // Win1252 mojibake (`â€` = C3 A2 E2 82 AC)
            if i + 4 < raw.len && b == 0xC3 && raw[i + 1] == 0xA2 &&
               raw[i + 2] == 0xE2 && raw[i + 3] == 0x82 && raw[i + 4] == 0xAC {
                err_out.append("Win1252 mojibake detected"); return false;
            }
            i += 2;
        } else if b >= 0xE0 && b <= 0xEF {
            if i + 2 >= raw.len || (raw[i + 1] & 0xC0) != 0x80 || (raw[i + 2] & 0xC0) != 0x80 {
                err_out.append("invalid 3-byte UTF-8"); return false;
            }
            let b1 = raw[i + 1];
            let b2 = raw[i + 2];
            if b == 0xE0 && b1 < 0xA0 { err_out.append("overlong 3-byte UTF-8"); return false; }
            if b == 0xED && b1 >= 0xA0 { err_out.append("UTF-16 surrogate in UTF-8"); return false; }
            if b == 0xEF && b1 == 0xBF && b2 == 0xBD { err_out.append("U+FFFD replacement char detected"); return false; }
            i += 3;
        } else if b >= 0xF0 && b <= 0xF4 {
            if i + 3 >= raw.len || (raw[i + 1] & 0xC0) != 0x80 ||
               (raw[i + 2] & 0xC0) != 0x80 || (raw[i + 3] & 0xC0) != 0x80 {
                err_out.append("invalid 4-byte UTF-8"); return false;
            }
            let b1 = raw[i + 1];
            if b == 0xF0 && b1 < 0x90 { err_out.append("overlong 4-byte UTF-8"); return false; }
            if b == 0xF4 && b1 > 0x8F { err_out.append("codepoint > U+10FFFF"); return false; }
            i += 4;
        } else {
            err_out.append("invalid UTF-8 lead byte"); return false;
        }
    }
    return true;
}

fn sdlc_plan_render_str(st: const SdlcState&, out: u8[>..]&) {
    out.clear();
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(st.mmr_root, mmr_hx);
    format(out, "# Gfork SDLC Plan View (Generated UTF-8 LF)\n\n",
           "> **Ledger**: `.gfork/sdlc.jsonl` · **Events**: `", st.events_total,
           "` · **MMR**: `", mmr_hx[..16], "` · **Charter Rev**: `", st.active_charter.rev,
           "` · **TOC WIP**: `", st.wip_claimed, "/", st.active_charter.max_wip,
           "` · **Verify Queue**: `", st.wip_verify_queue, "/", st.active_charter.max_vq,
           "` · **Conflicts**: `", st.conflict_count, "`\n\n");
    out.append("| ID | Stage | Status | Cone | Deps | Title |\n");
    out.append("| :--- | :---: | :---: | :--- | :--- | :--- |\n");

    var req_idx: i64[>..] = [];
    var ent_sc:  f64[>..] = [];
    ent_sc.resize(st.entities.len, 0.0);
    for i in 0..st.entities.len {
        if sdlc_str(st, st.entities[i].kind) == "REQ" {
            req_idx.push(i);
            ent_sc[i] = sdlc_priority_score(st, st.entities[i], st.active_charter.weights);
        }
    }
    sort(req_idx[..]) { a, b =>
        let sa = ent_sc[a];
        let sb = ent_sc[b];
        if sa != sb { sa > sb } else { bytes_lt(sdlc_str(st, st.entities[a].id), sdlc_str(st, st.entities[b].id)) }
    };
    for ri in req_idx {
        let e = st.entities[ri];
        format(out, "| `", sdlc_str(st, e.id), "` | `", sdlc_str(st, e.stage), "` | `",
               sdlc_str(st, e.status), "` | `", sdlc_str(st, e.cone), "` | `",
               sdlc_str(st, e.deps), "` | ", sdlc_str(st, e.title), " |\n");
    }
    out.append("\n## Active Tombstones (`KILL`)\n");
    for e in st.entities {
        let ek = sdlc_str(st, e.kind);
        let es = sdlc_str(st, e.status);
        if ek == "KILL" || es == "KILLED" || es == "DROPPED" {
            let tch = sdlc_str(st, e.teach);
            format(out, "- `", sdlc_str(st, e.id), "`: ", sdlc_str(st, e.title));
            if tch.len > 0 { format(out, " [teach: ", tch, "]"); }
            out.push('\n');
        }
    }
    format(out, "\n<!-- gfork:sdlc:mmr=", mmr_hx[..16], " events=", st.events_total, " -->\n");
}

fn sdlc_plan_render(root_dir: const u8[:], st: const SdlcState&, out_file: const u8[:]) -> bool {
    var rendered: u8[>..] = [];
    sdlc_plan_render_str(st, rendered);
    var dst: u8[>..] = [];
    if out_file.len > 0 {
        dst.append(out_file);
    } else {
        var sroot: u8[>..] = [];
        if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
        fs::join(dst, sroot[..], ".gfork/local/sdlc_plan_view.md");
        var ldir: u8[>..] = [];
        fs::join(ldir, sroot[..], ".gfork/local");
        let _ = fs::make_dirs(ldir[..]);
    }
    return write_file_atomic(dst[..], rendered[..]);
}

// ---- `54A-PARALLEL-SWARM-READY`: Non-Mangling Fenced Doc & PR #1 Guardrails ----

// Fail-closed fenced sentinel replacer: requires EXACTLY 1 `start_marker` and 1 `end_marker` with
// `end > start`, preserves all bytes outside sentinels verbatim, and validates `utf8_lf_clean`.
fn sdlc_replace_fenced_block(raw: const u8[:], start_marker: const u8[:], end_marker: const u8[:],
                             body: const u8[:], out: u8[>..]&, err_out: u8[>..]&) -> bool {
    out.clear(); err_out.clear();
    if start_marker.len == 0 || end_marker.len == 0 {
        err_out.append("empty sentinel marker"); return false;
    }
    let s1 = find_bytes(raw, start_marker);
    if s1 < 0 { err_out.append("missing start sentinel"); return false; }
    let s_after = s1 + start_marker.len;
    if find_bytes(raw[s_after..], start_marker) >= 0 {
        err_out.append("duplicate start sentinel"); return false;
    }
    let e1 = find_bytes(raw, end_marker);
    if e1 < 0 { err_out.append("missing end sentinel"); return false; }
    if e1 < s_after { err_out.append("end sentinel before start sentinel"); return false; }
    if find_bytes(raw[e1 + end_marker.len..], end_marker) >= 0 {
        err_out.append("duplicate end sentinel"); return false;
    }
    out.append(raw[..s_after]);
    if body.len == 0 || body[0] != '\n' { out.push('\n'); }
    out.append(body);
    if body.len == 0 || body[body.len - 1] != '\n' { out.push('\n'); }
    out.append(raw[e1..]);
    return utf8_lf_clean(out[..], err_out);
}

// Fail-closed PR #1 body validator (`64 <= len <= 25000`, strict RFC 3629 UTF-8 LF, 0 mojibake).
fn sdlc_validate_pr_body(body: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    if body.len < 64 { err_out.append("PR body too short (<64 B)"); return false; }
    if body.len > 25000 { err_out.append("PR body exceeds 25000 B cap"); return false; }
    return utf8_lf_clean(body, err_out);
}

// Deterministically updates fenced live-status blocks in `README.md` and `docs/design/future_plan_phases52_plus.md`.
// Preserves 100% of surrounding prose byte-for-byte. If `strict=false`, skips missing doc files (for minimal test repos),
// but ALWAYS fails closed on partial/duplicate markers or UTF-8/CRLF violations!
fn sdlc_sync_live_docs(root_dir: const u8[:], st: const SdlcState&, head_sha: const u8[:],
                       strict: bool, out_changed: i64&, err_out: u8[>..]&) -> bool {
    out_changed = 0; err_out.clear();
    let cnt = sdlc_count_entities(st);
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(st.mmr_root, mmr_hx);
    let mmr12: const u8[:] = if mmr_hx.len >= 12 { mmr_hx[..12] } else { mmr_hx[..] };
    let sha_s: const u8[:] = if head_sha.len > 0 { head_sha } else { "local" };

    var active_csv: u8[>..] = [];
    var n_act:      i64     = 0;
    for e in st.entities {
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if es == "CLAIMED" || es == "IMPL_SUBMITTED" || es == "VERIFIED" {
            if n_act > 0 { active_csv.append(", "); }
            format(active_csv, "`", sdlc_str(st, e.id), "` (", es, ")");
            n_act += 1;
        }
    }
    if n_act == 0 { active_csv.append("none"); }

    var snap_body: u8[>..] = [];
    format(snap_body, "> **Live SDLC Telemetry** *(auto-synced by `gmem sdlc land` / `plan render --docs`)*: ",
           "`HEAD ", sha_s, "` · **`", cnt.done, " DONE`** · **`", cnt.in_prog, " IN_PROG`** · **`",
           cnt.planned, " PLANNED`** · **WIP `", st.wip_claimed, "/", st.active_charter.max_wip,
           "`** · **MMR `", mmr12, "`** · **Active**: ", active_csv[..]);

    let targets: (const u8[:])[2] = ["README.md", "docs/design/future_plan_phases52_plus.md"];
    let starts:  (const u8[:])[2] = ["<!-- gfork:live-snapshot:start -->", "<!-- gfork:plan-status:start -->"];
    let ends:    (const u8[:])[2] = ["<!-- gfork:live-snapshot:end -->", "<!-- gfork:plan-status:end -->"];
    // Two-phase validate-then-write: validate ALL target files BEFORE mutating disk (zero partial writes!).
    var p0: u8[>..] = []; var p1: u8[>..] = [];
    var u0: u8[>..] = []; var u1: u8[>..] = [];
    var ch0 = false; var ch1 = false;
    var fp: u8[>..] = []; var raw: u8[>..] = []; var upd: u8[>..] = []; var ferr: u8[>..] = [];
    for ti in 0..2 {
        fp.clear(); fs::join(fp, root_dir, targets[ti]);
        if !file_exists(fp[..]) {
            if strict { format(err_out, "missing doc file: ", targets[ti]); return false; }
            continue;
        }
        raw.clear();
        if !read_file(fp[..], raw) { format(err_out, "cannot read ", targets[ti]); return false; }
        let has_s = find_bytes(raw[..], starts[ti]) >= 0;
        let has_e = find_bytes(raw[..], ends[ti]) >= 0;
        if !has_s && !has_e {
            if strict { format(err_out, targets[ti], ": missing fenced sentinels"); return false; }
            continue;
        }
        if !sdlc_replace_fenced_block(raw[..], starts[ti], ends[ti], snap_body[..], upd, ferr) {
            format(err_out, targets[ti], ": ", ferr[..]);
            return false;
        }
        if upd[..] != raw[..] {
            if ti == 0 { p0.append(fp[..]); u0.append(upd[..]); ch0 = true; }
            else { p1.append(fp[..]); u1.append(upd[..]); ch1 = true; }
        }
    }
    if ch0 {
        if !write_file_atomic(p0[..], u0[..]) { format(err_out, "failed to write ", targets[0]); return false; }
        out_changed += 1;
    }
    if ch1 {
        if !write_file_atomic(p1[..], u1[..]) { format(err_out, "failed to write ", targets[1]); return false; }
        out_changed += 1;
    }
    return true;
}

// ---- `54A-PARALLEL-SWARM-READY`: Zero-Poll 64B `mmr.tip` Research/Peer Delta Bus ----
// Fast path (`0` tok, 64B read + `(sz, mt)` seqlock verify): returns `false` when `prev_mmr` matches `mmr.tip` & inbox empty.
// Slow path (`<=220 B` / `<=55` tok): surfaces newly folded research (`REQ`/`KILL`/`LESSON`/`CHARTER`) & peer `MERGED`/`FRICTION`
// from BOTH `.gfork/sdlc.jsonl` tail AND pending `.gfork/mem/inbox/*.ev.jsonl`, resolving `active_cone` automatically!
fn sdlc_format_mmr_delta(root_dir: const u8[:], prev_mmr: const u8[:], active_ticket: const u8[:],
                         active_cone: const u8[:], out_msg: u8[>..]&, out_new_mmr: u8[>..]&) -> bool {
    out_msg.clear(); out_new_mmr.clear();
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    let inbox_empty = sdlc_inbox_is_empty(sroot[..]);
    var log_p: u8[>..] = [];
    fs::join(log_p, sroot[..], ".gfork/sdlc.jsonl");
    var sz0: i64 = 0; var mt0: i64 = 0; var kd0: u8 = 0;
    let has_log0 = stat_raw(log_p[..], sz0, mt0, kd0) && kd0 == 1;
    var tip_p: u8[>..] = [];
    fs::join(tip_p, sroot[..], ".gfork/local/mmr.tip");
    if inbox_empty && has_log0 && prev_mmr.len == 16 {
        var tbuf: u8[>..] = [];
        if read_file(tip_p[..], tbuf) && tbuf.len >= 20 {
            var expect_pre: u8[>..] = [];
            format(expect_pre, "v2\t", prev_mmr, "\t", sz0, "\t", mt0, "\t");
            if starts_with(tbuf[..], expect_pre[..]) {
                out_new_mmr.append(prev_mmr);
                return false;
            }
        }
    }

    var st = SdlcState {};
    if !sdlc_load_state(sroot[..], st, false) { return false; }
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(st.mmr_root, mmr_hx);
    if mmr_hx.len < 16 { return false; }
    out_new_mmr.append(mmr_hx[..16]);
    var sz1: i64 = 0; var mt1: i64 = 0; var kd1: u8 = 0;
    if inbox_empty && has_log0 && st.events_total > 0 &&
       stat_raw(log_p[..], sz1, mt1, kd1) && kd1 == 1 && sz0 == sz1 && mt0 == mt1 &&
       sdlc_inbox_is_empty(sroot[..]) {
        sdlc_write_mmr_tip(sroot[..], st.mmr_root, sz1, mt1, st.events_total);
    }
    if prev_mmr.len == 0 || prev_mmr == out_new_mmr[..] { return false; }

    var eff_cone: u8[>..] = [];
    if active_cone.len > 0 {
        eff_cone.append(active_cone);
    } else if active_ticket.len > 0 {
        let ti = sdlc_find_entity(st, active_ticket);
        if ti >= 0 { eff_cone.append(sdlc_str(st, st.entities[ti].cone)); }
    }

    // Collect notable events from pending inbox FIRST (newest unflushed researcher adds!) then ledger tail.
    var items:   u8[>..] = [];
    var n_items: i64     = 0;
    var overlap_hit = false;
    var ev = SdlcEvent {};
    fn consider_delta_line(ln: const u8[:], active_ticket: const u8[:], eff_cone: const u8[:],
                           ev: SdlcEvent&, items: u8[>..]&, n_items: i64&, overlap_hit: bool&) {
        if n_items >= 4 || !sdlc_parse_event(ln, ev) { return; }
        if active_ticket.len > 0 && ev.id[..] == active_ticket { return; }
        let ek = ev.kind[..];
        let es = ev.status[..];
        let notable = ek == "CHARTER" || ek == "KILL" || ek == "LESSON" || ek == "FRICTION" ||
                      (ek == "REQ" && (es == "PROPOSED" || es == "CONTRACTED" || es == "MERGED" ||
                                       es == "DROPPED" || es == "KILLED"));
        if !notable { return; }
        if eff_cone.len > 0 && ev.cone.len > 0 && sdlc_cones_overlap(eff_cone, ev.cone[..]) {
            overlap_hit = true;
        }
        if n_items > 0 { items.append("; "); }
        format(items, ek, ":", es, " ", ev.id[..]);
        n_items += 1;
    }

    if !inbox_empty {
        var idir: u8[>..] = [];
        fs::join(idir, sroot[..], ".gfork/mem/inbox");
        var ilist: u8[>..] = [];
        if is_dir(idir[..]) && list_dir(idir[..], ilist) {
            var ifiles = csr::CsrBytes {};
            each_split(ilist[..], '\n') { nm_r =>
                let nm = trim(nm_r);
                if ends_with(nm, ".ev.jsonl") && find(nm, ".tmp.") < 0 { let _ = csr::csr_push(ifiles, nm); }
            };
            var fp: u8[>..] = []; var fbuf: u8[>..] = [];
            var fi = csr::csr_len(ifiles) - 1;
            while fi >= 0 && n_items < 4 {
                fp.clear(); fs::join(fp, idir[..], csr::csr_get(ifiles, fi));
                fbuf.clear();
                if read_file(fp[..], fbuf) {
                    each_split(fbuf[..], '\n') { ln_r =>
                        let tr = trim(ln_r);
                        if tr.len >= 2 && tr[0] == '{' {
                            consider_delta_line(tr, active_ticket, eff_cone[..], ev, items, n_items, overlap_hit);
                        }
                    };
                }
                fi -= 1;
            }
        }
    }
    if n_items < 4 && has_log0 && sz0 > 0 {
        let off = max(0, sz0 - 32768);
        var tail: u8[>..] = [];
        if read_file(log_p[..], off, sz0 - off, tail) > 0 {
            var lines = csr::CsrBytes {};
            each_split(tail[..], '\n') { ln_r =>
                let tr = trim(ln_r);
                if tr.len >= 2 && tr[0] == '{' { let _ = csr::csr_push(lines, tr); }
            };
            let nln = csr::csr_len(lines);
            let start_i = max(0, nln - 8);
            var li = nln - 1;
            while li >= start_i && n_items < 4 {
                consider_delta_line(csr::csr_get(lines, li), active_ticket, eff_cone[..], ev, items, n_items, overlap_hit);
                li -= 1;
            }
        }
    }
    if n_items == 0 {
        format(out_msg, "[gmem delta mmr=", out_new_mmr[..8], "] ledger updated (rev=", st.active_charter.rev, ", ev=", st.events_total, ")");
        return true;
    }
    let cut = utf8_floor_cut(items[..], 145);
    format(out_msg, "[gmem delta mmr=", out_new_mmr[..8],
           if overlap_hit { " OVERLAP!" } else { "" }, "] ", items[..cut]);
    return true;
}

// ---- `54A-AUTO-SYNERGY-RADAR`: Layer-A Automatic 98/2 Synergy, Revival & `DEADLOCK_DEP` Radar ----
// Zero ML, zero C++, zero new stdlib, zero `.gfork/sdlc.jsonl` schema breaks!

const SDLC_PRIM_NAMES: (const u8[:])[24] = [
    "zstd", "pac", "csr", "tarjan", "linearize", "trace_ir",
    "endive", "imdp", "choicetape", "policybdd", "gftbl", "egraph",
    "gpu_bfs", "io_ring", "avx2", "blake3", "z3", "tla",
    "vopr", "memstore", "unslop", "overlay", "bce", "tcc",
];

const SDLC_BLOOM_STOPWORDS: (const u8[:])[14] = [
    "goose", "stdlib", "packages", "tools", "gfork", "phase", "verify",
    "design", "research", "using", "check", "tests", "stage", "ticket",
];

pure fn sdlc_ascii_lo(c: u8) -> u8 {
    return if c >= 'A' && c <= 'Z' { c + 32 } else { c };
}

pure fn sdlc_is_word_ch(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

pure fn sdlc_is_stopword(tok_lo: const u8[:]) -> bool {
    for sw in SDLC_BLOOM_STOPWORDS {
        if tok_lo == sw { return true; }
    }
    return false;
}

// Case-insensitive word-boundary ASCII match (avoids `"pac"` matching `"space"` or `"bce"` matching `"abce"`).
pure fn sdlc_contains_word_ci(hay: const u8[:], needle_lo: const u8[:]) -> bool {
    if needle_lo.len == 0 || hay.len < needle_lo.len { return false; }
    let lim = hay.len - needle_lo.len;
    for i in 0..(lim + 1) {
        if i > 0 && sdlc_is_word_ch(hay[i - 1]) { continue; }
        let end_i = i + needle_lo.len;
        if end_i < hay.len && sdlc_is_word_ch(hay[end_i]) { continue; }
        var ok = true;
        for j in 0..needle_lo.len {
            if sdlc_ascii_lo(hay[i + j]) != needle_lo[j] { ok = false; break; }
        }
        if ok { return true; }
    }
    return false;
}

pure fn sdlc_prim_mask(cone: const u8[:], title: const u8[:], summary: const u8[:]) -> u64 {
    var m: u64 = 0;
    for bi in 0..24 {
        let p = SDLC_PRIM_NAMES[bi];
        if sdlc_contains_word_ci(cone, p) || sdlc_contains_word_ci(title, p) || sdlc_contains_word_ci(summary, p) {
            m |= (1 as u64) << (bi as! u64);
        }
    }
    return m;
}

fn sdlc_bloom_add_tokens(bf: SymbolSpillBloom&, text: const u8[:]) {
    var i:   i64     = 0;
    var tok: u8[>..] = [];
    while i < text.len {
        while i < text.len && !sdlc_is_word_ch(text[i]) { i += 1; }
        let s = i;
        while i < text.len && sdlc_is_word_ch(text[i]) { i += 1; }
        let n = i - s;
        if n >= 5 && n <= 48 {
            tok.clear();
            for k in s..i { tok.push(sdlc_ascii_lo(text[k])); }
            if !sdlc_is_stopword(tok[..]) { spill_bloom_insert(bf, tok[..]); }
        }
    }
}

// Deduplicated bloom token overlap (filters repo stopwords & counts each matching token at most once!).
fn sdlc_bloom_overlap(bf: const SymbolSpillBloom&, text: const u8[:]) -> i64 {
    if bf.inserted == 0 || bf.saturated { return 0; }
    var hits:   i64     = 0;
    var seen_h: u64[8]  = [0; 8];
    var i:      i64     = 0;
    var tok:    u8[>..] = [];
    while i < text.len && hits < 8 {
        while i < text.len && !sdlc_is_word_ch(text[i]) { i += 1; }
        let s = i;
        while i < text.len && sdlc_is_word_ch(text[i]) { i += 1; }
        let n = i - s;
        if n >= 5 && n <= 48 {
            tok.clear();
            for k in s..i { tok.push(sdlc_ascii_lo(text[k])); }
            if !sdlc_is_stopword(tok[..]) && spill_bloom_may_contain(bf, tok[..]) {
                let h = fnv1a_64(tok[..]);
                var dup = false;
                for si in 0..hits { if seen_h[si] == h { dup = true; break; } }
                if !dup {
                    seen_h[hits] = h;
                    hits += 1;
                }
            }
        }
    }
    return hits;
}

// Target kind for exact 1-hop import scoping: 1=stdlib, 2=package, 3=local_dir.
fn sdlc_cone_target_spec(tok_norm: const u8[:], pkg_out: u8[>..]&, mod_out: u8[>..]&, dir_out: u8[>..]&) -> i64 {
    pkg_out.clear(); mod_out.clear(); dir_out.clear();
    if tok_norm.len == 0 { return 0; }
    var body = tok_norm;
    let is_goose = ends_with(body, ".goose");
    if is_goose { body = body[..body.len - 6]; }
    if starts_with(body, "stdlib/") {
        let rest = body[7..];
        let sl = find_byte(rest, '/');
        if sl >= 0 {
            pkg_out.append(rest[..sl]);
            if is_goose { mod_out.append(rest[sl + 1..]); }
        } else if is_goose {
            mod_out.append(rest);
        } else {
            pkg_out.append(rest);
        }
        return 1;
    }
    if starts_with(body, "packages/") {
        let rest = body[9..];
        let sl = find_byte(rest, '/');
        if sl >= 0 {
            pkg_out.append(rest[..sl]);
            format(dir_out, "packages/", rest[..sl], "/");
            let tail = rest[sl + 1..];
            if find_byte(tail, '/') < 0 && is_goose { mod_out.append(tail); }
        } else if !is_goose {
            pkg_out.append(rest);
            format(dir_out, "packages/", rest, "/");
        }
        return if pkg_out.len > 0 { 2 } else { 0 };
    }
    if is_goose {
        let b = fs::base(body);
        if b.len > 0 {
            mod_out.append(b);
            let d = fs::dir(tok_norm);
            if d.len > 0 && d != "." { format(dir_out, d, "/"); }
            return 3;
        }
    }
    return 0;
}

// Extracts top-40-line `import ...;` items ONCE per `.goose` file (8 KiB range read), properly stripping `/* ... */` and `//`.
fn sdlc_extract_file_imports(file_path: const u8[:], out_imps: csr::CsrBytes&) {
    csr::csr_clear(out_imps);
    var raw: u8[>..] = [];
    if read_file(file_path, 0, 8192, raw) < 0 { return; }
    var pos:        i64 = 0;
    var lines_read: i64 = 0;
    var in_block_c = false;
    var clean: u8[>..] = [];
    while pos < raw.len && lines_read < 40 {
        let nl = find_byte(raw[pos..], '\n');
        let end_p = if nl >= 0 { pos + nl } else { raw.len };
        let line = raw[pos..end_p];
        pos = if nl >= 0 { end_p + 1 } else { raw.len };
        lines_read += 1;
        clean.clear();
        var i: i64 = 0;
        while i < line.len {
            if in_block_c {
                if i + 1 < line.len && line[i] == '*' && line[i + 1] == '/' {
                    in_block_c = false;
                    i += 2;
                    clean.push(' ');
                } else {
                    i += 1;
                }
            } else if i + 1 < line.len && line[i] == '/' && line[i + 1] == '/' {
                break;
            } else if i + 1 < line.len && line[i] == '/' && line[i + 1] == '*' {
                in_block_c = true;
                i += 2;
            } else {
                clean.push(line[i]);
                i += 1;
            }
        }
        let ln = trim(clean[..]);
        if !starts_with(ln, "import ") && !starts_with(ln, "import\t") { continue; }
        var rest = trim(ln[7..]);
        let semi = find_byte(rest, ';');
        if semi >= 0 { rest = rest[..semi]; }
        each_split(rest, ',') { item_raw =>
            var it = trim(item_raw);
            let sp = find_byte(it, ' ');
            if sp >= 0 { it = trim(it[..sp]); }
            let tb = find_byte(it, '\t');
            if tb >= 0 { it = trim(it[..tb]); }
            while starts_with(it, ".") { it = it[1..]; }
            if it.len > 0 { let _ = csr::csr_push(out_imps, it); }
        };
    }
}

fn sdlc_imports_match_target(src_norm: const u8[:], imps: const csr::CsrBytes&,
                             kind: i64, pkg: const u8[:], mod_name: const u8[:], dir_pref: const u8[:]) -> bool {
    if kind == 0 || csr::csr_len(imps) == 0 { return false; }
    var fq: u8[>..] = [];
    if pkg.len > 0 && mod_name.len > 0 { format(fq, pkg, ".", mod_name); }
    let same_pkg = dir_pref.len > 0 && starts_with(src_norm, dir_pref);
    let same_dir = if dir_pref.len > 0 {
        starts_with(src_norm, dir_pref) && find_byte(src_norm[dir_pref.len..], '/') < 0
    } else {
        find_byte(src_norm, '/') < 0
    };
    for ii in 0..csr::csr_len(imps) {
        let it = csr::csr_get(imps, ii);
        if kind == 1 {
            // stdlib: exact `mod` or `pkg.mod` (NEVER cross-package bare match!)
            if fq.len > 0 { if it == fq[..] { return true; } }
            else if mod_name.len > 0 { if it == mod_name { return true; } }
            else if pkg.len > 0 { if it == pkg || (starts_with(it, pkg) && it.len > pkg.len && it[pkg.len] == '.') { return true; } }
        } else if kind == 2 {
            // package: `pkg.mod`, `pkg`, or bare `mod` ONLY from inside `packages/<pkg>/`!
            if fq.len > 0 {
                if it == fq[..] || it == pkg || (same_pkg && it == mod_name) { return true; }
            } else if pkg.len > 0 {
                if it == pkg || (starts_with(it, pkg) && it.len > pkg.len && it[pkg.len] == '.') { return true; }
            }
        } else if kind == 3 {
            // non-stdlib local file: bare `mod` ONLY from same directory!
            if same_dir && it == mod_name { return true; }
        }
    }
    return false;
}

// `54A-SPEC-HYGIENE-PULSE`: 0%-FP cone path existence check (accepts existing files/dirs OR new files whose
// immediate parent dir exists, e.g. brand-new `test/phase54a_*_verify.goose`; enforces only when `root_dir` has a source tree).
fn sdlc_repo_has_source_tree(root_dir: const u8[:]) -> bool {
    var p: u8[>..] = [];
    let roots: (const u8[:])[6] = [".git", "src", "stdlib", "packages", "tools", "test"];
    for r in roots {
        p.clear(); fs::join(p, root_dir, r);
        if is_dir(p[..]) || file_exists(p[..]) { return true; }
    }
    return false;
}

fn sdlc_check_cone_paths_exist(root_dir: const u8[:], cone: const u8[:], err_out: u8[>..]&) -> bool {
    if cone.len == 0 { return true; }
    let enforce_fs = sdlc_repo_has_source_tree(root_dir);
    var ok_all = true;
    var tok:   u8[>..] = [];
    var full:  u8[>..] = [];
    var pfull: u8[>..] = [];
    each_split(cone, ',') { raw =>
        if ok_all {
            let t = trim(raw);
            if t.len > 0 {
                if fs::is_abs_path(t) || (t.len >= 2 && t[1] == ':') {
                    format(err_out, "invalid cone path '", t, "' (absolute/drive path disallowed); ");
                    ok_all = false;
                } else {
                    sdlc_norm_cone_tok(t, tok);
                    if tok.len == 0 {
                        // Ignore empty trailing slash
                    } else if tok[..] == ".." || starts_with(tok[..], "../") ||
                              ends_with(tok[..], "/..") || find(tok[..], "/../") >= 0 {
                        format(err_out, "invalid cone path '", tok[..], "' (path traversal disallowed); ");
                        ok_all = false;
                    } else if enforce_fs {
                        full.clear(); fs::join(full, root_dir, tok[..]);
                        if !file_exists(full[..]) && !is_dir(full[..]) {
                            let pdir = fs::dir(tok[..]);
                            var parent_ok = false;
                            if pdir.len == 0 || pdir == "." {
                                parent_ok = is_dir(root_dir);
                            } else {
                                pfull.clear(); fs::join(pfull, root_dir, pdir);
                                parent_ok = is_dir(pfull[..]);
                            }
                            if !parent_ok {
                                format(err_out, "invalid cone path '", tok[..], "' (neither path nor parent '", pdir, "' exists); ");
                                ok_all = false;
                            }
                        }
                    }
                }
            }
        }
    };
    return ok_all;
}

pure fn sdlc_count_word_plus(s: const u8[:]) -> i64 {
    var cnt: i64 = 0;
    var i:   i64 = 0;
    while i + 4 <= s.len {
        if s[i] == 'P' && s[i + 1] == 'L' && s[i + 2] == 'U' && s[i + 3] == 'S' {
            let l_ok = i == 0 || !sdlc_is_word_ch(s[i - 1]);
            let r_ok = i + 4 == s.len || !sdlc_is_word_ch(s[i + 4]);
            if l_ok && r_ok { cnt += 1; i += 4; continue; }
        }
        i += 1;
    }
    return cnt;
}

pure fn sdlc_has_sym_at_file(s: const u8[:]) -> bool {
    for i in 1..(s.len - 1) {
        if s[i] == '@' && sdlc_is_word_ch(s[i - 1]) && sdlc_is_word_ch(s[i + 1]) { return true; }
    }
    return false;
}

// Strictly 0%-blocking 4-Tag Spec Hygiene & mega-cone/summary split advisory (`54A-SPEC-HYGIENE-PULSE`).
fn sdlc_append_spec_hygiene(id: const u8[:], cone: const u8[:], summary: const u8[:], out_buf: u8[>..]&) {
    var n_files: i64     = 0;
    var tok:     u8[>..] = [];
    each_split(cone, ',') { raw =>
        sdlc_norm_cone_tok(raw, tok);
        if tok.len > 0 { n_files += 1; }
    };
    let plus_cnt = sdlc_count_word_plus(summary);
    if n_files > 8 || summary.len > 600 || plus_cnt >= 3 {
        format(out_buf, "CONE_SPLIT_HINT(", id, ":");
        if n_files > 8 { format(out_buf, " files=", n_files, ">8"); }
        if summary.len > 600 { format(out_buf, " len=", summary.len, ">600"); }
        if plus_cnt >= 3 { format(out_buf, " PLUS=", plus_cnt, ">=3"); }
        out_buf.append("); ");
    }
    let has_seam = find(summary, "Seam:") >= 0 || find(summary, "seam:") >= 0 ||
                   (summary.len >= 3 && sdlc_has_sym_at_file(summary));
    let has_fc = find(summary, "Fail-closed:") >= 0 || find(summary, "fail-closed") >= 0 ||
                 find(summary, "Fail-Closed") >= 0;
    let has_haz = find(summary, "Hazard:") >= 0 || find(summary, "hazard") >= 0 || find(summary, "mutant") >= 0;
    if !has_seam || !has_fc || !has_haz {
        format(out_buf, "SPEC_HYGIENE(", id, ": missing ");
        var first = true;
        if !has_seam { out_buf.append("Seam"); first = false; }
        if !has_fc { if !first { out_buf.push('/'); } out_buf.append("Fail-closed"); first = false; }
        if !has_haz { if !first { out_buf.push('/'); } out_buf.append("Hazard"); }
        out_buf.append("); ");
    }
}

// Reuses `sdlc_cone_target_spec` + `sdlc_extract_file_imports` + `sdlc_imports_match_target` to list
// `test/*.goose` files importing any module in `cone` (0 syscalls for C++/docs cones!).
fn sdlc_append_blast_tests(root_dir: const u8[:], cone: const u8[:], out_buf: u8[>..]&) -> i64 {
    if cone.len == 0 { return 0; }
    var t_kinds: i64[>..] = [];
    var t_pkgs = csr::CsrBytes {};
    var t_mods = csr::CsrBytes {};
    var t_dirs = csr::CsrBytes {};
    var tn:     u8[>..] = [];
    var tpkg:   u8[>..] = [];
    var tmod:   u8[>..] = [];
    var tdir_t: u8[>..] = [];
    each_split(cone, ',') { raw =>
        sdlc_norm_cone_tok(raw, tn);
        if tn.len > 0 {
            let tk = sdlc_cone_target_spec(tn[..], tpkg, tmod, tdir_t);
            if tk > 0 {
                t_kinds.push(tk);
                let _ = csr::csr_push(t_pkgs, tpkg[..]);
                let _ = csr::csr_push(t_mods, tmod[..]);
                let _ = csr::csr_push(t_dirs, tdir_t[..]);
            }
        }
    };
    if t_kinds.len == 0 { return 0; }
    var tdir: u8[>..] = [];
    fs::join(tdir, root_dir, "test");
    if !is_dir(tdir[..]) { return 0; }
    var listing: u8[>..] = [];
    if !list_dir(tdir[..], listing) { return 0; }
    var tests = csr::CsrBytes {};
    each_split(listing[..], '\n') { nm_raw =>
        let nm = trim(nm_raw);
        if ends_with(nm, ".goose") { let _ = csr::csr_push(tests, nm); }
    };
    let nt = csr::csr_len(tests);
    if nt == 0 { return 0; }
    var hits:  i64     = 0;
    var rel:   u8[>..] = [];
    var spath: u8[>..] = [];
    var imps = csr::CsrBytes {};
    // `list_dir` returns bytewise-sorted entries; iterate in reverse to surface newest `phase54*`/`phase53*` suites first!
    var k = nt - 1;
    while k >= 0 {
        let nm = csr::csr_get(tests, k);
        k -= 1;
        rel.clear();
        format(rel, "test/", nm);
        if sdlc_cones_overlap(rel[..], cone) { continue; }
        spath.clear();
        fs::join(spath, root_dir, rel[..]);
        sdlc_extract_file_imports(spath[..], imps);
        if csr::csr_len(imps) == 0 { continue; }
        var matched = false;
        for ti in 0..t_kinds.len {
            if sdlc_imports_match_target(rel[..], imps, t_kinds[ti], csr::csr_get(t_pkgs, ti),
                                         csr::csr_get(t_mods, ti), csr::csr_get(t_dirs, ti)) {
                matched = true;
                break;
            }
        }
        if matched {
            if hits == 0 { out_buf.append("BLAST_TESTS: "); }
            else if hits < 6 { out_buf.append(", "); }
            if hits < 6 { out_buf.append(rel[..]); }
            hits += 1;
        }
    }
    if hits > 6 { format(out_buf, " (+", hits - 6, " more)"); }
    return hits;
}

// 100%-exact 1-hop import edge detector across disjoint cones (parses each source `.goose` file ONCE!).
fn sdlc_cone_imports_target(root_dir: const u8[:], src_cone: const u8[:], target_cone: const u8[:]) -> bool {
    if src_cone.len == 0 || target_cone.len == 0 { return false; }
    var hit = false;
    var sn:    u8[>..] = [];
    var spath: u8[>..] = [];
    var tn:    u8[>..] = [];
    var tpkg:  u8[>..] = [];
    var tmod:  u8[>..] = [];
    var tdir:  u8[>..] = [];
    var imps = csr::CsrBytes {};
    each_split(src_cone, ',') { s_raw =>
        if !hit {
            sdlc_norm_cone_tok(s_raw, sn);
            if sn.len > 0 && ends_with(sn[..], ".goose") {
                spath.clear();
                fs::join(spath, root_dir, sn[..]);
                if file_exists(spath[..]) {
                    sdlc_extract_file_imports(spath[..], imps);
                    if csr::csr_len(imps) > 0 {
                        each_split(target_cone, ',') { t_raw =>
                            if !hit {
                                sdlc_norm_cone_tok(t_raw, tn);
                                if tn.len > 0 && tn[..] != sn[..] {
                                    let tk = sdlc_cone_target_spec(tn[..], tpkg, tmod, tdir);
                                    if sdlc_imports_match_target(sn[..], imps, tk, tpkg[..], tmod[..], tdir[..]) {
                                        hit = true;
                                    }
                                }
                            }
                        };
                    }
                }
            }
        }
    };
    return hit;
}

// Returns true iff normalized token `sub` is equal to or strictly inside directory token `sup`.
fn sdlc_cone_tok_within(sub_raw: const u8[:], sup_raw: const u8[:]) -> bool {
    var a: u8[>..] = [];
    var b: u8[>..] = [];
    sdlc_norm_cone_tok(sub_raw, a);
    sdlc_norm_cone_tok(sup_raw, b);
    if a.len == 0 || b.len == 0 { return false; }
    if a[..] == b[..] { return true; }
    return b.len < a.len && starts_with(a[..], b[..]) && a[b.len] == '/';
}

// Irreflexive strict cone subset: every non-empty normalized token of `sub_cone` lies within `sup_cone`,
// AND `sup_cone` has at least one non-empty normalized token not covered by `sub_cone`.
fn sdlc_cone_strict_subset(sub_cone: const u8[:], sup_cone: const u8[:]) -> bool {
    if sub_cone.len == 0 || sup_cone.len == 0 { return false; }
    var sub_cnt: i64 = 0;
    var all_covered = true;
    var na: u8[>..] = [];
    var nb: u8[>..] = [];
    each_split(sub_cone, ',') { a_raw =>
        sdlc_norm_cone_tok(a_raw, na);
        if na.len > 0 {
            sub_cnt += 1;
            var cov = false;
            each_split(sup_cone, ',') { b_raw =>
                sdlc_norm_cone_tok(b_raw, nb);
                if nb.len > 0 && sdlc_cone_tok_within(na[..], nb[..]) { cov = true; }
            };
            if !cov { all_covered = false; }
        }
    };
    if sub_cnt == 0 || !all_covered { return false; }
    var extra_sup = false;
    each_split(sup_cone, ',') { b_raw =>
        if !extra_sup {
            sdlc_norm_cone_tok(b_raw, nb);
            if nb.len > 0 {
                var rev_cov = false;
                each_split(sub_cone, ',') { a_raw =>
                    sdlc_norm_cone_tok(a_raw, na);
                    if na.len > 0 && sdlc_cone_tok_within(nb[..], na[..]) { rev_cov = true; }
                };
                if !rev_cov { extra_sup = true; }
            }
        }
    };
    return extra_sup;
}

pure fn sdlc_is_active_req_status(st_s: const u8[:]) -> bool {
    return st_s == "CONTRACTED" || st_s == "REJECTED" || st_s == "CLAIMED" ||
           st_s == "IMPL_SUBMITTED" || st_s == "VERIFIED";
}

fn sdlc_top3_insert(idxs: i64[3]&, scores: i64[3]&, idx: i64, sc: i64) {
    for slot in 0..3 {
        if sc > scores[slot] {
            var k = 2;
            while k > slot {
                scores[k] = scores[k - 1];
                idxs[k] = idxs[k - 1];
                k -= 1;
            }
            scores[slot] = sc;
            idxs[slot] = idx;
            return;
        }
    }
}

fn sdlc_append_id_list(st: const SdlcState&, idxs: const i64[3]&, sep: const u8[:], out_buf: u8[>..]&) {
    for slot in 0..3 {
        if idxs[slot] < 0 { break; }
        if slot > 0 { out_buf.append(sep); }
        out_buf.append(sdlc_str(st, st.entities[idxs[slot]].id));
    }
}

// Single multi-source `O(V+E)` BFS on transposed dep CSR (stops at `MERGED` firewall nodes!).
// When `only_seed >= 0`, checks only active tickets transitively depending on `only_seed` (for `sdlc_drop`).
fn sdlc_find_deadlocked_deps_ex(st: const SdlcState&, only_seed: i64,
                                out_ids: csr::CsrBytes&, out_causes: csr::CsrBytes&) -> i64 {
    csr::csr_clear(out_ids);
    csr::csr_clear(out_causes);
    let n = st.entities.len;
    if n <= 0 { return 0; }
    var g = csr::CsrSlice<u32> {};
    var rev = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    if !sdlc_build_dep_csr(st, g, gs) { return 0; }
    csr::csr_transpose(g, rev, gs);
    var stop_merged: u8[>..] = [];
    stop_merged.resize(n, 0);
    var seeds: u32[>..] = [];
    if only_seed >= 0 && only_seed < n {
        seeds.push(only_seed as! u32);
    }
    for i in 0..n {
        let ist = sdlc_str(st, st.entities[i].status);
        if ist == "MERGED" { stop_merged[i] = 1; }
        else if only_seed < 0 && (ist == "DROPPED" || ist == "KILLED") { seeds.push(i as! u32); }
    }
    if seeds.len == 0 { return 0; }
    var cone: u32[>..] = [];
    csr::csr_bfs_cone(rev, gs, seeds[..], stop_merged[..], cone);
    var total: i64 = 0;
    for wi_u in cone {
        let w = wi_u as i64;
        if w < 0 || w >= n || gs.parent[w] < 0 { continue; } // skip root seeds themselves
        if sdlc_str(st, st.entities[w].kind) != "REQ" { continue; }
        if !sdlc_is_active_req_status(sdlc_str(st, st.entities[w].status)) { continue; }
        var root = w;
        var steps: i64 = 0;
        while gs.parent[root] >= 0 && steps < n {
            root = gs.parent[root];
            steps += 1;
        }
        let _ = csr::csr_push(out_ids, sdlc_str(st, st.entities[w].id));
        let _ = csr::csr_push(out_causes, sdlc_str(st, st.entities[root].id));
        total += 1;
    }
    return total;
}

fn sdlc_find_deadlocked_deps(st: const SdlcState&, out_ids: csr::CsrBytes&, out_causes: csr::CsrBytes&) -> i64 {
    return sdlc_find_deadlocked_deps_ex(st, -1, out_ids, out_causes);
}

fn sdlc_drop_deadlock_warn(st: const SdlcState&, target_idx: i64, warn_out: u8[>..]&) -> i64 {
    warn_out.clear();
    var ids = csr::CsrBytes {};
    var causes = csr::CsrBytes {};
    let cnt = sdlc_find_deadlocked_deps_ex(st, target_idx, ids, causes);
    if cnt <= 0 { return 0; }
    format(warn_out, "DEADLOCK_DEP_WARNING: dropping ", sdlc_str(st, st.entities[target_idx].id),
           " deadlocks active ticket(s): ");
    let show = min(cnt, 5);
    for i in 0..show {
        if i > 0 { warn_out.append(", "); }
        warn_out.append(csr::csr_get(ids, i));
    }
    if cnt > 5 { format(warn_out, " (+", cnt - 5, " more)"); }
    return cnt;
}

// Shared downstream leverage / revival scorer (hoists cheap cone/prim checks before file I/O!).
fn sdlc_score_synergy_edge(root_dir: const u8[:], base_cone: const u8[:], base_pm: u64,
                           cand_cone: const u8[:], cand_pm: u64,
                           bf: const SymbolSpillBloom&, cand_title: const u8[:], is_revive: bool) -> i64 {
    var sc: i64 = popcount(base_pm & cand_pm) * 15;
    if sdlc_cones_overlap(base_cone, cand_cone) {
        sc += 50;
    } else if sdlc_cone_imports_target(root_dir, cand_cone, base_cone) {
        sc += if is_revive { 40 } else { 45 };
    } else if !is_revive && sdlc_cone_imports_target(root_dir, base_cone, cand_cone) {
        sc += 30;
    }
    if is_revive {
        sc += (sdlc_bloom_overlap(bf, cand_cone) + sdlc_bloom_overlap(bf, cand_title)) * 5;
    }
    return sc;
}

// Emits compact non-blocking `SYNERGY_CONE`, `SYNERGY_PRIM`, `SUPERSEDE_HINT`, & `REVIVE_HINT` for `target_idx`.
fn sdlc_append_synergy_hints(root_dir: const u8[:], st: const SdlcState&, target_idx: i64, out_buf: u8[>..]&) {
    if target_idx < 0 || target_idx >= st.entities.len { return; }
    let te = st.entities[target_idx];
    let tid = sdlc_str(st, te.id);
    let tcone = sdlc_str(st, te.cone);
    let ttitle = sdlc_str(st, te.title);
    let tsum = sdlc_str(st, te.summary);
    let tpm = sdlc_prim_mask(tcone, ttitle, tsum);
    var tbf = SymbolSpillBloom {};
    sdlc_bloom_add_tokens(tbf, tcone);
    sdlc_bloom_add_tokens(tbf, ttitle);
    sdlc_bloom_add_tokens(tbf, tsum);

    var syn_cnt:  i64    = 0;
    var rev_idxs: i64[3] = [-1, -1, -1];
    var rev_sc:   i64[3] = [0, 0, 0];
    for oi in 0..st.entities.len {
        if oi == target_idx { continue; }
        let oe = st.entities[oi];
        let ost = sdlc_str(st, oe.status);
        let is_act = sdlc_str(st, oe.kind) == "REQ" && sdlc_is_active_req_status(ost);
        let is_drop = ost == "DROPPED";
        if !is_act && !is_drop { continue; }
        let oid = sdlc_str(st, oe.id);
        let ocone = sdlc_str(st, oe.cone);
        let otitle = sdlc_str(st, oe.title);
        let osum = sdlc_str(st, oe.summary);
        let opm: u64 = if tpm != 0 { sdlc_prim_mask(ocone, otitle, osum) } else { 0 };
        let pm_bits = popcount(tpm & opm);
        if is_act && syn_cnt < 4 {
            let sub_o = sdlc_cone_strict_subset(ocone, tcone);
            let sub_t = !sub_o && sdlc_cone_strict_subset(tcone, ocone);
            if sub_o || sub_t {
                format(out_buf, "SUPERSEDE_HINT(", if sub_o { oid } else { tid }, " subset-of ",
                       if sub_o { tid } else { oid }, "); ");
                syn_cnt += 1;
            } else if sdlc_cones_overlap(tcone, ocone) ||
                      sdlc_cone_imports_target(root_dir, tcone, ocone) ||
                      sdlc_cone_imports_target(root_dir, ocone, tcone) {
                format(out_buf, "SYNERGY_CONE(", tid, "<->", oid, "); ");
                syn_cnt += 1;
            } else if pm_bits >= 2 || (pm_bits >= 1 && (sdlc_bloom_overlap(tbf, otitle) + sdlc_bloom_overlap(tbf, osum)) >= 2) {
                format(out_buf, "SYNERGY_PRIM(", tid, "<->", oid, " prim=", pm_bits, "); ");
                syn_cnt += 1;
            }
        } else if is_drop {
            let sc = sdlc_score_synergy_edge(root_dir, tcone, tpm, ocone, opm, tbf, otitle, true);
            if sc >= 15 { sdlc_top3_insert(rev_idxs, rev_sc, oi, sc); }
        }
    }
    if rev_idxs[0] >= 0 {
        out_buf.append("REVIVE_HINT(");
        sdlc_append_id_list(st, rev_idxs, ",", out_buf);
        out_buf.append("); ");
    }
}

// Post-merge radar: emits `UNBLOCKED:`, `LEVERAGE:` (top-3 active downstream consumers), & `REVIVE_CANDIDATES:` (top-3 DROPPED).
fn sdlc_format_merge_radar(root_dir: const u8[:], st: const SdlcState&, merged_idx: i64, out_buf: u8[>..]&) {
    out_buf.clear();
    let n = st.entities.len;
    if merged_idx < 0 || merged_idx >= n { return; }
    let me = st.entities[merged_idx];
    let mid = sdlc_str(st, me.id);
    let mcone = sdlc_str(st, me.cone);
    let mtitle = sdlc_str(st, me.title);
    let msum = sdlc_str(st, me.summary);
    let mpm = sdlc_prim_mask(mcone, mtitle, msum);
    var mbf = SymbolSpillBloom {};
    sdlc_bloom_add_tokens(mbf, mcone);
    sdlc_bloom_add_tokens(mbf, mtitle);
    sdlc_bloom_add_tokens(mbf, msum);

    // 1. UNBLOCKED: active CONTRACTED tickets that depended on `mid` and now have 100% satisfied deps!
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    let has_g = sdlc_build_dep_csr(st, g, gs);
    var comp_id:    u32[>..] = [];
    var comp_sizes: u32[>..] = [];
    if has_g { let _ = csr::csr_tarjan_scc(g, gs, comp_id, comp_sizes); }
    var unb_cnt:  i64    = 0;
    var lev_idxs: i64[3] = [-1, -1, -1];
    var lev_sc:   i64[3] = [0, 0, 0];
    var rev_idxs: i64[3] = [-1, -1, -1];
    var rev_sc:   i64[3] = [0, 0, 0];
    for i in 0..n {
        if i == merged_idx { continue; }
        let e = st.entities[i];
        let ek = sdlc_str(st, e.kind);
        let es = sdlc_str(st, e.status);
        let is_act = ek == "REQ" && sdlc_is_active_req_status(es);
        let is_drop = es == "DROPPED";
        if !is_act && !is_drop { continue; }
        if es == "CONTRACTED" && is_act && sdlc_csv_contains(sdlc_str(st, e.deps), mid) {
            let sat = if has_g { sdlc_entity_deps_satisfied_csr(st, g, gs, comp_id[..], comp_sizes[..], i) } else { true };
            if sat {
                if unb_cnt == 0 { out_buf.append("  UNBLOCKED: "); }
                else if unb_cnt < 5 { out_buf.append(", "); }
                if unb_cnt < 5 { out_buf.append(sdlc_str(st, e.id)); }
                unb_cnt += 1;
            }
        }
        let econe = sdlc_str(st, e.cone);
        let etitle = sdlc_str(st, e.title);
        let epm: u64 = if mpm != 0 { sdlc_prim_mask(econe, etitle, sdlc_str(st, e.summary)) } else { 0 };
        let sc = sdlc_score_synergy_edge(root_dir, mcone, mpm, econe, epm, mbf, etitle, is_drop);
        if is_act && sc >= 20 { sdlc_top3_insert(lev_idxs, lev_sc, i, sc); }
        else if is_drop && sc >= 15 { sdlc_top3_insert(rev_idxs, rev_sc, i, sc); }
    }
    if unb_cnt > 5 { format(out_buf, " (+", unb_cnt - 5, ")"); }
    if unb_cnt > 0 { out_buf.push('\n'); }
    if lev_idxs[0] >= 0 {
        out_buf.append("  LEVERAGE: ");
        sdlc_append_id_list(st, lev_idxs, ", ", out_buf);
        out_buf.push('\n');
    }
    if rev_idxs[0] >= 0 {
        out_buf.append("  REVIVE_CANDIDATES: ");
        sdlc_append_id_list(st, rev_idxs, ", ", out_buf);
        out_buf.push('\n');
    }
}

// Compact wake radar: strictly `<= 3` lines & `<= 45` tok (keeps `gmem wake` inside `<= 512` tok budget!).
fn sdlc_format_wake_radar(root_dir: const u8[:], st: const SdlcState&, role: const u8[:],
                          next_idx: i64, out_buf: u8[>..]&) -> i64 {
    out_buf.clear();
    var lines: i64 = 0;
    // Line 1 (if any): DEADLOCK_DEP count
    var dl_ids = csr::CsrBytes {};
    var dl_causes = csr::CsrBytes {};
    let n_dl = sdlc_find_deadlocked_deps(st, dl_ids, dl_causes);
    if n_dl > 0 && lines < 3 {
        format(out_buf, "  DEADLOCK_DEP: ", n_dl, " blocked (", csr::csr_get(dl_ids, 0), "<-", csr::csr_get(dl_causes, 0), ")\n");
        lines += 1;
    }
    // Line 2: Implementor `LEVERAGE:` for `next_idx` (top-3 active downstream consumers)
    if next_idx >= 0 && next_idx < st.entities.len && lines < 3 {
        let ne = st.entities[next_idx];
        let ncone = sdlc_str(st, ne.cone);
        let npm = sdlc_prim_mask(ncone, sdlc_str(st, ne.title), sdlc_str(st, ne.summary));
        let empty_bf = SymbolSpillBloom {};
        var l_ids: i64[3] = [-1, -1, -1];
        var l_sc:  i64[3] = [0, 0, 0];
        for i in 0..st.entities.len {
            if i == next_idx { continue; }
            let e = st.entities[i];
            if sdlc_str(st, e.kind) != "REQ" || !sdlc_is_active_req_status(sdlc_str(st, e.status)) { continue; }
            let econe = sdlc_str(st, e.cone);
            let epm: u64 = if npm != 0 { sdlc_prim_mask(econe, sdlc_str(st, e.title), sdlc_str(st, e.summary)) } else { 0 };
            let sc = sdlc_score_synergy_edge(root_dir, ncone, npm, econe, epm, empty_bf, "", false);
            if sc >= 20 { sdlc_top3_insert(l_ids, l_sc, i, sc); }
        }
        if l_ids[0] >= 0 {
            out_buf.append("  LEVERAGE: ");
            sdlc_append_id_list(st, l_ids, ", ", out_buf);
            out_buf.push('\n');
            lines += 1;
        }
    }
    // Line 3 (researcher): top active cross-pillar synergy pair, falling back to top DROPPED revive candidate
    if role == "researcher" && lines < 3 {
        var best_a:    i64      = -1; var best_b: i64 = -1; var best_sc: i64 = 0;
        var act_idxs:  i64[>..] = [];
        var act_pms:   u64[>..] = [];
        var merged_pm: u64      = 0;
        for i in 0..st.entities.len {
            let e = st.entities[i];
            let es = sdlc_str(st, e.status);
            if sdlc_str(st, e.kind) == "REQ" && sdlc_is_active_req_status(es) {
                act_idxs.push(i);
                act_pms.push(sdlc_prim_mask(sdlc_str(st, e.cone), sdlc_str(st, e.title), sdlc_str(st, e.summary)));
            } else if es == "MERGED" {
                merged_pm |= sdlc_prim_mask(sdlc_str(st, e.cone), sdlc_str(st, e.title), "");
            }
        }
        let lim = min(act_idxs.len, 64);
        for a in 0..lim {
            for b in (a + 1)..lim {
                let pb = popcount(act_pms[a] & act_pms[b]);
                if pb >= 2 && pb > best_sc {
                    best_sc = pb; best_a = act_idxs[a]; best_b = act_idxs[b];
                }
            }
        }
        if best_a >= 0 && best_b >= 0 {
            format(out_buf, "  SYNERGY: ", sdlc_str(st, st.entities[best_a].id), "<->",
                   sdlc_str(st, st.entities[best_b].id), " (prim=", best_sc, ")\n");
            lines += 1;
        } else if merged_pm != 0 {
            var r_ids: i64[3] = [-1, -1, -1];
            var r_sc:  i64[3] = [0, 0, 0];
            for i in 0..st.entities.len {
                let e = st.entities[i];
                if sdlc_str(st, e.status) != "DROPPED" { continue; }
                let pb = popcount(merged_pm & sdlc_prim_mask(sdlc_str(st, e.cone), sdlc_str(st, e.title), sdlc_str(st, e.summary)));
                if pb >= 2 { sdlc_top3_insert(r_ids, r_sc, i, pb); }
            }
            if r_ids[0] >= 0 {
                out_buf.append("  REVIVE: ");
                sdlc_append_id_list(st, r_ids, ", ", out_buf);
                out_buf.push('\n');
                lines += 1;
            }
        }
    }
    // Hard cap <= 180 bytes (~45 tokens) so wake budget is NEVER breached.
    if out_buf.len > 180 {
        let cut = utf8_floor_cut(out_buf[..], 176);
        out_buf.resize(cut, 0);
        out_buf.append("...\n");
    }
    return (out_buf.len + 3) / 4;
}

fn sdlc_plan_check(root_dir: const u8[:], st: const SdlcState&, plan_file: const u8[:],
                   err_out: u8[>..]&) -> bool {
    err_out.clear();
    if st.unverified_done > 0 { format(err_out, "unverified_done=", st.unverified_done); return false; }
    if st.killed_revival > 0 { format(err_out, "killed_revival=", st.killed_revival); return false; }
    if st.conflict_count > 0 { format(err_out, "unresolved MVReg conflicts=", st.conflict_count); return false; }
    var dl_ids = csr::CsrBytes {};
    var dl_causes = csr::CsrBytes {};
    let n_dl = sdlc_find_deadlocked_deps(st, dl_ids, dl_causes);
    if n_dl > 0 {
        format(err_out, "DEADLOCK_DEP count=", n_dl, " (");
        let show_n = min(n_dl, 4);
        for di in 0..show_n {
            if di > 0 { err_out.append(", "); }
            format(err_out, csr::csr_get(dl_ids, di), "<-", csr::csr_get(dl_causes, di));
        }
        if n_dl > show_n { format(err_out, ", +", n_dl - show_n, " more"); }
        err_out.push(')');
        return false;
    }
    var files_to_check = csr::CsrBytes {};
    if plan_file.len > 0 {
        let _ = csr::csr_push(files_to_check, plan_file);
    } else {
        var fp: u8[>..] = []; fs::join(fp, root_dir, "docs/design/future_plan_phases52_plus.md");
        if file_exists(fp[..]) { let _ = csr::csr_push(files_to_check, fp[..]); }
        var cp: u8[>..] = []; fs::join(cp, root_dir, "docs/design/correction_plan.md");
        if file_exists(cp[..]) { let _ = csr::csr_push(files_to_check, cp[..]); }
        var sroot: u8[>..] = [];
        let has_sr = sdlc_resolve_state_root(root_dir, sroot);
        var vp: u8[>..] = []; fs::join(vp, if has_sr { sroot[..] } else { root_dir }, ".gfork/local/sdlc_plan_view.md");
        if file_exists(vp[..]) { let _ = csr::csr_push(files_to_check, vp[..]); }
    }
    var raw:  u8[>..] = [];
    var uerr: u8[>..] = [];
    for fi in 0..csr::csr_len(files_to_check) {
        let f = csr::csr_get(files_to_check, fi);
        raw.clear();
        if !read_file(f, raw) { format(err_out, "cannot read ", f); return false; }
        if !utf8_lf_clean(raw[..], uerr) {
            format(err_out, f, ": ", uerr[..]);
            return false;
        }
        if ends_with(f, "correction_plan.md") {
            var lines: i64 = 0;
            for b in raw { if b == '\n' { lines += 1; } }
            if raw.len > 0 && raw[raw.len - 1] != '\n' { lines += 1; }
            if lines > 200 {
                format(err_out, f, ": exceeds 200-line hard cap (", lines, ")");
                return false;
            }
        }
        let mpos = find(raw[..], "<!-- gfork:sdlc:mmr=");
        if mpos >= 0 {
            var mmr_hx: u8[>..] = [];
            blake3::to_hex(st.mmr_root, mmr_hx);
            var expect_tag: u8[>..] = [];
            format(expect_tag, "<!-- gfork:sdlc:mmr=", mmr_hx[..16], " ");
            if find(raw[mpos..], expect_tag[..]) != 0 {
                format(err_out, f, ": MMR drift vs .gfork/sdlc.jsonl (re-run plan render)");
                return false;
            }
        }
    }
    return true;
}

// ---- 7-Step Deterministic Auto-Fold (`gmem sdlc fold`) ----

// `53A-FOLD-OVERLAP`: Mechanical CSV file-cone overlap + `Sketch256` summary similarity guard!
// Normalizes `\` -> `/`, collapses repeated `/`, and strips leading `./` & trailing `/` so
// cross-platform paths (`stdlib\http.goose` vs `./stdlib/http.goose` vs `stdlib//`) match cleanly.
fn sdlc_norm_cone_tok(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    let t = trim(raw);
    var p: i64 = 0;
    while p + 1 < t.len && t[p] == '.' && (t[p + 1] == '/' || t[p + 1] == '\\') { p += 2; }
    var prev_sl = false;
    while p < t.len {
        let c: u8 = if t[p] == '\\' { '/' } else { t[p] };
        if c == '/' {
            if !prev_sl && out.len > 0 { out.push('/'); }
            prev_sl = true;
        } else {
            out.push(c);
            prev_sl = false;
        }
        p += 1;
    }
    while out.len > 0 && out[out.len - 1] == '/' { out.resize(out.len - 1, 0); }
}

fn sdlc_cone_tok_overlaps(a_raw: const u8[:], b_raw: const u8[:]) -> bool {
    var a: u8[>..] = [];
    var b: u8[>..] = [];
    sdlc_norm_cone_tok(a_raw, a);
    sdlc_norm_cone_tok(b_raw, b);
    if a.len == 0 || b.len == 0 { return false; }
    if a[..] == b[..] { return true; }
    if a.len < b.len && starts_with(b[..], a[..]) && b[a.len] == '/' { return true; }
    if b.len < a.len && starts_with(a[..], b[..]) && a[b.len] == '/' { return true; }
    return false;
}

fn sdlc_cones_overlap(c1: const u8[:], c2: const u8[:]) -> bool {
    if c1.len == 0 || c2.len == 0 { return false; }
    var hit = false;
    each_split(c1, ',') { a_raw =>
        let a = trim(a_raw);
        if a.len > 0 && !hit {
            each_split(c2, ',') { b_raw =>
                let b = trim(b_raw);
                if b.len > 0 && sdlc_cone_tok_overlaps(a, b) { hit = true; }
            };
        }
    };
    return hit;
}

fn sdlc_csv_contains(csv: const u8[:], needle: const u8[:]) -> bool {
    if csv.len == 0 || needle.len == 0 { return false; }
    var found = false;
    each_split(csv, ',') { tok =>
        if trim(tok) == needle { found = true; }
    };
    return found;
}

root struct FoldResult {
    accepted:         i64     = 0,
    skipped:          i64     = 0,
    killed:           i64     = 0,
    superseded:       i64     = 0,
    deduped:          i64     = 0,
    revival_err:      i64     = 0,
    gen_warnings:     i64     = 0,
    overlap_warnings: i64     = 0,
    overlap_blocked:  i64     = 0,
    plan_ok:          bool    = false,
    episode_ok:       bool    = false,
    msg:              u8[>..] = [],
}

fn sdlc_fold(root_dir: const u8[:], accept_csv: const u8[:], skip_csv: const u8[:],
             kill_csv: const u8[:], teach: const u8[:], actor: const u8[:],
             is_human: bool, out_plan: const u8[:], res: FoldResult&,
             supersede_csv: const u8[:] = "", force_overlap: bool = false) -> bool {
    res.accepted = 0; res.skipped = 0; res.killed = 0; res.superseded = 0; res.deduped = 0;
    res.revival_err = 0; res.gen_warnings = 0; res.overlap_warnings = 0; res.overlap_blocked = 0;
    res.plan_ok = false; res.episode_ok = false;
    res.msg.clear();
    var st = SdlcState {};
    if !sdlc_load_state(root_dir, st) {
        res.msg.append("failed to load .gfork/sdlc.jsonl");
        return false;
    }
    let tier_s: const u8[:] = if is_human { "user" } else { "draft" };
    let act_s:  const u8[:] = if actor.len > 0 { actor } else if is_human { "human" } else { "agent" };
    var eh: u8[>..] = [];
    var ev = SdlcEvent {};
    var lev = SdlcEvent {};

    // Pre-flight validation BEFORE mutating disk (atomic fail-closed!):
    // (a) Every `--supersede` ID MUST exist, be a `REQ`, and not already be `KILLED`/`MERGED`.
    var preflight_err = false;
    each_split(supersede_csv, ',') { sid_raw =>
        let sid = trim(sid_raw);
        if sid.len > 0 {
            let sidx = sdlc_find_entity(st, sid);
            if sidx < 0 {
                preflight_err = true;
                format(res.msg, "invalid --supersede ", sid, " (not found); ");
            } else if sdlc_str(st, st.entities[sidx].kind) != "REQ" {
                preflight_err = true;
                format(res.msg, "invalid --supersede ", sid, " (kind=", sdlc_str(st, st.entities[sidx].kind), ", expected REQ); ");
            } else {
                let s_st = sdlc_str(st, st.entities[sidx].status);
                if s_st == "KILLED" || s_st == "DROPPED" || s_st == "MERGED" {
                    preflight_err = true;
                    format(res.msg, "invalid --supersede ", sid, " (already ", s_st, "); ");
                }
            }
        }
    };
    if preflight_err { return false; }

    // (b) Pre-check ALL `--accept` candidates against active tickets (excluding `supersede_csv`, `skip_csv`, `kill_csv`)
    //     and report ALL overlapping IDs BEFORE emitting any inbox event!
    var batch_idxs: i64[>..] = [];
    each_split(accept_csv, ',') { id_raw =>
        let id = trim(id_raw);
        if id.len > 0 {
            let idx = sdlc_find_entity(st, id);
            if idx >= 0 {
                let cur_s = sdlc_str(st, st.entities[idx].status);
                if st.entities[idx].n_heads <= 1 && cur_s != "KILLED" && cur_s != "DROPPED" && cur_s != "MERGED" &&
                   cur_s != "CONTRACTED" && cur_s != "CLAIMED" && cur_s != "IMPL_SUBMITTED" && cur_s != "VERIFIED" {
                    let cand_cone = sdlc_str(st, st.entities[idx].cone);
                    if !sdlc_check_cone_paths_exist(root_dir, cand_cone, res.msg) {
                        preflight_err = true;
                    }
                    let cand_sum = sdlc_str(st, st.entities[idx].summary);
                    let cand_sk = if cand_sum.len >= 24 { sketch256_from_bytes(cand_sum) } else { Sketch256 {} };
                    var this_ov = false;
                    for oi in 0..st.entities.len {
                        if oi == idx { continue; }
                        let oe = st.entities[oi];
                        if sdlc_str(st, oe.kind) != "REQ" { continue; }
                        let oid = sdlc_str(st, oe.id);
                        if sdlc_csv_contains(supersede_csv, oid) || sdlc_csv_contains(skip_csv, oid) || sdlc_csv_contains(kill_csv, oid) {
                            continue;
                        }
                        let ost = sdlc_str(st, oe.status);
                        var is_active = ost == "CONTRACTED" || ost == "CLAIMED" || ost == "IMPL_SUBMITTED" || ost == "VERIFIED";
                        if !is_active {
                            for bi in batch_idxs { if bi == oi { is_active = true; break; } }
                        }
                        if !is_active { continue; }
                        let ocone = sdlc_str(st, oe.cone);
                        let osum = sdlc_str(st, oe.summary);
                        let cone_ov = sdlc_cones_overlap(cand_cone, ocone);
                        let sim_ov = cand_sum.len >= 24 && osum.len >= 24 &&
                                     sketch256_sim(cand_sk, sketch256_from_bytes(osum)) >= 0.80;
                        if cone_ov || sim_ov {
                            res.overlap_warnings += 1;
                            this_ov = true;
                            format(res.msg, "OVERLAP_WARNING(", id, " vs ", oid,
                                   if cone_ov && sim_ov { " cone+sim" } else if cone_ov { " cone" } else { " sim" },
                                   " — pass --supersede ", oid, " or --force-overlap); ");
                        }
                    }
                    if this_ov && !force_overlap { res.overlap_blocked += 1; }
                    else { batch_idxs.push(idx); }
                }
            }
        }
    };
    if preflight_err || res.overlap_blocked > 0 { return false; }

    // Step 0 (`53A-FOLD-OVERLAP`): Bury validated superseded active REQ tickets.
    each_split(supersede_csv, ',') { sid_raw =>
        let sid = trim(sid_raw);
        if sid.len > 0 {
            let sidx = sdlc_find_entity(st, sid);
            if sidx >= 0 {
                sdlc_reset_event(ev);
                ev.kind.append("KILL");
                ev.id.append(sid);
                ev.status.append("KILLED");
                ev.actor.append(act_s);
                ev.tier.append(tier_s);
                ev.title.append(sdlc_str(st, st.entities[sidx].title));
                format(ev.summary, "Superseded via gmem sdlc fold (--accept ", accept_csv, ")");
                ev.teach.append(teach);
                ev.prev.append(sdlc_str(st, st.entities[sidx].head_hashes));
                if sdlc_emit_inbox(root_dir, ev, eh) {
                    ev.ev_hash.clear(); ev.ev_hash.append(eh[..]);
                    sdlc_apply_event(st, ev);
                    res.superseded += 1;
                }
            }
        }
    };

    // Step 1: `DraftSkip` / `--drop` parked proposals as `DROPPED` (revivable via `gmem sdlc revive`!).
    each_split(skip_csv, ',') { id_raw =>
        let id = trim(id_raw);
        if id.len > 0 {
            let idx = sdlc_find_entity(st, id);
            sdlc_reset_event(ev);
            ev.kind.append("KILL");
            ev.id.append(id);
            ev.status.append("DROPPED");
            ev.actor.append(act_s);
            ev.tier.append(tier_s);
            ev.title.append(if idx >= 0 { sdlc_str(st, st.entities[idx].title) } else { id });
            ev.summary.append("DraftSkip via gmem sdlc apply/fold");
            ev.teach.append(teach);
            if idx >= 0 { ev.prev.append(sdlc_str(st, st.entities[idx].head_hashes)); }
            if sdlc_emit_inbox(root_dir, ev, eh) {
                ev.ev_hash.clear(); ev.ev_hash.append(eh[..]);
                sdlc_apply_event(st, ev);
                res.skipped += 1;
            }
        }
    };

    // Step 2: Bury structural kills + auto-tombstone `LESSON` `perf_lesson1:-:<id>`.
    each_split(kill_csv, ',') { id_raw =>
        let id = trim(id_raw);
        if id.len > 0 {
            let idx = sdlc_find_entity(st, id);
            sdlc_reset_event(ev);
            ev.kind.append("KILL");
            ev.id.append(id);
            ev.status.append("KILLED");
            ev.actor.append(act_s);
            ev.tier.append(tier_s);
            ev.title.append(if idx >= 0 { sdlc_str(st, st.entities[idx].title) } else { id });
            ev.summary.append("Killed via gmem sdlc fold");
            ev.teach.append(teach);
            if idx >= 0 { ev.prev.append(sdlc_str(st, st.entities[idx].head_hashes)); }
            if sdlc_emit_inbox(root_dir, ev, eh) {
                ev.ev_hash.clear(); ev.ev_hash.append(eh[..]);
                sdlc_apply_event(st, ev);
                res.killed += 1;
            }

            sdlc_reset_event(lev);
            lev.kind.append("LESSON");
            format(lev.id, "perf_lesson1:-:", id);
            lev.status.append("CONTRACTED");
            lev.actor.append(act_s);
            lev.tier.append(tier_s);
            lev.deps.append(id);
            lev.edge.append("LEARNED_FROM");
            format(lev.title, "Tombstone: ", id);
            lev.summary.append(if teach.len > 0 { teach } else { "Structural kill tombstone" });
            lev.teach.append(teach);
            if sdlc_emit_inbox(root_dir, lev, eh) {
                lev.ev_hash.clear(); lev.ev_hash.append(eh[..]);
                sdlc_apply_event(st, lev);
            }
        }
    };

    // Step 3-6: Dedup against HEAD/in-flight/tombstones, block conflicts, promote to CONTRACTED.
    var accepted_ids = csr::CsrBytes {};
    each_split(accept_csv, ',') { id_raw =>
        let id = trim(id_raw);
        if id.len > 0 {
            let idx = sdlc_find_entity(st, id);
            var skip_accept = false;
            if idx >= 0 {
                let cur_s = sdlc_str(st, st.entities[idx].status);
                if st.entities[idx].n_heads > 1 {
                    res.revival_err += 1;
                    format(res.msg, "unresolved MVReg conflict on ", id, "; ");
                    skip_accept = true;
                } else if cur_s == "KILLED" || cur_s == "DROPPED" {
                    res.revival_err += 1;
                    format(res.msg, "blocked dropped_revival on ", id, " (use `gmem sdlc revive ", id, " --reason '...'`); ");
                    skip_accept = true;
                } else if cur_s == "MERGED" || cur_s == "CONTRACTED" || cur_s == "CLAIMED" ||
                          cur_s == "IMPL_SUBMITTED" || cur_s == "VERIFIED" {
                    res.deduped += 1;
                    skip_accept = true;
                } else if st.entities[idx].cone.len == 0 {
                    res.gen_warnings += 1;
                }
            }
            if !skip_accept {
                sdlc_reset_event(ev);
                ev.rev = if idx >= 0 { st.entities[idx].rev + 1 } else { 1 };
                ev.kind.append("REQ");
                ev.id.append(id);
                ev.status.append("CONTRACTED");
                ev.actor.append(act_s);
                ev.tier.append(tier_s);
                if idx >= 0 {
                    ev.stage.append(sdlc_str(st, st.entities[idx].stage));
                    ev.cone.append(sdlc_str(st, st.entities[idx].cone));
                    ev.title.append(sdlc_str(st, st.entities[idx].title));
                    ev.summary.append(sdlc_str(st, st.entities[idx].summary));
                    ev.deps.append(sdlc_str(st, st.entities[idx].deps));
                    ev.prev.append(sdlc_str(st, st.entities[idx].head_hashes));
                } else {
                    ev.title.append(id);
                }
                ev.teach.append(teach);
                var sh: u8[>..] = [];
                sdlc_compute_ev_hash(ev, sh);
                if sh.len >= 16 { ev.spec_hash.append(sh[..16]); }
                if sdlc_emit_inbox(root_dir, ev, eh) {
                    ev.ev_hash.clear(); ev.ev_hash.append(eh[..]);
                    sdlc_apply_event(st, ev);
                    res.accepted += 1;
                    let _ = csr::csr_push(accepted_ids, id);
                }
            }
        }
    };

    // Step 7: Flush, reload, deterministic UTF-8 LF plan render, Pass-2 plan check, synergy hints, passive episode!
    if !sdlc_load_state(root_dir, st) {
        res.msg.append("reload failed after fold");
        return false;
    }
    for ai in 0..csr::csr_len(accepted_ids) {
        let aid = csr::csr_get(accepted_ids, ai);
        let aidx = sdlc_find_entity(st, aid);
        if aidx >= 0 {
            let ae = st.entities[aidx];
            let acone = sdlc_str(st, ae.cone);
            sdlc_append_synergy_hints(root_dir, st, aidx, res.msg);
            sdlc_append_spec_hygiene(aid, acone, sdlc_str(st, ae.summary), res.msg);
            if sdlc_append_blast_tests(root_dir, acone, res.msg) > 0 { res.msg.append("; "); }
        }
    }
    let rok = sdlc_plan_render(root_dir, st, out_plan);
    var perr: u8[>..] = [];
    res.plan_ok = rok && sdlc_plan_check(root_dir, st, out_plan, perr);
    if !res.plan_ok && perr.len > 0 { res.msg.append(perr[..]); }
    let steer:     i64         = if is_human || teach.len > 0 { 3 } else { 0 };
    let ep_target: const u8[:] = if accept_csv.len > 0 { accept_csv }
                                 else if supersede_csv.len > 0 { supersede_csv }
                                 else if skip_csv.len > 0 { skip_csv }
                                 else { kill_csv };
    let fold_ok = res.revival_err == 0 && res.overlap_blocked == 0 && res.plan_ok;
    let ep_op: const u8[:] = if accept_csv.len > 0 { "apply" } else if skip_csv.len > 0 || kill_csv.len > 0 { "drop" } else { "apply" };
    res.episode_ok = sdlc_append_episode(root_dir, ep_op, ep_target,
        "apply", if fold_ok { "PASS" } else { "FAIL" },
        steer, teach, st.active_charter.rev, st.mmr_root);
    return fold_ok;
}

// `53A-DROP-REVIVE`: Park/drop an idea with an explicit reason/unlock condition (revivable via `sdlc_revive`!).
// Fail-closed: NEVER drops `CHARTER`, `LESSON`, `FRICTION`, `MERGED`, or conflicted (`n_heads > 1`) entities!
fn sdlc_drop(root_dir: const u8[:], id: const u8[:], reason: const u8[:], actor: const u8[:],
             is_human: bool, out_hash: u8[>..]&, err_out: u8[>..]&) -> bool {
    out_hash.clear(); err_out.clear();
    let r = trim(reason);
    if id.len == 0 || r.len < 4 {
        err_out.append("gmem sdlc drop: requires <id> and --reason '<why / unlock condition>' (>= 4 chars)");
        return false;
    }
    var st = SdlcState {};
    if !sdlc_load_state(root_dir, st) { err_out.append("corrupt ledger"); return false; }
    let idx = sdlc_find_entity(st, id);
    if idx >= 0 {
        let ek = sdlc_str(st, st.entities[idx].kind);
        let cur_s = sdlc_str(st, st.entities[idx].status);
        if ek != "REQ" && ek != "KILL" {
            format(err_out, "gmem sdlc drop: cannot drop kind=", ek, " (", id, ")");
            return false;
        }
        if cur_s == "MERGED" {
            format(err_out, "gmem sdlc drop: cannot drop MERGED ticket ", id);
            return false;
        }
        if st.entities[idx].n_heads > 1 {
            format(err_out, "gmem sdlc drop: unresolved MVReg conflict on ", id, " (resolve first)");
            return false;
        }
    }
    var drop_warn: u8[>..] = [];
    if idx >= 0 { let _ = sdlc_drop_deadlock_warn(st, idx, drop_warn); }
    var ev = SdlcEvent { rev: if idx >= 0 { st.entities[idx].rev + 1 } else { 1 } };
    ev.kind.append("KILL");
    ev.id.append(id);
    ev.status.append("DROPPED");
    ev.actor.append(if actor.len > 0 { actor } else if is_human { "human" } else { "agent" });
    ev.tier.append(if is_human { "user" } else { "draft" });
    ev.title.append(if idx >= 0 { sdlc_str(st, st.entities[idx].title) } else { id });
    ev.summary.append(r);
    format(ev.teach, "drop:", r);
    if idx >= 0 { ev.prev.append(sdlc_str(st, st.entities[idx].head_hashes)); }
    if !sdlc_emit_inbox(root_dir, ev, out_hash) { err_out.append("inbox emit failed"); return false; }
    if !sdlc_load_state(root_dir, st) { err_out.append("reload failed"); return false; }
    let _ = sdlc_append_episode(root_dir, "drop", id, "drop", "DROPPED",
                                if is_human { 3 } else { 0 }, ev.teach[..], st.active_charter.rev, st.mmr_root);
    if drop_warn.len > 0 { err_out.append(drop_warn[..]); }
    return true;
}

// `53A-DROP-REVIVE`: Reason-gated revival of a DROPPED/KILLED idea (never silently revives without `--reason`!).
fn sdlc_revive(root_dir: const u8[:], id: const u8[:], reason: const u8[:], actor: const u8[:],
               is_human: bool, out_hash: u8[>..]&, err_out: u8[>..]&) -> bool {
    out_hash.clear(); err_out.clear();
    let r = trim(reason);
    if id.len == 0 || r.len < 4 {
        err_out.append("gmem sdlc revive: requires <id> and --reason '<what changed>' (>= 4 chars)");
        return false;
    }
    var st = SdlcState {};
    if !sdlc_load_state(root_dir, st) { err_out.append("corrupt ledger"); return false; }
    let idx = sdlc_find_entity(st, id);
    if idx < 0 { format(err_out, "gmem sdlc revive: unknown id ", id); return false; }
    let ek = sdlc_str(st, st.entities[idx].kind);
    if ek != "REQ" && ek != "KILL" {
        format(err_out, "gmem sdlc revive: cannot revive kind=", ek, " (", id, ")");
        return false;
    }
    if st.entities[idx].n_heads > 1 {
        format(err_out, "gmem sdlc revive: unresolved MVReg conflict on ", id, " (resolve first)");
        return false;
    }
    let cur_s = sdlc_str(st, st.entities[idx].status);
    if cur_s != "KILLED" && cur_s != "DROPPED" {
        format(err_out, "gmem sdlc revive: ", id, " is ", cur_s, " (expected DROPPED|KILLED)");
        return false;
    }
    var ev = SdlcEvent { rev: st.entities[idx].rev + 1 };
    ev.kind.append("REQ");
    ev.id.append(id);
    ev.status.append(if is_human { "CONTRACTED" } else { "PROPOSED" });
    ev.actor.append(if actor.len > 0 { actor } else if is_human { "human" } else { "agent" });
    ev.tier.append(if is_human { "user" } else { "draft" });
    ev.stage.append(sdlc_str(st, st.entities[idx].stage));
    ev.cone.append(sdlc_str(st, st.entities[idx].cone));
    ev.title.append(sdlc_str(st, st.entities[idx].title));
    let old_sum = sdlc_str(st, st.entities[idx].summary);
    if old_sum.len > 0 { format(ev.summary, old_sum, " [revived: ", r, "]"); }
    else { format(ev.summary, "[revived: ", r, "]"); }
    ev.deps.append(sdlc_str(st, st.entities[idx].deps));
    ev.prev.append(sdlc_str(st, st.entities[idx].head_hashes));
    format(ev.teach, "revive:", r);
    var sh: u8[>..] = [];
    sdlc_compute_ev_hash(ev, sh);
    if sh.len >= 16 { ev.spec_hash.append(sh[..16]); }
    if !sdlc_emit_inbox(root_dir, ev, out_hash) { err_out.append("inbox emit failed"); return false; }
    if !sdlc_load_state(root_dir, st) { err_out.append("reload failed"); return false; }
    let _ = sdlc_append_episode(root_dir, "revive", id, sdlc_str(st, st.entities[idx].stage),
                                ev.status[..], if is_human { 3 } else { 0 },
                                ev.teach[..], st.active_charter.rev, st.mmr_root);
    return true;
}

// Shared entity status rollup helper (`sdlc_format_status` + `sdlc_format_stats`).
struct SdlcEntityCounts {
    done:     i64 = 0,
    in_prog:  i64 = 0,
    planned:  i64 = 0,
    killed:   i64 = 0,
    lessons:  i64 = 0,
    mut_surv: i64 = 0,
}

fn sdlc_count_entities(st: const SdlcState&) -> SdlcEntityCounts {
    var c = SdlcEntityCounts {};
    for e in st.entities {
        let ek = sdlc_str(st, e.kind);
        if ek == "LESSON" { c.lessons += 1; continue; }
        if ek == "CHARTER" || ek == "FRICTION" { continue; }
        let s = sdlc_str(st, e.status);
        if s == "MERGED" { c.done += 1; }
        else if s == "CLAIMED" || s == "IMPL_SUBMITTED" || s == "VERIFIED" { c.in_prog += 1; }
        else if s == "KILLED" || s == "DROPPED" { c.killed += 1; }
        else { c.planned += 1; }
        if e.mutants > 0 { c.mut_surv += e.mutants; }
    }
    return c;
}

// `53C-REGIMES-EPOCH-IMMUNE`: Ranks `VERIFIED`/`MERGED` REQs whose `verify_epoch < since_epoch`
// by `dep_blast_radius * (1 + rework) * (1 + friction_hits)` for retroactive `gmem sdlc reeval` sweeps!
fn sdlc_reeval_candidates(st: const SdlcState&, since_epoch: i64,
                          out_idxs: i64[>..]&, out_scores: i64[>..]&) {
    out_idxs.clear();
    out_scores.clear();
    let n = st.entities.len;
    if n == 0 || since_epoch <= 0 { return; }

    var dep_g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    let has_g = sdlc_build_dep_csr(st, dep_g, gs);
    // Reverse graph via canonical `csr::csr_transpose`: `u -> v` means `v` depends on `u` (blast radius of `u`).
    var rev_g = csr::CsrSlice<u32> {};
    var rgs = csr::GraphScratch {};
    if has_g { csr::csr_transpose(dep_g, rev_g, rgs); }
    let has_rev = has_g;
    var cone: u32[>..] = [];
    let empty_stop: u8[0] = [];

    // Pre-collect open `FRICTION` indices once (`O(N)` instead of `O(N^2)`).
    var open_frics: i64[>..] = [];
    for j in 0..n {
        let fe = st.entities[j];
        if sdlc_str(st, fe.kind) != "FRICTION" { continue; }
        let fs = sdlc_str(st, fe.status);
        if fs == "MERGED" || fs == "KILLED" || fs == "DROPPED" { continue; }
        open_frics.push(j);
    }

    for i in 0..n {
        let e = st.entities[i];
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if es != "VERIFIED" && es != "MERGED" { continue; }
        if e.verify_epoch >= since_epoch { continue; }
        var blast: i64 = 1;
        if has_rev {
            let seed: u32[1] = [i as! u32];
            csr::csr_bfs_cone(rev_g, rgs, seed[..], empty_stop[..], cone);
            blast = if cone.len > 0 { cone.len } else { 1 };
        }
        let eid = sdlc_str(st, e.id);
        let econe = sdlc_str(st, e.cone);
        var fhits: i64 = 0;
        for fi in open_frics {
            let fe = st.entities[fi];
            let fsum = sdlc_str(st, fe.summary);
            let ftit = sdlc_str(st, fe.title);
            if (eid.len > 0 && (find_bytes(fsum, eid) >= 0 || find_bytes(ftit, eid) >= 0)) ||
               (econe.len > 0 && (find_bytes(fsum, econe) >= 0 || find_bytes(ftit, econe) >= 0)) {
                fhits += 1;
            }
        }
        let stale_w: i64 = if e.verify_stale { 3 } else { 1 };
        let score = blast * (1 + e.rework) * (1 + fhits) * stale_w;
        out_idxs.push(i);
        out_scores.push(score);
    }
    // Insertion sort descending by score (stable by entity order).
    for i in 1..out_idxs.len {
        let ki = out_idxs[i];
        let ks = out_scores[i];
        var j = i - 1;
        while j >= 0 && out_scores[j] < ks {
            out_idxs[j + 1] = out_idxs[j];
            out_scores[j + 1] = out_scores[j];
            j -= 1;
        }
        out_idxs[j + 1] = ki;
        out_scores[j + 1] = ks;
    }
}

// Collects open Z3 `unknown` friction hotspots (`top <= 5`) for `gmem sdlc status`.
fn sdlc_collect_z3_unknown_top5(st: const SdlcState&, out_idxs: i64[>..]&) {
    out_idxs.clear();
    for i in 0..st.entities.len {
        let e = st.entities[i];
        if sdlc_str(st, e.kind) != "FRICTION" { continue; }
        let es = sdlc_str(st, e.status);
        if es == "MERGED" || es == "KILLED" || es == "DROPPED" { continue; }
        let tit = sdlc_str(st, e.title);
        let sum = sdlc_str(st, e.summary);
        if find_bytes(tit, "Z3_UNKNOWN") >= 0 || find_bytes(sum, "Z3_UNKNOWN") >= 0 ||
           find_bytes(tit, "[z3]") >= 0 {
            out_idxs.push(i);
            if out_idxs.len >= 5 { break; }
        }
    }
}

// ---- Compact 15-Line Status Board (`gmem sdlc status`) ----

fn sdlc_format_status(st: const SdlcState&, as_json: bool, out: u8[>..]&) {
    out.clear();
    let cnt = sdlc_count_entities(st);
    let next_i = sdlc_pick_next_contracted(st);
    let cur_ep = cas::VERIFIER_EPOCH;
    var stale_ep: i64 = 0;
    for e in st.entities {
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if (es == "VERIFIED" || es == "MERGED") && e.verify_epoch < cur_ep { stale_ep += 1; }
    }
    var z3_top: i64[>..] = [];
    sdlc_collect_z3_unknown_top5(st, z3_top);
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(st.mmr_root, mmr_hx);
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"status\",\"events\":", st.events_total,
               ",\"mmr\":\"", mmr_hx[..16], "\",\"charter_rev\":", st.active_charter.rev,
               ",\"verifier_epoch\":", cur_ep, ",\"stale_epoch\":", stale_ep,
               ",\"done\":", cnt.done, ",\"in_progress\":", cnt.in_prog, ",\"planned\":", cnt.planned,
               ",\"friction\":", st.open_c0_friction, ",\"killed\":", cnt.killed,
               ",\"lessons\":", cnt.lessons, ",\"conflicts\":", st.conflict_count,
               ",\"unverified_done\":", st.unverified_done, ",\"killed_revival\":", st.killed_revival,
               ",\"wip_claimed\":", st.wip_claimed, ",\"max_wip\":", st.active_charter.max_wip,
               ",\"wip_verify\":", st.wip_verify_queue, ",\"max_verify\":", st.active_charter.max_vq,
               ",\"z3_unknown_top5\":[");
        for zi in 0..z3_top.len {
            if zi > 0 { out.push(','); }
            json::format_string(out, sdlc_str(st, st.entities[z3_top[zi]].title));
        }
        out.append("],\"next\":");
        if next_i >= 0 { json::format_string(out, sdlc_str(st, st.entities[next_i].id)); }
        else { out.append("null"); }
        out.append("}\n");
        return;
    }
    format(out, "gmem sdlc status (rev=", st.active_charter.rev, " mmr=", mmr_hx[..12],
           " events=", st.events_total, " vepoch=", cur_ep, " stale=", stale_ep, ")\n");
    format(out, "  DONE=", cnt.done, "  IN_PROG=", cnt.in_prog, "  PLANNED=", cnt.planned,
           "  FRICTION=", st.open_c0_friction, "  KILLED=", cnt.killed, "  LESSONS=", cnt.lessons, "\n");
    format(out, "  TOC WIP: claimed=", st.wip_claimed, "/", st.active_charter.max_wip,
           " verify=", st.wip_verify_queue, "/", st.active_charter.max_vq,
           "  conflicts=", st.conflict_count, "  unverified_done=", st.unverified_done, "\n");
    if z3_top.len > 0 {
        out.append("  Z3_UNKNOWN top-5:\n");
        for zi in 0..z3_top.len {
            let ze = st.entities[z3_top[zi]];
            format(out, "    - ", sdlc_str(st, ze.id), ": ", sdlc_str(st, ze.title), "\n");
        }
    }
    if next_i >= 0 {
        let ne = st.entities[next_i];
        format(out, "  NEXT: [", sdlc_str(st, ne.id), "] (", sdlc_str(st, ne.stage),
               ", cone=", sdlc_str(st, ne.cone), ") ", sdlc_str(st, ne.title), "\n");
    }
    var shown: i64 = 0;
    for e in st.entities {
        if shown >= 10 { break; }
        if sdlc_str(st, e.kind) != "REQ" { continue; }
        let es = sdlc_str(st, e.status);
        if es == "MERGED" || es == "KILLED" || es == "DROPPED" { continue; }
        format(out, "  - ", sdlc_str(st, e.id), " [", es, "] ", sdlc_str(st, e.title), "\n");
        shown += 1;
    }
}

// Shared episode counter reused by `sdlc_format_stats` and `gmem sdlc close-digest`.
fn sdlc_count_episodes(root_dir: const u8[:], ep_total: i64&, teach_t3: i64&) {
    ep_total = 0;
    teach_t3 = 0;
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return; }
    var ep_dir: u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    if is_dir(ep_dir[..]) {
        var listing: u8[>..] = [];
        if list_dir(ep_dir[..], listing) {
            var fp:   u8[>..] = [];
            var fbuf: u8[>..] = [];
            each_split(listing[..], '\n') { nm_raw =>
                let nm = trim(nm_raw);
                if ends_with(nm, ".jsonl") {
                    fp.clear(); fs::join(fp, ep_dir[..], nm);
                    fbuf.clear();
                    if read_file(fp[..], fbuf) {
                        each_split(fbuf[..], '\n') { ln =>
                            let tr = trim(ln);
                            if tr.len >= 2 && tr[0] == '{' {
                                ep_total += 1;
                                if find(tr, "\"steer_tier\":3,") >= 0 || find(tr, "\"steer_tier\":3}") >= 0 {
                                    teach_t3 += 1;
                                }
                            }
                        };
                    }
                }
            };
        }
    }
}

// `53A-STATS`: Live SDLC & Meta-Learning Telemetry Dashboard (`gmem sdlc stats`).
fn sdlc_format_stats(root_dir: const u8[:], st: const SdlcState&, as_json: bool, out: u8[>..]&) {
    out.clear();
    let cnt = sdlc_count_entities(st);
    var ep_total: i64 = 0;
    var teach_t3: i64 = 0;
    sdlc_count_episodes(root_dir, ep_total, teach_t3);
    var ahx: u8[>..] = [];
    let _ = sdlc_agents_prose_hash(root_dir, ahx);
    var ctxt: u8[>..] = [];
    let impl_tok = sdlc_format_charter_slice(st, "implementor", ahx[..], ctxt);
    let res_tok = sdlc_format_charter_slice(st, "researcher", ahx[..], ctxt);
    let wake_tok = max(impl_tok, res_tok);
    var ls = LeaderboardSummary {};
    sdlc_leaderboard_compute(root_dir, "", ls);
    let max_savi = max(ls.savi_k, max(ls.savi_c, ls.savi_m));
    let best_mdl = max(ls.gain_k, max(ls.gain_c, ls.gain_m));
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"stats\",\"charter_rev\":", st.active_charter.rev,
               ",\"done\":", cnt.done, ",\"in_progress\":", cnt.in_prog, ",\"planned\":", cnt.planned,
               ",\"killed\":", cnt.killed, ",\"lessons\":", cnt.lessons, ",\"mutant_survivors\":", cnt.mut_surv,
               ",\"episodes\":", ep_total, ",\"teach_tier3\":", teach_t3,
               ",\"wake_charter_tok\":", wake_tok, ",\"wake_charter_cap\":195,\"wake_budget_tok\":512",
               ",\"shadow_pre_seals\":", ls.n_pre, ",\"shadow_post_seals\":", ls.n_post,
               ",\"max_savi_wealth\":");
        json::format_number(out, max_savi);
        out.append(",\"best_mdl_gain\":");
        json::format_number(out, best_mdl);
        out.append("}\n");
        return;
    }
    format(out, "gmem sdlc stats (charter_rev=", st.active_charter.rev, " events=", st.events_total, ")\n",
           "  QUEUE:    DONE=", cnt.done, " IN_PROG=", cnt.in_prog, " PLANNED=", cnt.planned,
           " KILLED=", cnt.killed, " LESSONS=", cnt.lessons, " MUTANT_SURVIVORS=", cnt.mut_surv, "\n",
           "  EPISODES: live=", ep_total, " steer_tier3_teach=", teach_t3,
           " wake_charter=", wake_tok, "/195 tok (budget=512)\n",
           "  SHADOW:   pre=", ls.n_pre, " post=", ls.n_post,
           " max_savi_wealth=", max_savi, " best_mdl_gain=", best_mdl, "\n");
}

// `54A-PARALLEL-SWARM-READY`: Swarm parallel velocity & contention telemetry (`gmem sdlc stats --velocity`).
fn sdlc_format_velocity(root_dir: const u8[:], as_json: bool, out: u8[>..]&) {
    out.clear();
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return; }
    var n_lands:  i64     = 0; var n_pass: i64 = 0; var n_conf: i64 = 0;
    var sum_wall: i64     = 0; var sum_wait: i64 = 0; var sum_k: i64 = 0;
    var n_cpp:    i64     = 0; var n_goose: i64 = 0; var n_gpu: i64 = 0;
    var ep_dir:   u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    if is_dir(ep_dir[..]) {
        var listing: u8[>..] = [];
        if list_dir(ep_dir[..], listing) {
            var fp: u8[>..] = []; var fbuf: u8[>..] = []; var tmp: u8[>..] = [];
            each_split(listing[..], '\n') { nm_raw =>
                let nm = trim(nm_raw);
                if ends_with(nm, ".jsonl") {
                    fp.clear(); fs::join(fp, ep_dir[..], nm);
                    fbuf.clear();
                    if read_file(fp[..], fbuf) {
                        each_split(fbuf[..], '\n') { ln =>
                            let tr = trim(ln);
                            if tr.len >= 2 && tr[0] == '{' && find_bytes(tr, "\"op\":\"swarm_land\"") >= 0 {
                                var jr = json::reader(tr);
                                var verd: u8[>..] = []; var ln_s: u8[>..] = [];
                                var ws:   i64     = 0; var wt: i64 = 0; var ak: i64 = 1;
                                json::each_member(jr) { k =>
                                    if k == "verdict" && json::peek(jr) == '"' { tmp.clear(); verd.clear(); verd.append(json::read_string(jr, tmp)); }
                                    else if k == "lane" && json::peek(jr) == '"' { tmp.clear(); ln_s.clear(); ln_s.append(json::read_string(jr, tmp)); }
                                    else if k == "wall_s" { ws = json::read_int(jr); }
                                    else if k == "wait_s" { wt = json::read_int(jr); }
                                    else if k == "active_k" { ak = json::read_int(jr); }
                                    else { json::skip(jr); }
                                };
                                if json::finish(jr) {
                                    n_lands += 1;
                                    if verd[..] == "PASS" { n_pass += 1; } else { n_conf += 1; }
                                    if ws > 0 { sum_wall += ws; }
                                    if wt > 0 { sum_wait += wt; }
                                    sum_k += max(1, ak);
                                    if ln_s[..] == "cpp" { n_cpp += 1; }
                                    else if ln_s[..] == "gpu" { n_gpu += 1; }
                                    else { n_goose += 1; }
                                }
                            }
                        };
                    }
                }
            };
        }
    }
    let avg_wall: f64 = if n_lands > 0 { (sum_wall as f64) / n_lands } else { 0.0 };
    let avg_wait: f64 = if n_lands > 0 { (sum_wait as f64) / n_lands } else { 0.0 };
    let avg_k:    f64 = if n_lands > 0 { (sum_k as f64) / n_lands } else { 1.0 };
    let conf_pct: f64 = if n_lands > 0 { n_conf * 100.0 / n_lands } else { 0.0 };
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"velocity\",\"lands\":", n_lands,
               ",\"pass\":", n_pass, ",\"conflicts\":", n_conf,
               ",\"lanes\":{\"cpp\":", n_cpp, ",\"goose\":", n_goose, ",\"gpu\":", n_gpu, "}",
               ",\"avg_wall_s\":"); json::format_number(out, avg_wall);
        out.append(",\"avg_wait_s\":"); json::format_number(out, avg_wait);
        out.append(",\"avg_active_k\":"); json::format_number(out, avg_k);
        out.append(",\"conflict_pct\":"); json::format_number(out, conf_pct);
        out.append("}\n");
    } else {
        format(out, "  VELOCITY: lands=", n_lands, " (pass=", n_pass, " conflicts=", n_conf,
               " ", conf_pct, "%) avg_k=", avg_k, " avg_wall=", avg_wall, "s avg_wait=", avg_wait,
               "s lanes=[cpp=", n_cpp, " goose=", n_goose, " gpu=", n_gpu, "]\n");
    }
}

// ============================================================================
// Stage 54A (`54A-SDLC-DOCTOR-AND-WT-SLOTS`): Zero-LLM Swarm Self-Healing Core
//   1. O(1) Bounded PR #1 Fences (`pr-live`, `pr-recent`, `pr-queue`) + 22KB warn + auto-shrink
//   2. Clock-Skew Safe TTL, `.work/` Protected-Slot & `wt_w{1..3}` Slot Validators
//   3. `<0.1 ms` `STALE_BIN` Detector (Warn-Only, NEVER self-overwrites running `.exe`!)
//   4. Amortized Post-Lock CAS GC Stamp (`cas_gc.stamp`: every 4 lands or 60m, 1.5G->1G)
// ============================================================================

const PR_BODY_WARN_BYTES:      i64 = 22000;
const PR_BODY_MAX_BYTES:       i64 = 25000;
const CAS_GC_HIGH_WATER_BYTES: i64 = 1610612736; // 1.5 GiB
const CAS_GC_DEFAULT_EVERY_N:  i64 = 4;
const CAS_GC_DEFAULT_INTERVAL: i64 = 3600;       // 60 minutes

// Clock-skew safe stale-mtime predicate: future timestamps (`mtime_ns >= now_ns`) are NEVER stale!
pure fn sdlc_is_stale_mtime_ns(mtime_ns: i64, now_ns: i64, ttl_ns: i64) -> bool {
    if mtime_ns <= 0 || now_ns <= 0 || ttl_ns <= 0 { return false; }
    if mtime_ns >= now_ns { return false; }
    return (now_ns - mtime_ns) >= ttl_ns;
}

// Protected `.work/` entries that `doctor --fix` / `wt prune` MUST NEVER sweep!
pure fn sdlc_is_protected_work_entry(name: const u8[:]) -> bool {
    if name.len == 0 || name == "." || name == ".." { return true; }
    if starts_with(name, "wt_") || starts_with(name, "goose_home") { return true; }
    return false;
}

// Normalizes and validates warm worktree slot names strictly to `w1`, `w2`, or `w3` (0 path traversal!).
fn sdlc_normalize_wt_slot(raw: const u8[:], out_slot: u8[>..]&) -> bool {
    out_slot.clear();
    if raw == "w1" || raw == "1" { out_slot.append("w1"); return true; }
    if raw == "w2" || raw == "2" { out_slot.append("w2"); return true; }
    if raw == "w3" || raw == "3" { out_slot.append("w3"); return true; }
    return false;
}

// Returns the most recently `MERGED` REQ ticket ID (by HLC DESC), or empty if none.
fn sdlc_latest_merged_id(st: const SdlcState&, out_id: u8[>..]&) {
    out_id.clear();
    var best_i: i64 = -1;
    var best_h: u64 = 0;
    for i in 0..st.entities.len {
        let e = st.entities[i];
        if sdlc_str(st, e.kind) != "REQ" || sdlc_str(st, e.status) != "MERGED" { continue; }
        if best_i < 0 || e.hlc > best_h || (e.hlc == best_h && i > best_i) {
            best_i = i;
            best_h = e.hlc;
        }
    }
    if best_i >= 0 { out_id.append(sdlc_str(st, st.entities[best_i].id)); }
}

// Truncates `s` to at most `max_len` bytes without splitting a multi-byte UTF-8 sequence (reuses `utf8_floor_cut`).
fn sdlc_append_trunc_utf8(out: u8[>..]&, s: const u8[:], max_len: i64) {
    if max_len <= 0 || s.len == 0 { return; }
    if s.len <= max_len { out.append(s); return; }
    let n = utf8_floor_cut(s, max_len);
    if n > 0 { out.append(s[..n]); }
    out.append("...");
}

fn sdlc_render_pr_live(st: const SdlcState&, head_sha: const u8[:], latest_id: const u8[:], out: u8[>..]&) {
    out.clear();
    let cnt = sdlc_count_entities(st);
    var mmr_hx: u8[>..] = [];
    blake3::to_hex(st.mmr_root, mmr_hx);
    let mmr12: const u8[:] = if mmr_hx.len >= 12 { mmr_hx[..12] } else { mmr_hx[..] };
    let sha_s: const u8[:] = if head_sha.len > 0 { head_sha } else { "local" };
    var lat_buf: u8[>..] = [];
    if latest_id.len > 0 { lat_buf.append(latest_id); } else { sdlc_latest_merged_id(st, lat_buf); }
    let lat_s: const u8[:] = if lat_buf.len > 0 { lat_buf[..] } else { "none" };
    format(out, "> **Live Status (`fork` @ `", sha_s, "`)**: ",
           "**`", cnt.done, " DONE`** · **`", cnt.in_prog, " IN_PROG`** · **`", cnt.planned, " PLANNED`** · ",
           "WIP `", st.wip_claimed, "/", st.active_charter.max_wip, "` · ",
           "Latest landing: **`", lat_s, "`** (`mmr=", mmr12, "`).");
}

fn sdlc_render_pr_recent(st: const SdlcState&, max_n: i64, out: u8[>..]&) {
    out.clear();
    if max_n <= 0 { return; }
    var idxs: i64[>..] = [];
    for i in 0..st.entities.len {
        let e = st.entities[i];
        if sdlc_str(st, e.kind) == "REQ" && sdlc_str(st, e.status) == "MERGED" {
            idxs.push(i);
        }
    }
    // Partial selection sort for top-`max_n` by `(hlc DESC, idx DESC)` — O(N * max_n), max_n <= 8.
    let take = min(max_n, idxs.len);
    for k in 0..take {
        var best = k;
        for j in (k + 1)..idxs.len {
            let eb = st.entities[idxs[best]];
            let ej = st.entities[idxs[j]];
            if ej.hlc > eb.hlc || (ej.hlc == eb.hlc && idxs[j] > idxs[best]) { best = j; }
        }
        if best != k { let t = idxs[k]; idxs[k] = idxs[best]; idxs[best] = t; }
    }
    if take == 0 {
        out.append("- *(no merged landings yet)*");
        return;
    }
    for k in 0..take {
        if k > 0 { out.push('\n'); }
        let e = st.entities[idxs[k]];
        format(out, "- **`", sdlc_str(st, e.id), "`** (`", sdlc_str(st, e.stage), "`): ");
        sdlc_append_trunc_utf8(out, sdlc_str(st, e.title), 110);
    }
}

fn sdlc_render_pr_queue(st: const SdlcState&, max_k: i64, out: u8[>..]&) {
    out.clear();
    if max_k <= 0 { return; }
    var picks: i64[>..] = [];
    sdlc_pick_disjoint_top_k(st, max_k, "", true, picks);
    if picks.len == 0 {
        out.append("- *(active contracted queue drained)*");
        return;
    }
    for i in 0..picks.len {
        if i > 0 { out.push('\n'); }
        let e = st.entities[picks[i]];
        let ln = sdlc_infer_lane(sdlc_str(st, e.cone));
        format(out, "- **`", sdlc_str(st, e.id), "`** (`", sdlc_str(st, e.stage), "`, `", ln, "`): ");
        sdlc_append_trunc_utf8(out, sdlc_str(st, e.title), 100);
    }
}

// O(1) bounded PR #1 fenced-block updater:
//   - Always updates mandatory `<!-- gfork:pr-live:start/end -->` (fail-closed if missing/malformed!).
//   - Optionally updates `<!-- gfork:pr-recent:start/end -->` & `<!-- gfork:pr-queue:start/end -->` when present
//     (fail-closed if only half of any fence pair exists!).
//   - Auto-shrinks rolling `(recent, queue)` budgets `(8,8) -> (5,6) -> (3,4)` if body exceeds 25,000 B.
//   - Sets `out_warn_22kb = true` whenever final body exceeds 22,000 B (`PR_BUDGET_WARN`).
fn sdlc_apply_pr_fences(raw_body: const u8[:], st: const SdlcState&, head_sha: const u8[:],
                        latest_id: const u8[:], out_body: u8[>..]&,
                        out_warn_22kb: bool&, err_out: u8[>..]&) -> bool {
    out_body.clear();
    out_warn_22kb = false;
    err_out.clear();
    var lf_in: u8[>..] = [];
    for bi in 0..raw_body.len {
        if raw_body[bi] != '\r' { lf_in.push(raw_body[bi]); }
    }
    let live_s = "<!-- gfork:pr-live:start -->";
    let live_e = "<!-- gfork:pr-live:end -->";
    let rec_s = "<!-- gfork:pr-recent:start -->";
    let rec_e = "<!-- gfork:pr-recent:end -->";
    let q_s = "<!-- gfork:pr-queue:start -->";
    let q_e = "<!-- gfork:pr-queue:end -->";

    let has_rec_s = find_bytes(lf_in[..], rec_s) >= 0;
    let has_rec_e = find_bytes(lf_in[..], rec_e) >= 0;
    if has_rec_s != has_rec_e {
        err_out.append("unpaired pr-recent fence sentinel");
        return false;
    }
    let has_q_s = find_bytes(lf_in[..], q_s) >= 0;
    let has_q_e = find_bytes(lf_in[..], q_e) >= 0;
    if has_q_s != has_q_e {
        err_out.append("unpaired pr-queue fence sentinel");
        return false;
    }

    var live_blk: u8[>..] = [];
    sdlc_render_pr_live(st, head_sha, latest_id, live_blk);
    var base_doc: u8[>..] = [];
    if !sdlc_replace_fenced_block(lf_in[..], live_s, live_e, live_blk[..], base_doc, err_out) {
        return false;
    }

    let rec_caps: i64[3] = [8, 5, 3];
    let q_caps:   i64[3] = [8, 6, 4];
    var cand: u8[>..] = [];
    var mid:  u8[>..] = [];
    var rblk: u8[>..] = [];
    var qblk: u8[>..] = [];
    let n_tries: i64 = if has_rec_s || has_q_s { 3 } else { 1 };
    for ti in 0..n_tries {
        cand.clear();
        cand.append(base_doc[..]);
        if has_rec_s {
            sdlc_render_pr_recent(st, rec_caps[ti], rblk);
            mid.clear();
            if !sdlc_replace_fenced_block(cand[..], rec_s, rec_e, rblk[..], mid, err_out) { return false; }
            cand.clear();
            cand.append(mid[..]);
        }
        if has_q_s {
            sdlc_render_pr_queue(st, q_caps[ti], qblk);
            mid.clear();
            if !sdlc_replace_fenced_block(cand[..], q_s, q_e, qblk[..], mid, err_out) { return false; }
            cand.clear();
            cand.append(mid[..]);
        }
        if cand.len <= PR_BODY_MAX_BYTES || ti == n_tries - 1 {
            var verr: u8[>..] = [];
            if !sdlc_validate_pr_body(cand[..], verr) {
                err_out.clear();
                err_out.append(verr[..]);
                return false;
            }
            out_body.append(cand[..]);
            out_warn_22kb = out_body.len > PR_BODY_WARN_BYTES;
            return true;
        }
    }
    return false;
}

// `<0.1 ms` `STALE_BIN` detector: compares `bin_path` mtime against core `gmem` source files under `sroot`.
// Strictly clock-skew safe (ignores future timestamps) and WARN-ONLY (never overwrites running `.exe`!).
fn sdlc_check_stale_bin(root_dir: const u8[:], bin_path: const u8[:], out_msg: u8[>..]&) -> bool {
    out_msg.clear();
    if bin_path.len == 0 { return false; }
    var bsz: i64 = 0; var bmt: i64 = 0; var bkd: u8 = 0;
    if !stat_raw(bin_path, bsz, bmt, bkd) || bkd != 1 || bmt <= 0 { return false; }
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    let now_ns = time_ns();
    let srcs: (const u8[:])[4] = [
        "tools/cli/gmem.goose",
        "packages/gfork_mem/sdlc.goose",
        "packages/gfork_mem/sdlc_meta.goose",
        "packages/gfork_mem/sdlc_sm.goose",
    ];
    var newest_mt: i64     = bmt;
    var newest_i:  i64     = -1;
    var fp:        u8[>..] = [];
    for i in 0..4 {
        fp.clear();
        fs::join(fp, sroot[..], srcs[i]);
        var ssz: i64 = 0; var smt: i64 = 0; var skd: u8 = 0;
        if stat_raw(fp[..], ssz, smt, skd) && skd == 1 && smt > 0 {
            // Clock-skew guard (overflow-free subtraction): ignore files stamped >60s in the future.
            if now_ns > 0 && smt > now_ns && (smt - now_ns) > 60000000000 { continue; }
            if smt > bmt && (smt - bmt) > 2000000000 && smt > newest_mt {
                newest_mt = smt;
                newest_i = i;
            }
        }
    }
    if newest_i < 0 { return false; }
    let age_min = max(1, (newest_mt - bmt) / 60000000000);
    format(out_msg, "[gmem STALE_BIN] ", bin_path, " is ~", age_min, "m older than ", srcs[newest_i],
           " (rebuild -> build_win/gmem.new.exe & swap; never overwrite running .exe)");
    return true;
}

// Reads `.gfork/local/cas_gc.stamp` (`lands=<n>\tts_ns=<ns>`) and decides whether amortized CAS GC is due.
// Clock-skew safe: future `prev_ts >= now_ns` never triggers a spurious time-based GC!
fn sdlc_cas_gc_should_run(root_dir: const u8[:], every_n: i64, interval_s: i64,
                          out_next_lands: i64&, out_prev_ts: i64&) -> bool {
    out_next_lands = 1;
    out_prev_ts = 0;
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var sp: u8[>..] = [];
    fs::join(sp, sroot[..], ".gfork/local/cas_gc.stamp");
    var raw:        u8[>..] = [];
    var prev_lands: i64     = 0;
    var prev_ts:    i64     = 0;
    var has_stamp = false;
    if read_file(sp[..], raw) && raw.len > 0 {
        each_split(trim(raw[..]), '\t') { tok =>
            if starts_with(tok, "lands=") {
                let v, ok = parse_int(tok[6..]);
                if ok && v >= 0 { prev_lands = v; has_stamp = true; }
            } else if starts_with(tok, "ts_ns=") {
                let v, ok = parse_int(tok[6..]);
                if ok && v > 0 { prev_ts = v; }
            }
        };
    }
    let next_lands = prev_lands + 1;
    out_next_lands = next_lands;
    out_prev_ts = prev_ts;
    let lim_n = max(1, every_n);
    if !has_stamp || next_lands >= lim_n { return true; }
    let now_ns = time_ns();
    return sdlc_is_stale_mtime_ns(prev_ts, now_ns, max(1, interval_s) * 1000000000);
}

fn sdlc_cas_gc_mark(root_dir: const u8[:], lands: i64, ts_ns: i64) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot[..], ".gfork/local");
    if !fs::make_dirs(ldir[..]) { return false; }
    var sp: u8[>..] = [];
    fs::join(sp, ldir[..], "cas_gc.stamp");
    var buf: u8[>..] = [];
    let eff_ts = if ts_ns > 0 { ts_ns } else { time_ns() };
    format(buf, "lands=", max(0, lands), "\tts_ns=", eff_ts, "\n");
    return write_file_atomic(sp[..], buf[..]);
}
