// Stage 38B F3 + Stage 47B (`CP-166`): Unified Pure-Goose BLAKE3-256 Content-Addressed Storage (`cas.v2`).
// Matches C++ `src/cas.h` (`goose::cas`) BYTE-FOR-BYTE:
//   - Discovery:      GFORK_STORE -> GOOSE_CAS_DIR -> nearest ancestor `.gfork/store.v1` from dir(hint) then cwd ->
//                     $GOOSE_HOME/cas -> ~/.goose/cas -> ./.goose/cas
//   - Key derivation: BLAKE3("cas.v2" || u64le(len(domain)) || domain || u64le(len(p_i)) || p_i ...)
//   - Object layout:  `<cas_base>/<aa>/<hex>[.<ext>]`
//   - Atomic publish: write temp `.tmp.<pid>` beside target + atomic `rename_file`.
import std, os, fs, blake3, dictionary, json;

namespace cas;

fn normalize_base(out: u8[>..]&) {
    for i in 0..out.len {
        if out[i] == '\\' { out[i] = '/'; }
    }
    while out.len > 1 && out[out.len - 1] == '/' {
        if out.len == 3 && out[1] == ':' { break; }
        let _ = out.pop();
    }
    // Lexically collapse `/./` and `/seg/../` segments so `commondir: ../..` matches `std::filesystem::lexically_normal`!
    if find_bytes(out[..], "/..") >= 0 || find_bytes(out[..], "/.") >= 0 || out[..] == "." || out[..] == ".." {
        var prefix: u8[>..] = [];
        var pos: i64 = 0;
        if out.len >= 2 && out[1] == ':' {
            prefix.append(out[..2]);
            pos = 2;
            if pos < out.len && out[pos] == '/' { prefix.push('/'); pos += 1; }
        } else if out.len > 0 && out[0] == '/' {
            prefix.push('/');
            pos = 1;
        }
        var seg_s: i64[>..] = [];
        var seg_e: i64[>..] = [];
        while pos < out.len {
            while pos < out.len && out[pos] == '/' { pos += 1; }
            if pos >= out.len { break; }
            let st = pos;
            while pos < out.len && out[pos] != '/' { pos += 1; }
            let seg = out[st..pos];
            if seg == "." { continue; }
            if seg == ".." {
                if seg_s.len > 0 {
                    let ps = seg_s[seg_s.len - 1];
                    let pe = seg_e[seg_e.len - 1];
                    if out[ps..pe] != ".." {
                        let _ = seg_s.pop();
                        let _ = seg_e.pop();
                        continue;
                    }
                } else if prefix.len > 0 {
                    continue; // Discard `..` above absolute root (`/` or `C:/`)
                }
            }
            seg_s.push(st);
            seg_e.push(pos);
        }
        var rebuilt: u8[>..] = [];
        rebuilt.append(prefix[..]);
        if prefix.len == 0 && seg_s.len == 0 {
            rebuilt.push('.');
        } else {
            for k in 0..seg_s.len {
                if k > 0 { rebuilt.push('/'); }
                rebuilt.append(out[seg_s[k]..seg_e[k]]);
            }
        }
        out.clear();
        out.append(rebuilt[..]);
        while out.len > 1 && out[out.len - 1] == '/' {
            if out.len == 3 && out[1] == ':' { break; }
            let _ = out.pop();
        }
    }
}

pure fn is_abs_path(p: const u8[:]) -> bool {
    if p.len == 0 { return false; }
    if p[0] == '/' || p[0] == '\\' { return true; }
    return p.len >= 3 && p[1] == ':' && (p[2] == '/' || p[2] == '\\');
}

fn trim_path_line(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' ||
                    s[b - 1] == '\n' || s[b - 1] == '/' || s[b - 1] == '\\') {
        b -= 1;
    }
    return s[a..b];
}

fn resolve_rel_dir(base_dir_p: const u8[:], rel_or_abs: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if rel_or_abs.len == 0 { return false; }
    var joined: u8[>..] = [];
    if is_abs_path(rel_or_abs) {
        joined.append(rel_or_abs);
    } else {
        fs::join(joined, base_dir_p, rel_or_abs);
    }
    if !fs::abs(out, joined[..]) {
        out.clear();
        out.append(joined[..]);
    }
    normalize_base(out);
    return out.len > 0;
}

// Mirrors `src/cas.h:35-72`: if `<cur>/.git` is a git worktree pointer file (`gitdir: ...`),
// resolve `commondir` (or `../worktrees/<name>` fallback) so worktrees share the main repo's `.gfork/cas`.
fn resolve_worktree_main_repo(cur_dir: const u8[:], out_main: u8[>..]&) -> bool {
    out_main.clear();
    var dotgit: u8[>..] = [];
    fs::join(dotgit, cur_dir, ".git");
    if !file_exists(dotgit[..]) || is_dir(dotgit[..]) { return false; }
    var gd_text: u8[>..] = [];
    if !read_file(dotgit[..], gd_text) || gd_text.len == 0 { return false; }
    let pos = find_bytes(gd_text[..], "gitdir:");
    if pos < 0 { return false; }
    let after = gd_text[pos + 7..];
    let nl = find_byte(after, '\n');
    let gd = trim_path_line(if nl >= 0 { after[..nl] } else { after });
    if gd.len == 0 { return false; }
    var gp: u8[>..] = [];
    if !resolve_rel_dir(cur_dir, gd, gp) { return false; }
    var cd_path: u8[>..] = [];
    fs::join(cd_path, gp[..], "commondir");
    var cdir_raw: u8[>..] = [];
    if file_exists(cd_path[..]) && !is_dir(cd_path[..]) && read_file(cd_path[..], cdir_raw) {
        let cnl = find_byte(cdir_raw[..], '\n');
        let cdir = trim_path_line(if cnl >= 0 { cdir_raw[..cnl] } else { cdir_raw[..] });
        if cdir.len > 0 {
            var common_git: u8[>..] = [];
            if resolve_rel_dir(gp[..], cdir, common_git) {
                let mr = fs::dir(common_git[..]);
                if mr.len > 0 {
                    out_main.append(mr);
                    normalize_base(out_main);
                    return true;
                }
            }
        }
    }
    let gp_parent = fs::dir(gp[..]);
    if gp_parent.len > 0 && fs::base(gp_parent) == "worktrees" {
        let git_dir = fs::dir(gp_parent);
        let mr = fs::dir(git_dir);
        if mr.len > 0 {
            out_main.append(mr);
            normalize_base(out_main);
            return true;
        }
    }
    return false;
}

fn walk_up_gfork_store(start_path: const u8[:], out: u8[>..]&) -> bool {
    if start_path.len == 0 { return false; }
    var cur: u8[>..] = [];
    if !fs::abs(cur, start_path) {
        cur.clear();
        cur.append(start_path);
    }
    normalize_base(cur);
    if !is_dir(cur[..]) {
        let parent = fs::dir(cur[..]);
        if parent.len == 0 { return false; }
        var pcopy: u8[>..] = [];
        pcopy.append(parent);
        cur.clear();
        cur.append(pcopy[..]);
        normalize_base(cur);
    }
    var probe: u8[>..] = [];
    var wt_main: u8[>..] = [];
    for _ in 0..64 {
        if cur.len == 0 { break; }
        if resolve_worktree_main_repo(cur[..], wt_main) {
            probe.clear();
            fs::join(probe, wt_main[..], ".gfork/store.v1");
            if file_exists(probe[..]) {
                out.clear();
                fs::join(out, wt_main[..], ".gfork/cas");
                normalize_base(out);
                return true;
            }
        }
        probe.clear();
        fs::join(probe, cur[..], ".gfork/store.v1");
        if file_exists(probe[..]) {
            out.clear();
            fs::join(out, cur[..], ".gfork/cas");
            normalize_base(out);
            return true;
        }
        let parent = fs::dir(cur[..]);
        if parent.len == 0 || parent == cur[..] { break; }
        var next: u8[>..] = [];
        next.append(parent);
        normalize_base(next);
        if next[..] == cur[..] { break; }
        cur.clear();
        cur.append(next[..]);
    }
    return false;
}

// `53C-EXTERNAL-TUNE`: Zero-C++ cold-judge detection & isolated cold-spawn env builder.
// `is_cold_judge()` returns true when `GFORK_FINAL_COLD=1` or `GOOSE_NO_Z3_CACHE=1`.
fn is_final_cold_env() -> bool {
    var v: u8[>..] = [];
    return env("GFORK_FINAL_COLD", v) && v[..] == "1";
}

fn is_cold_judge() -> bool {
    if is_final_cold_env() { return true; }
    var v: u8[>..] = [];
    return env("GOOSE_NO_Z3_CACHE", v) && v[..] == "1";
}

// Builds NUL-delimited `KEY=VAL\0` env override block (for `proc::run_args` / `proc::spawn_ex`)
// forcing 100% cold misses across all 9 C++ & Goose CAS layers with 0 C++ changes.
fn format_cold_judge_env(empty_tmp_dir: const u8[:], out_env_nul: u8[>..]&) {
    out_env_nul.clear();
    out_env_nul.append("GFORK_STORE="); out_env_nul.push(0);
    out_env_nul.append("GOOSE_CAS_DIR="); out_env_nul.append(empty_tmp_dir); out_env_nul.push(0);
    out_env_nul.append("GOOSE_HOME="); out_env_nul.append(empty_tmp_dir); out_env_nul.push(0);
    out_env_nul.append("GOOSE_NO_Z3_CACHE=1"); out_env_nul.push(0);
    out_env_nul.append("GFORK_FINAL_COLD=1"); out_env_nul.push(0);
}

// CP-166 Universal BLAKE3 Gfork Store discovery (matches `src/cas.h::DiscoverStoreCasDir` identically).
fn discover_base_dir(hint_path: const u8[:], out: u8[>..]&) {
    out.clear();
    if env("GFORK_STORE", out) && out.len > 0 {
        normalize_base(out);
        var m1: u8[>..] = [];
        fs::join(m1, out[..], "store.v1");
        if file_exists(m1[..]) {
            out.append("/cas");
            return;
        }
        var m2: u8[>..] = [];
        fs::join(m2, out[..], ".gfork/store.v1");
        if file_exists(m2[..]) {
            out.append("/.gfork/cas");
            return;
        }
        out.append("/cas");
        return;
    }
    out.clear();
    if env("GOOSE_CAS_DIR", out) && out.len > 0 { normalize_base(out); return; }
    out.clear();
    if hint_path.len > 0 && walk_up_gfork_store(hint_path, out) { return; }
    var cur_cwd: u8[>..] = [];
    if cwd(cur_cwd) && cur_cwd.len > 0 && walk_up_gfork_store(cur_cwd[..], out) { return; }
    out.clear();
    if env("GOOSE_HOME", out) && out.len > 0 {
        normalize_base(out);
        out.append("/cas");
        return;
    }
    out.clear();
    #if TARGET_OS == "windows" {
        if env("USERPROFILE", out) && out.len > 0 { normalize_base(out); out.append("/.goose/cas"); return; }
        out.clear();
        if env("HOME", out) && out.len > 0 { normalize_base(out); out.append("/.goose/cas"); return; }
    } else {
        if env("HOME", out) && out.len > 0 { normalize_base(out); out.append("/.goose/cas"); return; }
        out.clear();
        if env("USERPROFILE", out) && out.len > 0 { normalize_base(out); out.append("/.goose/cas"); return; }
    }
    out.clear();
    out.append("./.goose/cas");
}

fn base_dir(out: u8[>..]&) {
    discover_base_dir("", out);
}

// Given a discovered `cas_base` (e.g. `<repo>/.gfork/cas`), returns `<repo>/.gfork` if `store.v1` exists there.
fn store_root_from_cas(cas_base: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var nb: u8[>..] = [];
    nb.append(cas_base);
    normalize_base(nb);
    if nb.len > 4 && nb[nb.len - 4..] == "/cas" {
        let parent = nb[..nb.len - 4];
        var marker: u8[>..] = [];
        fs::join(marker, parent, "store.v1");
        if file_exists(marker[..]) {
            out.append(parent);
            return true;
        }
    }
    return false;
}

const GFORK_GITIGNORE_DEFAULT: const u8[:] =
    "*\n!.gitignore\n!.gitattributes\n!store.v1\n!sdlc.jsonl\n!tla.json\n";
const GFORK_GITATTRIBUTES_DEFAULT: const u8[:] =
    "sdlc.jsonl text eol=lf merge=union\n";

// Extract strict hex `"store_id"` from `<store_dir>/store.v1` (zero extra imports!).
fn read_store_id_from_dir(store_dir: const u8[:], out_id: u8[>..]&) -> bool {
    out_id.clear();
    var sv: u8[>..] = [];
    fs::join(sv, store_dir, "store.v1");
    var raw: u8[>..] = [];
    if !read_file(sv[..], raw) || raw.len < 16 { return false; }
    let kp = find(raw[..], "\"store_id\"");
    if kp < 0 { return false; }
    var p = kp + 10;
    while p < raw.len && (raw[p] == ' ' || raw[p] == '\t' || raw[p] == '\r' || raw[p] == '\n') { p += 1; }
    if p >= raw.len || raw[p] != ':' { return false; }
    p += 1;
    while p < raw.len && (raw[p] == ' ' || raw[p] == '\t' || raw[p] == '\r' || raw[p] == '\n') { p += 1; }
    if p >= raw.len || raw[p] != '"' { return false; }
    p += 1;
    let start = p;
    while p < raw.len && raw[p] != '"' {
        let c = raw[p];
        let is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if !is_hex { return false; }
        p += 1;
    }
    if p >= raw.len || p <= start || (p - start) < 16 || (p - start) > 64 { return false; }
    out_id.append(raw[start..p]);
    return true;
}

// Single canonical bootstrapper for `<store_dir>/{store.v1,.gitignore,.gitattributes}` (used by store, tla init, gmem).
// Returns `(created_or_upgraded, ok)`.
fn ensure_gfork_store(store_dir: const u8[:], write_git_files: bool, out_id: u8[>..]&) -> bool, bool {
    out_id.clear();
    if !fs::make_dirs(store_dir) { return false, false; }
    if write_git_files {
        var gi: u8[>..] = [];
        fs::join(gi, store_dir, ".gitignore");
        if !file_exists(gi[..]) { let _ = write_file_atomic(gi[..], GFORK_GITIGNORE_DEFAULT); }
        var ga: u8[>..] = [];
        fs::join(ga, store_dir, ".gitattributes");
        if !file_exists(ga[..]) { let _ = write_file_atomic(ga[..], GFORK_GITATTRIBUTES_DEFAULT); }
    }
    if read_store_id_from_dir(store_dir, out_id) { return false, true; }
    var rnd: u8[16] = [0; 16];
    var dig: u8[32] = [0; 32];
    if random_bytes(rnd[..]) {
        blake3::hash_into(rnd[..], dig);
    } else {
        var fb: u8[>..] = [];
        format(fb, time_ns(), "|", clock_ns(), "|", pid(), "|", store_dir);
        blake3::hash_into(fb[..], dig);
    }
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    if hx.len < 32 { return false, false; }
    out_id.append(hx[..32]);
    var sv: u8[>..] = [];
    fs::join(sv, store_dir, "store.v1");
    var body: u8[>..] = [];
    format(body, "{\"schema\":\"gfork.store.v1\",\"version\":1,\"hash\":\"blake3-256\",\"layout\":\"cas.v2\",\"mem\":\"mem/store.gfmem\",\"store_id\":\"",
           out_id[..], "\"}\n");
    if !write_file_atomic(sv[..], body[..]) { return false, false; }
    return true, true;
}

fn feed_len_prefixed(h: blake3::Hasher&, s: const u8[:]) {
    var le: u8[8] = [0; 8];
    store_le64(le[..], 0, s.len as! u64);
    blake3::update(h, le[..]);
    if s.len > 0 { blake3::update(h, s); }
}

fn finish_hex(h: blake3::Hasher&, out_hex: u8[>..]&) {
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    out_hex.clear();
    blake3::to_hex(dig, out_hex);
}

fn key_hex(domain: const u8[:], payload: const u8[:], out_hex: u8[>..]&) {
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "cas.v2");
    feed_len_prefixed(h, domain);
    feed_len_prefixed(h, payload);
    finish_hex(h, out_hex);
}

fn key_hex2(domain: const u8[:], a: const u8[:], b: const u8[:], out_hex: u8[>..]&) {
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "cas.v2");
    feed_len_prefixed(h, domain);
    feed_len_prefixed(h, a);
    feed_len_prefixed(h, b);
    finish_hex(h, out_hex);
}

fn key_hex3(domain: const u8[:], a: const u8[:], b: const u8[:], c: const u8[:], out_hex: u8[>..]&) {
    var h = blake3::Hasher { .. };
    blake3::init(h);
    blake3::update(h, "cas.v2");
    feed_len_prefixed(h, domain);
    feed_len_prefixed(h, a);
    feed_len_prefixed(h, b);
    feed_len_prefixed(h, c);
    finish_hex(h, out_hex);
}

fn object_path(hex: const u8[:], ext: const u8[:], out_path: u8[>..]&, base_override: const u8[:] = "") {
    out_path.clear();
    if hex.len < 2 { return; }
    if base_override.len > 0 {
        out_path.append(base_override);
        normalize_base(out_path);
    } else {
        base_dir(out_path);
    }
    out_path.append("/");
    out_path.append(hex[..2]);
    out_path.append("/");
    out_path.append(hex);
    if ext.len > 0 {
        out_path.append(".");
        out_path.append(ext);
    }
}

// 1-syscall CAS read (`CP-166`: drops redundant `file_exists()` stat on NTFS/ext4).
// Under `GFORK_FINAL_COLD=1`, always misses so cold-judge runs never read stale warm receipts.
fn get(hex: const u8[:], ext: const u8[:], out_data: u8[>..]&, base_override: const u8[:] = "") -> bool {
    out_data.clear();
    if is_final_cold_env() { return false; }
    var p: u8[>..] = [];
    object_path(hex, ext, p, base_override);
    if p.len == 0 { return false; }
    return read_file(p[..], out_data);
}

// Lazy-mkdir atomic CAS publish (`CP-166`: fast-paths existing objects & skips `make_dirs` on warm shards).
fn put(hex: const u8[:], ext: const u8[:], data: const u8[:], base_override: const u8[:] = "") -> bool {
    if hex.len < 2 { return false; }
    var base: u8[>..] = [];
    if base_override.len > 0 {
        base.append(base_override);
        normalize_base(base);
    } else {
        base_dir(base);
    }
    var dst: u8[>..] = [];
    object_path(hex, ext, dst, base[..]);
    if file_exists(dst[..]) { return true; }
    var shard: u8[>..] = [];
    fs::join(shard, base[..], hex[..2]);
    var tmp: u8[>..] = [];
    fs::join(tmp, shard[..], str(".", hex, ".", ext, ".", pid(), ".", clock_ns(), ".tmp"));
    if !write_file(tmp[..], data) {
        if !fs::make_dirs(shard[..]) || !write_file(tmp[..], data) {
            let _ = delete_file(tmp[..]);
            return false;
        }
    }
    if rename_file(tmp[..], dst[..]) { return true; }
    let _ = delete_file(tmp[..]);
    return file_exists(dst[..]);
}

// Local unhashed `(size, mtime_ns) -> content_blake3` stat-memo accelerator (`<store>/local/stat.idx`, `CP-166`).
// Never enters any CAS key; purely avoids re-hashing unchanged binaries/specs on warm hits.
root struct StatMemo {
    idx_path: u8[>..]  = [],
    paths:    u8[>..]  = [],
    p_off:    i64[>..] = [],
    p_len:    i64[>..] = [],
    sizes:    i64[>..] = [],
    mtimes:   i64[>..] = [],
    hexes:    u8[>..]  = [], // 64 bytes per entry
    by_hash:  dictionary<u64, i64> = dictionary<u64, i64> {},
    dirty:    bool     = false,
    loaded:   bool     = false,
}

pure inline fn stat_path_hash(s: const u8[:]) -> u64 { return fnv1a_64(s); }

fn stat_memo_load(m: StatMemo&, cas_base: const u8[:]) {
    if m.loaded { return; }
    m.loaded = true;
    var root: u8[>..] = [];
    if store_root_from_cas(cas_base, root) {
        fs::join(m.idx_path, root[..], "local/stat.idx");
    } else if cas_base.len > 0 {
        // Stay strictly inside `cas_base` when not backed by a `.gfork/store.v1` root (never escape via `..`).
        fs::join(m.idx_path, cas_base, ".stat.idx");
    } else {
        return;
    }
    var raw: u8[>..] = [];
    if !read_file(m.idx_path[..], raw) || raw.len == 0 { return; }
    var pos: i64 = 0;
    while pos < raw.len && m.p_off.len < 4096 {
        var eol = pos;
        while eol < raw.len && raw[eol] != '\n' { eol += 1; }
        var end = eol;
        if end > pos && raw[end - 1] == '\r' { end -= 1; }
        let line = raw[pos..end];
        pos = eol + 1;
        // Format: `<size>\t<mtime_ns>\t<hex64>\t<abs_path>`
        var t1: i64 = -1;
        var t2: i64 = -1;
        var t3: i64 = -1;
        for k in 0..line.len {
            if line[k] == '\t' {
                if t1 < 0 { t1 = k; }
                else if t2 < 0 { t2 = k; }
                else if t3 < 0 { t3 = k; break; }
            }
        }
        if t1 <= 0 || t2 <= t1 + 1 || t3 != t2 + 65 || t3 + 1 >= line.len { continue; }
        let sz, ok1 = parse_int(line[..t1]);
        let mt, ok2 = parse_int(line[t1 + 1..t2]);
        if !ok1 || !ok2 { continue; }
        let hx = line[t2 + 1..t3];
        let ap = line[t3 + 1..];
        let idx = m.p_off.len;
        m.p_off.push(m.paths.len);
        m.p_len.push(ap.len);
        m.paths.append(ap);
        m.sizes.push(sz);
        m.mtimes.push(mt);
        m.hexes.append(hx);
        let _ = m.by_hash.insert(stat_path_hash(ap), idx);
    }
}

fn stat_memo_flush(m: StatMemo&) {
    if !m.dirty || m.idx_path.len == 0 { return; }
    let parent = fs::dir(m.idx_path[..]);
    if parent.len > 0 { let _ = fs::make_dirs(parent); }
    var out: u8[>..] = [];
    let start = if m.p_off.len > 4096 { m.p_off.len - 4096 } else { 0 };
    for i in start..m.p_off.len {
        format(out, m.sizes[i], "\t", m.mtimes[i], "\t");
        out.append(m.hexes[i * 64..(i + 1) * 64]);
        out.push('\t');
        out.append(m.paths[m.p_off[i]..m.p_off[i] + m.p_len[i]]);
        out.push('\n');
    }
    var tmp: u8[>..] = [];
    format(tmp, m.idx_path[..], ".", pid(), ".", clock_ns(), ".tmp");
    if write_file(tmp[..], out[..]) {
        if !rename_file(tmp[..], m.idx_path[..]) { let _ = delete_file(tmp[..]); }
    } else {
        let _ = delete_file(tmp[..]);
    }
    m.dirty = false;
}

// Pure content BLAKE3-256 of `path`, accelerated by `StatMemo` on unchanged `(abs_path, size, mtime_ns)`.
fn hash_file_memo(m: StatMemo&, path: const u8[:], out_hex: u8[>..]&, cas_base: const u8[:] = "") -> bool {
    out_hex.clear();
    var sz: i64 = 0;
    var mt: i64 = 0;
    var kind: u8 = 0;
    if !stat_raw(path, sz, mt, kind) { return false; }
    var ap: u8[>..] = [];
    if !fs::abs(ap, path) { ap.append(path); }
    normalize_base(ap);
    if !m.loaded && cas_base.len > 0 { stat_memo_load(m, cas_base); }
    let ph = stat_path_hash(ap[..]);
    let found_slot = ::get(m.by_hash, ph);
    if found_slot {
        let slot = found_slot;
        if slot >= 0 && slot < m.p_off.len {
            let sp = m.paths[m.p_off[slot]..m.p_off[slot] + m.p_len[slot]];
            if sp == ap[..] && m.sizes[slot] == sz && m.mtimes[slot] == mt {
                out_hex.append(m.hexes[slot * 64..(slot + 1) * 64]);
                return true;
            }
        }
    }
    var bytes: u8[>..] = [];
    if !read_file(path, bytes) { return false; }
    var h = blake3::Hasher { .. };
    blake3::init(h);
    if bytes.len > 0 { blake3::update(h, bytes[..]); }
    finish_hex(h, out_hex);
    if out_hex.len != 64 { return false; }
    // Never write paths containing TSV/line delimiters into `local/stat.idx`.
    for b in ap {
        if b == '\n' || b == '\r' || b == '\t' { return true; }
    }
    if found_slot {
        let slot = found_slot;
        if slot >= 0 && slot < m.p_off.len {
            let sp = m.paths[m.p_off[slot]..m.p_off[slot] + m.p_len[slot]];
            if sp == ap[..] {
                m.sizes[slot] = sz;
                m.mtimes[slot] = mt;
                for k in 0..64 { m.hexes[slot * 64 + k] = out_hex[k]; }
                m.dirty = true;
                return true;
            }
        }
    }
    let idx = m.p_off.len;
    m.p_off.push(m.paths.len);
    m.p_len.push(ap.len);
    m.paths.append(ap[..]);
    m.sizes.push(sz);
    m.mtimes.push(mt);
    m.hexes.append(out_hex[..]);
    let _ = m.by_hash.insert(ph, idx);
    m.dirty = true;
    return true;
}

pure fn is_valid_hex64(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for b in s {
        let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f');
        if !ok { return false; }
    }
    return true;
}

const VERIFIER_EPOCH: i64 = 2;

pure fn verifier_epoch() -> i64 { return VERIFIER_EPOCH; }

// Canonical `gfork.receipt.v1` BLAKE3 digest helper (`53A-FASTCHECK` + `53C-REGIMES-EPOCH-IMMUNE`).
// Uses length-prefixed framing (`len:value`) so delimiter collisions are impossible even if `tool` contains `|`.
// Preserves exact v1 hash compatibility when `verifier_epoch == 0 && compiler_ver.len == 0`.
fn receipt_canonical_digest(tool: const u8[:], verdict: const u8[:], key_hex: const u8[:],
                            refused_count: i64, source_manifest_blake3: const u8[:],
                            payload_json: const u8[:], out_hex: u8[>..]&,
                            verifier_epoch: i64 = 0, compiler_ver: const u8[:] = "") {
    let pay: const u8[:] = if payload_json.len > 0 { payload_json } else { "{}" };
    var pre: u8[>..] = [];
    format(pre, "gfork.receipt.v1|", tool.len, ":", tool, "|", verdict.len, ":", verdict,
           "|", key_hex.len, ":", key_hex, "|", refused_count,
           "|", source_manifest_blake3.len, ":", source_manifest_blake3,
           "|", pay.len, ":", pay);
    if verifier_epoch > 0 || compiler_ver.len > 0 {
        format(pre, "|ve:", verifier_epoch, "|cv:", compiler_ver.len, ":", compiler_ver);
    }
    let d = blake3::hash(pre[..]);
    out_hex.clear();
    blake3::to_hex(d, out_hex);
}

// Formats a canonical BLAKE3-signed `gfork.receipt.v1` JSON object into `out_json`.
fn format_receipt(hex: const u8[:], tool: const u8[:], ok: bool, payload_json: const u8[:],
                  out_json: u8[>..]&, source_manifest_blake3: const u8[:] = "",
                  refused_count: i64 = 0, verifier_epoch: i64 = 0,
                  compiler_ver: const u8[:] = "") -> bool {
    if !is_valid_hex64(hex) || refused_count < 0 || verifier_epoch < 0 { return false; }
    if source_manifest_blake3.len > 0 && !is_valid_hex64(source_manifest_blake3) { return false; }
    let verdict: const u8[:] = if ok && refused_count == 0 { "PASS" } else { "FAIL" };
    let pay: const u8[:] = if payload_json.len > 0 { payload_json } else { "{}" };
    var dig_hex: u8[>..] = [];
    receipt_canonical_digest(tool, verdict, hex, refused_count, source_manifest_blake3, pay, dig_hex,
                             verifier_epoch, compiler_ver);
    out_json.clear();
    out_json.append("{\"schema\":\"gfork.receipt.v1\",\"tool\":\"");
    json::format_escaped(out_json, tool);
    out_json.append("\",\"ok\":");
    out_json.append(if ok && refused_count == 0 { "true" } else { "false" });
    out_json.append(",\"verdict\":\"");
    out_json.append(verdict);
    out_json.append("\",\"key\":\"");
    out_json.append(hex);
    format(out_json, "\",\"refused_count\":", refused_count, ",\"source_manifest_blake3\":\"");
    out_json.append(source_manifest_blake3);
    out_json.append("\"");
    if verifier_epoch > 0 {
        format(out_json, ",\"verifier_epoch\":", verifier_epoch);
    }
    if compiler_ver.len > 0 {
        out_json.append(",\"compiler_version\":\"");
        json::format_escaped(out_json, compiler_ver);
        out_json.push('"');
    }
    out_json.append(",\"digest\":\"");
    out_json.append(dig_hex[..]);
    out_json.append("\",\"payload\":");
    out_json.append(pay);
    out_json.append("}\n");
    return true;
}

// Fail-closed verifier for `gfork.receipt.v1` using strict top-level JSON parsing (`json::each_member_decoded`):
// requires exact count == 1 for all 9 canonical fields, optional `verifier_epoch`/`compiler_version` (`<= 1`),
// 0 unknown keys, valid single JSON payload, exact canonical BLAKE3 `digest`, optional `expected_key` match,
// and (when `require_pass`) `verdict == "PASS"`, `ok == true`, `refused_count == 0`.
fn verify_receipt_ext(receipt_json: const u8[:], require_pass: bool, expected_key: const u8[:],
                      out_epoch: i64&) -> bool {
    out_epoch = 0;
    if receipt_json.len < 64 { return false; }
    var jr = json::reader(receipt_json);
    var c_sch: i64 = 0; var c_tool: i64 = 0; var c_ok: i64 = 0; var c_ver: i64 = 0;
    var c_key: i64 = 0; var c_ref: i64 = 0; var c_sm: i64 = 0; var c_dig: i64 = 0;
    var c_pay: i64 = 0; var c_ve: i64 = 0; var c_cv: i64 = 0; var c_unk: i64 = 0;
    var schema_s: u8[>..] = [];
    var tool_s: u8[>..] = [];
    var ok_val = false;
    var verdict_s: u8[>..] = [];
    var key_s: u8[>..] = [];
    var ref_cnt: i64 = -1;
    var ve_val: i64 = 0;
    var cv_s: u8[>..] = [];
    var sm_s: u8[>..] = [];
    var dig_s: u8[>..] = [];
    var pay_s: i64 = -1;
    var pay_e: i64 = -1;
    var vbuf: u8[>..] = [];
    json::each_member_decoded(jr) { k =>
        if k == "schema" {
            c_sch += 1;
            vbuf.clear();
            schema_s.clear();
            schema_s.append(json::read_string(jr, vbuf));
        } else if k == "tool" {
            c_tool += 1;
            vbuf.clear();
            tool_s.clear();
            tool_s.append(json::read_string(jr, vbuf));
        } else if k == "ok" {
            c_ok += 1;
            ok_val = json::read_bool(jr);
        } else if k == "verdict" {
            c_ver += 1;
            vbuf.clear();
            verdict_s.clear();
            verdict_s.append(json::read_string(jr, vbuf));
        } else if k == "key" {
            c_key += 1;
            vbuf.clear();
            key_s.clear();
            key_s.append(json::read_string(jr, vbuf));
        } else if k == "refused_count" {
            c_ref += 1;
            ref_cnt = json::read_int(jr);
        } else if k == "verifier_epoch" {
            c_ve += 1;
            ve_val = json::read_int(jr);
        } else if k == "compiler_version" {
            c_cv += 1;
            vbuf.clear();
            cv_s.clear();
            cv_s.append(json::read_string(jr, vbuf));
        } else if k == "source_manifest_blake3" {
            c_sm += 1;
            vbuf.clear();
            sm_s.clear();
            sm_s.append(json::read_string(jr, vbuf));
        } else if k == "digest" {
            c_dig += 1;
            vbuf.clear();
            dig_s.clear();
            dig_s.append(json::read_string(jr, vbuf));
        } else if k == "payload" {
            c_pay += 1;
            while jr.pos < receipt_json.len && (receipt_json[jr.pos] == ' ' || receipt_json[jr.pos] == '\t' ||
                  receipt_json[jr.pos] == '\r' || receipt_json[jr.pos] == '\n') {
                jr.pos += 1;
            }
            pay_s = jr.pos;
            json::skip(jr);
            pay_e = jr.pos;
        } else {
            c_unk += 1;
            json::skip(jr);
        }
    };
    if !json::finish(jr) { return false; }
    if c_sch != 1 || c_tool != 1 || c_ok != 1 || c_ver != 1 || c_key != 1 ||
       c_ref != 1 || c_sm != 1 || c_dig != 1 || c_pay != 1 || c_ve > 1 || c_cv > 1 || c_unk != 0 {
        return false;
    }
    if c_ve == 1 && ve_val <= 0 { return false; }
    if c_cv == 1 && cv_s.len == 0 { return false; }
    if schema_s[..] != "gfork.receipt.v1" { return false; }
    if verdict_s[..] != "PASS" && verdict_s[..] != "FAIL" { return false; }
    if require_pass && verdict_s[..] != "PASS" { return false; }
    if (verdict_s[..] == "PASS") != ok_val { return false; }
    if !is_valid_hex64(key_s[..]) || !is_valid_hex64(dig_s[..]) { return false; }
    if expected_key.len > 0 && key_s[..] != expected_key { return false; }
    if ref_cnt < 0 || (require_pass && ref_cnt != 0) { return false; }
    if sm_s.len > 0 && !is_valid_hex64(sm_s[..]) { return false; }
    if pay_s < 0 || pay_e <= pay_s || pay_e > receipt_json.len { return false; }
    let pay = receipt_json[pay_s..pay_e];
    var want_hex: u8[>..] = [];
    receipt_canonical_digest(tool_s[..], verdict_s[..], key_s[..], ref_cnt, sm_s[..], pay, want_hex,
                             ve_val, cv_s[..]);
    if want_hex.len != 64 { return false; }
    var diff: u8 = 0;
    for i in 0..64 { diff |= want_hex[i] ^ dig_s[i]; }
    if diff != 0 { return false; }
    out_epoch = ve_val;
    return true;
}

fn verify_receipt(receipt_json: const u8[:], require_pass: bool = true,
                  expected_key: const u8[:] = "") -> bool {
    var ep: i64 = 0;
    return verify_receipt_ext(receipt_json, require_pass, expected_key, ep);
}

fn receipt_verifier_epoch(receipt_json: const u8[:]) -> i64 {
    var ep: i64 = 0;
    if !verify_receipt_ext(receipt_json, false, "", ep) { return -1; }
    return ep;
}

// Canonical `gfork.receipt.v1` CAS helpers (`CP-166` + `53A-FASTCHECK` + `53C-REGIMES-EPOCH-IMMUNE`).
fn put_receipt(hex: const u8[:], tool: const u8[:], ok: bool, payload_json: const u8[:],
               base_override: const u8[:] = "", source_manifest_blake3: const u8[:] = "",
               refused_count: i64 = 0, verifier_epoch: i64 = 0,
               compiler_ver: const u8[:] = "") -> bool {
    var body: u8[>..] = [];
    if !format_receipt(hex, tool, ok, payload_json, body, source_manifest_blake3, refused_count,
                       verifier_epoch, compiler_ver) {
        return false;
    }
    return put(hex, "receipt.json", body[..], base_override);
}

fn get_receipt(hex: const u8[:], out_data: u8[>..]&, base_override: const u8[:] = "") -> bool {
    if !is_valid_hex64(hex) { return false; }
    if !get(hex, "receipt.json", out_data, base_override) { return false; }
    return verify_receipt(out_data[..], false, hex);
}

// ---- `54A-CAS-SPILL-TAINT-REPLAY`: Shared UTF-8/Line-Aligned Head+Tail CAS Spill & Untrusted Taint Frame ----

// Floors `limit` down to the start of a UTF-8 codepoint (never cuts inside `10xxxxxx` continuation bytes).
pure fn utf8_floor(s: const u8[:], limit: i64) -> i64 {
    var p = if limit < 0 { 0 } else if limit > s.len { s.len } else { limit };
    while p > 0 && p < s.len && (s[p] & 0xC0) == 0x80 { p -= 1; }
    return p;
}

// Advances `start` up to the next UTF-8 lead byte (never starts inside `10xxxxxx` continuation bytes).
pure fn utf8_ceil(s: const u8[:], start: i64) -> i64 {
    var p = if start < 0 { 0 } else if start > s.len { s.len } else { start };
    while p < s.len && (s[p] & 0xC0) == 0x80 { p += 1; }
    return p;
}

pure fn cas_count_nl(s: const u8[:]) -> i64 {
    var n: i64 = 0;
    for b in s { if b == '\n' { n += 1; } }
    return n;
}

pure fn cas_count_lines(s: const u8[:]) -> i64 {
    if s.len == 0 { return 0; }
    var n = cas_count_nl(s);
    if s[s.len - 1] != '\n' { n += 1; }
    return n;
}

pure fn cas_match_ci_ascii(s: const u8[:], pos: i64, lit_lower: const u8[:]) -> bool {
    if pos < 0 || pos + lit_lower.len > s.len { return false; }
    for i in 0..lit_lower.len {
        var c = s[pos + i];
        if c >= 'A' && c <= 'Z' { c += 32; }
        if c != lit_lower[i] { return false; }
    }
    return true;
}

// Losslessly spills `data` into CAS when `data.len > head_bytes + tail_bytes`, emitting UTF-8 & line-aligned
// head (`default 4 KiB`) + zoomable `cas:<hex64>` marker + tail (`default 12 KiB`) into `out`.
// In `json_mode`, never splits a JSON line mid-object (only complete NDJSON lines surround the spill record).
// Returns `true` iff `data` overflowed AND was durably published to CAS (`out_hex` populated).
fn spill_head_tail(data: const u8[:], out: u8[>..]&, out_hex: u8[>..]&,
                   head_bytes: i64 = 4096, tail_bytes: i64 = 12288,
                   base_override: const u8[:] = "", domain: const u8[:] = "cli_spill1",
                   ext: const u8[:] = "txt", json_mode: bool = false) -> bool {
    out_hex.clear();
    let hb = if head_bytes < 0 { 0 } else { head_bytes };
    let tb = if tail_bytes < 0 { 0 } else { tail_bytes };
    if data.len == 0 || hb >= data.len || tb >= data.len - hb {
        out.append(data);
        return false;
    }
    // 1. UTF-8-safe + line-aligned head cut (`json_mode` refuses mid-line cuts).
    let h0 = utf8_floor(data, hb);
    var h_end = if json_mode { 0 } else { h0 };
    if h0 > 0 {
        var k = h0 - 1;
        while k >= 0 {
            if data[k] == '\n' { h_end = k + 1; break; }
            k -= 1;
        }
    }
    // 2. UTF-8-safe + line-aligned tail cut (preserves line if `t0` already starts after `\n`).
    let raw_t0 = if data.len - tb > h_end { data.len - tb } else { h_end };
    let t0 = utf8_ceil(data, raw_t0);
    var t_start = t0;
    if t0 > h_end && t0 < data.len {
        if t0 > 0 && data[t0 - 1] == '\n' {
            t_start = t0;
        } else {
            var found_nl = false;
            var k = t0;
            while k < data.len {
                if data[k] == '\n' {
                    if k + 1 < data.len { t_start = k + 1; found_nl = true; }
                    break;
                }
                k += 1;
            }
            if !found_nl && json_mode { t_start = data.len; }
        }
    }
    if h_end >= t_start {
        out.append(data);
        return false;
    }
    var cas_dir: u8[>..] = [];
    if base_override.len > 0 { cas_dir.append(base_override); } else { base_dir(cas_dir); }
    key_hex(domain, data, out_hex);
    let stored = put(out_hex[..], ext, data, cas_dir[..]);
    if !stored { out_hex.clear(); }

    let omitted_bytes = t_start - h_end;
    let total_lines = cas_count_lines(data);
    let head_lines = cas_count_lines(data[..h_end]);
    let tail_lines = cas_count_lines(data[t_start..]);
    let shown_lines = if head_lines + tail_lines > total_lines { total_lines } else { head_lines + tail_lines };
    let omitted_lines = if total_lines > shown_lines { total_lines - shown_lines } else { 0 };
    let tail_start_line = if t_start < data.len { 1 + cas_count_nl(data[..t_start]) } else { total_lines + 1 };

    if h_end > 0 {
        out.append(data[..h_end]);
        if data[h_end - 1] != '\n' { out.push('\n'); }
    }
    if stored {
        if json_mode {
            out.append("{\"type\":\"cas_spill\",\"handle\":\"cas:");
            out.append(out_hex[..]);
            if head_lines > 0 { format(out, ":L1-", head_lines); }
            format(out, "\",\"head_bytes\":", h_end, ",\"tail_bytes\":", data.len - t_start,
                   ",\"omitted_bytes\":", omitted_bytes, ",\"shown_lines\":", shown_lines,
                   ",\"total_lines\":", total_lines, ",\"total_bytes\":", data.len, "}\n");
        } else {
            out.append("[cas-spill: cas:");
            out.append(out_hex[..]);
            if head_lines > 0 && t_start < data.len {
                format(out, ":L1-", head_lines, "..L", tail_start_line, "-", total_lines);
            } else if head_lines > 0 {
                format(out, ":L1-", head_lines, "/", total_lines);
            } else if t_start < data.len {
                format(out, ":L", tail_start_line, "-", total_lines, "/", total_lines);
            } else {
                format(out, ":L0/", total_lines);
            }
            format(out, " omitted=", omitted_bytes, "B/", omitted_lines, "L total=",
                   data.len, "B | zoom: gmem zoom cas:", out_hex[..], "]\n");
        }
    } else if json_mode {
        format(out, "{\"type\":\"cas_spill\",\"handle\":\"\",\"omitted_bytes\":", omitted_bytes,
               ",\"total_bytes\":", data.len, "}\n");
    } else {
        format(out, "[cas-spill: unavailable omitted=", omitted_bytes, "B total=", data.len, "B]\n");
    }
    if t_start < data.len { out.append(data[t_start..]); }
    return stored;
}

// Wraps untrusted external/tool content in a non-closable `<untrusted-data source="...">...</untrusted-data>`
// taint envelope, spilling oversized payloads via `spill_head_tail` and escaping every case/whitespace variant
// of `</untrusted-data` so attacker payloads can never close or break out of the envelope.
// Returns `true` iff `data` was spilled to CAS.
fn frame_untrusted(source: const u8[:], data: const u8[:], out: u8[>..]&,
                   max_head: i64 = 4096, max_tail: i64 = 12288,
                   base_override: const u8[:] = "") -> bool {
    out.append("<untrusted-data source=\"");
    for b in source {
        if b == '"' || b == '<' || b == '>' || b == '\r' || b == '\n' || b == 0 { out.push('_'); }
        else { out.push(b); }
    }
    out.append("\">\n");
    var spilled_buf: u8[>..] = [];
    var hex: u8[>..] = [];
    var spilled = false;
    let hb = if max_head < 0 { 0 } else { max_head };
    let tb = if max_tail < 0 { 0 } else { max_tail };
    let want_spill = !(max_head < 0 && max_tail < 0) && data.len > 0 && hb < data.len && tb < data.len - hb;
    let body: const u8[:] = if want_spill {
        spilled = spill_head_tail(data, spilled_buf, hex, hb, tb, base_override);
        spilled_buf[..]
    } else {
        data
    };
    var i: i64 = 0;
    while i < body.len {
        if body[i] == '<' && i + 1 < body.len && body[i + 1] == '/' {
            var j = i + 2;
            while j < body.len && (body[j] == ' ' || body[j] == '\t' || body[j] == '\r' ||
                                   body[j] == '\n' || body[j] == 0x0c || body[j] == 0x0b) {
                j += 1;
            }
            if cas_match_ci_ascii(body, j, "untrusted-data") {
                out.append("&lt;");
                i += 1;
                continue;
            }
        }
        out.push(body[i]);
        i += 1;
    }
    if body.len > 0 && body[body.len - 1] != '\n' { out.push('\n'); }
    out.append("</untrusted-data>\n");
    return spilled;
}
