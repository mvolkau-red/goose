// Stage 38B F3 + Stage 47B (`CP-166`): Unified Pure-Goose BLAKE3-256 Content-Addressed Storage (`cas.v2`).
// Matches C++ `src/cas.h` (`goose::cas`) BYTE-FOR-BYTE:
//   - Discovery:      GFORK_STORE -> GOOSE_CAS_DIR -> nearest ancestor `.gfork/store.v1` from dir(hint) then cwd ->
//                     $GOOSE_HOME/cas -> ~/.goose/cas -> ./.goose/cas
//   - Key derivation: BLAKE3("cas.v2" || u64le(len(domain)) || domain || u64le(len(p_i)) || p_i ...)
//   - Object layout:  `<cas_base>/<aa>/<hex>[.<ext>]`
//   - Atomic publish: write temp `.tmp.<pid>` beside target + atomic `rename_file`.
import std, os, fs, blake3, dictionary;

namespace cas;

fn normalize_base(out: u8[>..]&) {
    for i in 0..out.len {
        if out[i] == '\\' { out[i] = '/'; }
    }
    while out.len > 1 && out[out.len - 1] == '/' {
        let _ = out.pop();
    }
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
    for _ in 0..64 {
        if cur.len == 0 { break; }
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
fn get(hex: const u8[:], ext: const u8[:], out_data: u8[>..]&, base_override: const u8[:] = "") -> bool {
    var p: u8[>..] = [];
    object_path(hex, ext, p, base_override);
    if p.len == 0 { return false; }
    out_data.clear();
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

pure fn stat_path_hash(s: const u8[:]) -> u64 {
    var h: u64 = 0xcbf29ce484222325;
    for b in s {
        h ^= b;
        h *= 0x100000001b3;
    }
    return h;
}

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

fn append_json_escaped(out: u8[>..]&, s: const u8[:]) {
    let hx = "0123456789abcdef";
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else if b == '\t' { out.append("\\t"); }
        else if b < 32 {
            out.append("\\u00");
            out.push(hx[((b >> 4) & 15) as i64]);
            out.push(hx[(b & 15) as i64]);
        } else {
            out.push(b);
        }
    }
}

// Canonical `gfork.receipt.v1` CAS helpers (`CP-166`: caches both PASS and FAIL receipts).
fn put_receipt(hex: const u8[:], tool: const u8[:], ok: bool, payload_json: const u8[:],
               base_override: const u8[:] = "") -> bool {
    if !is_valid_hex64(hex) { return false; }
    var body: u8[>..] = [];
    body.append("{\"schema\":\"gfork.receipt.v1\",\"tool\":\"");
    append_json_escaped(body, tool);
    body.append("\",\"ok\":");
    body.append(if ok { "true" } else { "false" });
    body.append(",\"key\":\"");
    body.append(hex);
    body.append("\",\"payload\":");
    if payload_json.len > 0 { body.append(payload_json); } else { body.append("{}"); }
    body.append("}\n");
    return put(hex, "receipt.json", body[..], base_override);
}

fn get_receipt(hex: const u8[:], out_data: u8[>..]&, base_override: const u8[:] = "") -> bool {
    if !is_valid_hex64(hex) { return false; }
    if !get(hex, "receipt.json", out_data, base_override) { return false; }
    if find(out_data[..], "\"schema\":\"gfork.receipt.v1\"") < 0 { return false; }
    var key_pat: u8[>..] = [];
    key_pat.append("\"key\":\"");
    key_pat.append(hex);
    key_pat.push('"');
    return find(out_data[..], key_pat[..]) >= 0;
}
