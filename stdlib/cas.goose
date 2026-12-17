// Stage 38B F3: Unified Pure-Goose BLAKE3-256 Content-Addressed Storage (`cas.v2`).
// Matches C++ `src/cas.h` (`goose::cas`) BYTE-FOR-BYTE:
//   - Key derivation: BLAKE3("cas.v2" || u64le(len(domain)) || domain || u64le(len(p_i)) || p_i ...)
//   - Object layout:  `$GOOSE_CAS_DIR` (or `$GOOSE_HOME/cas` / `~/.goose/cas`) / `<aa>/<hex>[.<ext>]`
//   - Atomic publish: write temp `.tmp.<pid>` beside target + atomic `rename_file`.
import std, os, fs, blake3;

namespace cas;

fn normalize_base(out: u8[>..]&) {
    for i in 0..out.len {
        if out[i] == '\\' { out[i] = '/'; }
    }
    while out.len > 1 && out[out.len - 1] == '/' {
        let _ = out.pop();
    }
}

fn base_dir(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_CAS_DIR", out) && out.len > 0 { normalize_base(out); return; }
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

fn feed_len_prefixed(h: blake3::Hasher&, s: const u8[:]) {
    var le: u8[8] = [0; 8];
    let n = s.len as! u64;
    for i in 0..8 { le[i] = ((n >> ((i * 8) as u64)) & 0xFF) as! u8; }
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

fn get(hex: const u8[:], ext: const u8[:], out_data: u8[>..]&, base_override: const u8[:] = "") -> bool {
    var p: u8[>..] = [];
    object_path(hex, ext, p, base_override);
    if p.len == 0 || !file_exists(p[..]) { return false; }
    out_data.clear();
    return read_file(p[..], out_data);
}

fn put(hex: const u8[:], ext: const u8[:], data: const u8[:], base_override: const u8[:] = "") -> bool {
    if hex.len < 2 { return false; }
    var base: u8[>..] = [];
    if base_override.len > 0 {
        base.append(base_override);
        normalize_base(base);
    } else {
        base_dir(base);
    }
    var shard: u8[>..] = [];
    fs::join(shard, base[..], hex[..2]);
    if !fs::make_dirs(shard[..]) { return false; }
    var dst: u8[>..] = [];
    object_path(hex, ext, dst, base[..]);
    if file_exists(dst[..]) { return true; }
    var tmp: u8[>..] = [];
    fs::join(tmp, shard[..], str(".", hex, ".", ext, ".", pid(), ".", clock_ns(), ".tmp"));
    if !write_file(tmp[..], data) {
        let _ = delete_file(tmp[..]);
        return false;
    }
    if rename_file(tmp[..], dst[..]) { return true; }
    let _ = delete_file(tmp[..]);
    return file_exists(dst[..]);
}
