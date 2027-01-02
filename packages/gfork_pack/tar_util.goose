// Stage 50C (`CP-181`) + Stage 52A-0 (`CP-206`) + Stage 53C (`53C-TAR-SEEK`):
// Shared Pure-Goose POSIX `ustar`/PAX/GNU-LongName Tar Utility with O(N_files) pread/seek
// `tar_scan_fd` and bounded `.tar.gz`/`.tar.zst` magic-byte auto-detect (`packages/gfork_pack/tar_util.goose`).
// Eliminates shelling out to external `tar -xf` across `gfork_tla`, `upgrade_check`, & `evidence_bundle`.
namespace tar_util;

import std, binary, csr, fs, os, gzip, zstd;

const TAR_BLOCK:             i64 = 512;
const TAR_DEFAULT_MAX_BYTES: i64 = 67108864; // 64 MiB default bounded zip-bomb cap
const TAR_MAX_META_BYTES:    i64 = 1048576;  // 1 MiB cap for PAX 'x'/'g' & GNU 'L' metadata records

const TAR_COMP_NONE: i64 = 0;
const TAR_COMP_GZIP: i64 = 1;
const TAR_COMP_ZSTD: i64 = 2;

// Note: `name_off`/`name_len` refer to the raw 100B ustar header field in the archive
// (not `names: csr::CsrBytes`, which stores the full resolved PAX/GNU/prefix path).
struct TarEntry {
    name_off: i64 = 0,
    name_len: i64 = 0,
    data_off: i64 = 0,
    data_len: i64 = 0,
    typeflag: u8  = '0',
}

pure fn tar_cstr_end(buf: const u8[:]) -> i64 {
    for i in 0..buf.len {
        if buf[i] == 0 { return i; }
    }
    return buf.len;
}

pure fn tar_parse_octal(buf: const u8[:], allow_empty: bool) -> i64, bool {
    var i: i64 = 0;
    while i < buf.len && (buf[i] == ' ' || buf[i] == 0) { i += 1; }
    if i >= buf.len { return 0, allow_empty; }
    var acc: i64 = 0;
    var saw = false;
    while i < buf.len && buf[i] >= '0' && buf[i] <= '7' {
        if acc > (0x7fffffffffffffff >> 3) { return 0, false; }
        acc = (acc << 3) + (buf[i] - '0');
        saw = true;
        i += 1;
    }
    while i < buf.len {
        if buf[i] != ' ' && buf[i] != 0 { return 0, false; }
        i += 1;
    }
    return acc, saw;
}

// Strict POSIX PAX unsigned decimal integer parser: ASCII `'0'..'9'` only (rejects `'+'`, `'-'`, spaces, overflow).
pure fn tar_parse_dec_u64(buf: const u8[:]) -> i64, bool {
    if buf.len == 0 { return 0, false; }
    var acc: i64 = 0;
    for c in buf {
        if c < '0' || c > '9' { return 0, false; }
        let d: i64 = c - '0';
        if acc > (0x7fffffffffffffff - d) / 10 { return 0, false; }
        acc = acc * 10 + d;
    }
    return acc, true;
}

// Verifies BOTH standard unsigned and legacy signed POSIX tar header checksums (rejects all-NUL/blank checksums!).
pure fn tar_verify_checksum(hdr: const u8[:]) -> bool {
    if hdr.len < TAR_BLOCK { return false; }
    let want, ok = tar_parse_octal(hdr[148..156], false);
    if !ok { return false; }
    var u_sum: i64 = 0;
    var s_sum: i64 = 0;
    for i in 0..TAR_BLOCK {
        let b: i64 = if i >= 148 && i < 156 { 32 } else { hdr[i] };
        u_sum += b;
        s_sum += if b >= 128 { b - 256 } else { b };
    }
    return u_sum == want || s_sum == want;
}

// Fail-closed tar-slip path validator: rejects absolute paths, `..`, backslashes, drive letters, and NULs.
pure fn tar_valid_rel_path(p: const u8[:]) -> bool {
    if p.len == 0 || p[0] == '/' || p[0] == '\\' { return false; }
    if p.len >= 2 && p[1] == ':' { return false; }
    var seg_start: i64 = 0;
    for i in 0..p.len {
        let c = p[i];
        if c == 0 || c == '\\' { return false; }
        if c == '/' {
            let seg = p[seg_start..i];
            if seg == ".." { return false; }
            seg_start = i + 1;
        }
    }
    let last = p[seg_start..];
    if last == ".." { return false; }
    return true;
}

// Parses POSIX PAX extended header records (`<len> <key>=<val>\n`) for `path=` and `size=`.
fn tar_parse_pax_records(data: const u8[:], pax_path: u8[>..]&, has_pax_path: bool&, pax_size: i64&) -> bool {
    var i: i64 = 0;
    while i < data.len {
        let sp = find_byte(data[i..], ' ');
        if sp <= 0 { return false; }
        let rlen, ok_l = tar_parse_dec_u64(data[i..i + sp]);
        if !ok_l || rlen <= sp + 2 || rlen > data.len - i { return false; }
        if data[i + rlen - 1] != '\n' { return false; }
        let rec = data[i + sp + 1..i + rlen - 1];
        let eq = find_byte(rec, '=');
        if eq <= 0 { return false; }
        if eq == 4 && rec[0..4] == "path" {
            pax_path.clear();
            pax_path.append(rec[5..]);
            has_pax_path = true;
        } else if eq == 4 && rec[0..4] == "size" {
            let sz, ok_s = tar_parse_dec_u64(rec[5..]);
            if !ok_s { return false; }
            pax_size = sz;
        }
        i += rlen;
    }
    return true;
}

// Shared state for streaming header decoding (in-memory slice & O(N_files) pread/seek `tar_scan_fd`).
root struct TarScanState {
    full_name:        u8[>..] = [],
    pax_path:         u8[>..] = [],
    has_pax_path:     bool    = false,
    has_pending_meta: bool    = false,
    pax_size:         i64     = -1,
}

pure fn tar_hdr_all_zero(hdr: const u8[:]) -> bool {
    for b in hdr {
        if b != 0 { return false; }
    }
    return true;
}

// Decodes one non-zero 512B tar header at byte offset `pos` in an archive of length `total_len`.
// Returns `(ok, fsize, blocks, tflag)` where `data_off = pos + TAR_BLOCK` and next header is `data_off + blocks * TAR_BLOCK`.
pure fn tar_decode_header(hdr: const u8[:], pos: i64, total_len: i64, pax_size: i64) -> bool, i64, i64, u8 {
    if pos < 0 || total_len < TAR_BLOCK || pos > total_len - TAR_BLOCK { return false, 0, 0, 0; }
    if !tar_verify_checksum(hdr) { return false, 0, 0, 0; }
    let raw_sz, ok_sz = tar_parse_octal(hdr[124..136], true);
    if !ok_sz || raw_sz < 0 { return false, 0, 0, 0; }
    let tflag = hdr[156];
    let fsize = if (tflag == 0 || tflag == '0') && pax_size >= 0 { pax_size } else { raw_sz };
    if (tflag == 'x' || tflag == 'L' || tflag == 'g') && fsize > TAR_MAX_META_BYTES { return false, 0, 0, 0; }
    let data_off = pos + TAR_BLOCK;
    if fsize < 0 || fsize > total_len - data_off { return false, 0, 0, 0; }
    let blocks = fsize / TAR_BLOCK + (if (fsize % TAR_BLOCK) != 0 { 1 } else { 0 });
    if blocks > (total_len - data_off) / TAR_BLOCK { return false, 0, 0, 0; }
    return true, fsize, blocks, tflag;
}

// Applies metadata (`'x'`, `'L'`, `'g'`) or emits a validated entry (`0`, `'0'`, `'5'`) into `out`/`names`.
fn tar_apply_entry(st: TarScanState&, hdr: const u8[:], pos: i64, fsize: i64, tflag: u8,
                   meta: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&) -> bool {
    let data_off = pos + TAR_BLOCK;
    if tflag == 'x' {
        if st.has_pending_meta { return false; }
        st.pax_path.clear();
        st.has_pax_path = false;
        st.pax_size = -1;
        if !tar_parse_pax_records(meta, st.pax_path, st.has_pax_path, st.pax_size) { return false; }
        st.has_pending_meta = true;
    } else if tflag == 'L' {
        if st.has_pending_meta { return false; }
        let ge = tar_cstr_end(meta);
        st.pax_path.clear();
        st.pax_path.append(meta[..ge]);
        st.has_pax_path = true;
        st.pax_size = -1;
        st.has_pending_meta = true;
    } else if tflag == 'g' {
        // Reject dangling `'x'`/`'L'` before `'g'`, validate `'g'` syntax, and fail closed on global `path=`/`size=`.
        if st.has_pending_meta { return false; }
        var g_path: u8[>..] = [];
        var g_has_p = false;
        var g_sz: i64 = -1;
        if !tar_parse_pax_records(meta, g_path, g_has_p, g_sz) { return false; }
        if g_has_p || g_sz >= 0 { return false; }
    } else if tflag == 0 || tflag == '0' || tflag == '5' {
        st.full_name.clear();
        if st.has_pax_path {
            st.full_name.append(st.pax_path[..]);
        } else {
            let nend = tar_cstr_end(hdr[0..100]);
            let pend = tar_cstr_end(hdr[345..500]);
            if pend > 0 {
                st.full_name.append(hdr[345..345 + pend]);
                if st.full_name[st.full_name.len - 1] != '/' { st.full_name.push('/'); }
            }
            st.full_name.append(hdr[0..nend]);
        }
        st.pax_path.clear();
        st.has_pax_path = false;
        st.has_pending_meta = false;
        st.pax_size = -1;
        if !tar_valid_rel_path(st.full_name[..]) { return false; }
        let _ = csr::csr_push(names, st.full_name[..]);
        out.push(TarEntry {
            name_off: pos,
            name_len: tar_cstr_end(hdr[0..100]),
            data_off: data_off,
            data_len: fsize,
            typeflag: if tflag == 0 { '0' } else { tflag },
        });
    } else {
        st.pax_path.clear();
        st.has_pax_path = false;
        st.has_pending_meta = false;
        st.pax_size = -1;
    }
    return true;
}

fn tar_list_entries_ext_inner(archive: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&) -> bool {
    if archive.len < TAR_BLOCK * 2 || (archive.len % TAR_BLOCK) != 0 { return false; }
    var pos: i64 = 0;
    var saw_zero_eof = false;
    var st = TarScanState {};
    while archive.len - pos >= TAR_BLOCK {
        let hdr = archive[pos..pos + TAR_BLOCK];
        if tar_hdr_all_zero(hdr) {
            saw_zero_eof = true;
            break;
        }
        let ok_h, fsize, blocks, tflag = tar_decode_header(hdr, pos, archive.len, st.pax_size);
        if !ok_h { return false; }
        let data_off = pos + TAR_BLOCK;
        let is_meta = tflag == 'x' || tflag == 'L' || tflag == 'g';
        let meta = if is_meta { archive[data_off..data_off + fsize] } else { archive[0..0] };
        if !tar_apply_entry(st, hdr, pos, fsize, tflag, meta, out, names) { return false; }
        pos = data_off + blocks * TAR_BLOCK;
    }
    return saw_zero_eof && !st.has_pending_meta;
}

// O(N_files) pread/seek tar header scanner (`53C-TAR-SEEK`): reads only 512B headers (and bounded PAX/GNU
// metadata records) via `read_file(path, offset, max, buf)`, skipping file payloads by `round512(size)`.
// Turns a 64 MiB tar scan into ~32 KiB of I/O with identical fail-closed validation to `tar_list_entries_ext`.
// shortcut: path-based `read_file(path, off, max)` re-opens per header (open-per-header TOCTOU if file is
// swapped concurrently); upgrade to `file_pread(File&)` if `os` exposes a positional fd-pread primitive.
fn tar_scan_fd_inner(path: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&) -> bool {
    let info, ok_st = stat(path);
    if !ok_st || !info.is_file || info.size < TAR_BLOCK * 2 || (info.size % TAR_BLOCK) != 0 { return false; }
    let total_size = info.size;
    var pos: i64 = 0;
    var saw_zero_eof = false;
    var st = TarScanState {};
    var hdr: u8[>..] = [];
    var meta: u8[>..] = [];
    while total_size - pos >= TAR_BLOCK {
        hdr.clear();
        if read_file(path, pos, TAR_BLOCK, hdr) != TAR_BLOCK { return false; }
        if tar_hdr_all_zero(hdr[..]) {
            saw_zero_eof = true;
            break;
        }
        let ok_h, fsize, blocks, tflag = tar_decode_header(hdr[..], pos, total_size, st.pax_size);
        if !ok_h { return false; }
        let data_off = pos + TAR_BLOCK;
        meta.clear();
        if (tflag == 'x' || tflag == 'L' || tflag == 'g') && fsize > 0 {
            if read_file(path, data_off, fsize, meta) != fsize { return false; }
        }
        if !tar_apply_entry(st, hdr[..], pos, fsize, tflag, meta[..], out, names) { return false; }
        pos = data_off + blocks * TAR_BLOCK;
    }
    return saw_zero_eof && !st.has_pending_meta;
}

fn tar_scan_fd(path: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&) -> bool {
    out.clear();
    csr::csr_clear(names);
    let ok = tar_scan_fd_inner(path, out, names);
    if !ok {
        out.clear();
        csr::csr_clear(names);
    }
    return ok;
}

// Random-access payload read for a single regular-file `TarEntry` from `tar_scan_fd`, bounded by `max_bytes`.
fn tar_read_entry_fd(path: const u8[:], e: TarEntry, out: u8[>..]&,
                     max_bytes: i64 = TAR_DEFAULT_MAX_BYTES) -> bool {
    out.clear();
    if (e.typeflag != 0 && e.typeflag != '0') || (e.data_off % TAR_BLOCK) != 0 { return false; }
    if max_bytes <= 0 || e.data_off < TAR_BLOCK || e.data_len < 0 || e.data_len > max_bytes { return false; }
    let info, ok_st = stat(path);
    if !ok_st || !info.is_file || e.data_off > info.size || e.data_len > info.size - e.data_off { return false; }
    if e.data_len == 0 { return true; }
    let n = read_file(path, e.data_off, e.data_len, out);
    if n != e.data_len {
        out.clear();
        return false;
    }
    return true;
}

// Magic-byte compression sniff (`1F 8B` -> gzip, `zstd::is_zstd` -> zstd, else uncompressed tar).
pure fn tar_detect_compression(raw: const u8[:]) -> i64 {
    if raw.len >= 2 && raw[0] == 0x1F && raw[1] == 0x8B { return TAR_COMP_GZIP; }
    if zstd::is_zstd(raw) { return TAR_COMP_ZSTD; }
    return TAR_COMP_NONE;
}

fn tar_decompress_kind(comp: i64, raw: const u8[:], out: u8[>..]&, max_bytes: i64) -> bool {
    if comp == TAR_COMP_GZIP {
        if !gzip::decompress(raw, out, max_bytes) || out.len > max_bytes {
            out.clear();
            return false;
        }
        return true;
    }
    if comp == TAR_COMP_ZSTD {
        if !zstd::decompress(raw, out, max_bytes) || out.len > max_bytes {
            out.clear();
            return false;
        }
        return true;
    }
    if raw.len > max_bytes { return false; }
    out.append(raw);
    return true;
}

// Auto-decompresses `.tar.gz` / `.tar.zst` or copies plain `.tar` into `out` with fail-closed `max_bytes` zip-bomb cap.
fn tar_auto_decompress(raw: const u8[:], out: u8[>..]&, max_bytes: i64 = TAR_DEFAULT_MAX_BYTES) -> bool {
    out.clear();
    if max_bytes <= 0 || raw.len == 0 { return false; }
    return tar_decompress_kind(tar_detect_compression(raw), raw, out, max_bytes);
}

// Lists entries from `.tar`, `.tar.gz`, or `.tar.zst` bytes with bounded `max_bytes` cap.
// When compressed, decompressed tar bytes are placed in `decoded_out`; for plain `.tar`, `decoded_out` stays empty (zero copy).
fn tar_list_entries_auto(raw: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&,
                         decoded_out: u8[>..]&, max_bytes: i64 = TAR_DEFAULT_MAX_BYTES) -> bool {
    out.clear();
    csr::csr_clear(names);
    decoded_out.clear();
    if max_bytes <= 0 || raw.len == 0 { return false; }
    let comp = tar_detect_compression(raw);
    if comp != TAR_COMP_NONE {
        if !tar_decompress_kind(comp, raw, decoded_out, max_bytes) { return false; }
        if !tar_list_entries_ext(decoded_out[..], out, names) {
            decoded_out.clear();
            return false;
        }
        return true;
    }
    if raw.len > max_bytes { return false; }
    return tar_list_entries_ext(raw, out, names);
}

// Full POSIX `ustar` + `prefix` + PAX `'x'` + GNU LongName `'L'` archive reader with fail-closed tar-slip, EOF & clean-on-error!
// Writes resolved entry paths into `names` (aligned 1:1 with `out`) and payload byte spans into `out`.
fn tar_list_entries_ext(archive: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&) -> bool {
    out.clear();
    csr::csr_clear(names);
    let ok = tar_list_entries_ext_inner(archive, out, names);
    if !ok {
        out.clear();
        csr::csr_clear(names);
    }
    return ok;
}

// Compact plain-`ustar` span reader: delegates to `tar_list_entries_ext` and fails closed if any entry
// used PAX `'x'`, GNU `'L'`, or `prefix` (preventing raw-header tar-slip or silent path truncation).
fn tar_list_entries(archive: const u8[:], out: TarEntry[>..]&) -> bool {
    var names = csr::CsrBytes {};
    if !tar_list_entries_ext(archive, out, names) { return false; }
    for i in 0..out.len {
        let e = out[i];
        let raw_name = archive[e.name_off..e.name_off + e.name_len];
        if csr::csr_get(names, i) != raw_name {
            out.clear();
            return false;
        }
    }
    return true;
}

// Writes one 512-byte POSIX `ustar` header block.
fn tar_write_hdr_raw(out: u8[>..]&, name: const u8[:], data_len: i64, typeflag: u8) {
    let base = out.len;
    out.resize(base + TAR_BLOCK, 0);
    let nlim = min(name.len, 100);
    for i in 0..nlim { out[base + i] = name[i]; }
    let mode = "0000644";
    for i in 0..7 { out[base + 100 + i] = mode[i]; }
    let z7 = "0000000";
    for i in 0..7 { out[base + 108 + i] = z7[i]; out[base + 116 + i] = z7[i]; }
    var sz = data_len;
    var k: i64 = 10;
    while k >= 0 {
        out[base + 124 + k] = (48 + (sz & 7)) as! u8;
        sz >>= 3;
        k -= 1;
    }
    for i in 0..11 { out[base + 136 + i] = '0'; }
    for i in 148..156 { out[base + i] = ' '; }
    out[base + 156] = typeflag;
    let magic = "ustar";
    for i in 0..5 { out[base + 257 + i] = magic[i]; }
    out[base + 263] = '0'; out[base + 264] = '0';
    var csum: i64 = 0;
    for i in 0..TAR_BLOCK { csum += out[base + i]; }
    var ck: i64 = 5;
    while ck >= 0 {
        out[base + 148 + ck] = (48 + (csum & 7)) as! u8;
        csum >>= 3;
        ck -= 1;
    }
    out[base + 154] = 0;
    out[base + 155] = ' ';
}

// Appends one regular-file entry (`typeflag = '0'`) to a POSIX `ustar` archive buffer.
// Paths > 99 bytes automatically emit a preceding POSIX PAX `'x'` extended header!
fn tar_append_file(out: u8[>..]&, name: const u8[:], data: const u8[:]) -> bool {
    if !tar_valid_rel_path(name) || data.len < 0 || data.len >= (1 << 33) { return false; }
    if name.len > 99 {
        var pax_body: u8[>..] = [];
        var rec_core: u8[>..] = [];
        format(rec_core, " path=", name, "\n");
        var total_len = rec_core.len + 1;
        var len_s: u8[>..] = [];
        for _ in 0..4 {
            len_s.clear();
            format(len_s, total_len);
            if len_s.len + rec_core.len == total_len { break; }
            total_len = len_s.len + rec_core.len;
        }
        format(pax_body, total_len, rec_core[..]);
        tar_write_hdr_raw(out, "PaxHeader", pax_body.len, 'x');
        out.append(pax_body[..]);
        let prem = pax_body.len % TAR_BLOCK;
        if prem != 0 { out.resize(out.len + (TAR_BLOCK - prem), 0); }
        tar_write_hdr_raw(out, name[..99], data.len, '0');
    } else {
        tar_write_hdr_raw(out, name, data.len, '0');
    }
    out.append(data);
    let rem = data.len % TAR_BLOCK;
    if rem != 0 { out.resize(out.len + (TAR_BLOCK - rem), 0); }
    return true;
}

fn tar_finish(out: u8[>..]&) {
    out.resize(out.len + TAR_BLOCK * 2, 0);
}

// Pre-validates every regular-file entry path and cumulative payload budget before writing any bytes.
fn tar_validate_extract_entries(ents: const TarEntry[:], enames: const csr::CsrBytes&, max_bytes: i64) -> bool {
    if max_bytes <= 0 { return false; }
    var total_bytes: i64 = 0;
    for ei in 0..ents.len {
        let ent = ents[ei];
        if ent.typeflag != '0' { continue; }
        let nm = csr::csr_get(enames, ei);
        if nm == "." || nm[nm.len - 1] == '/' || ends_with(nm, "/.") { return false; }
        if ent.data_len < 0 || ent.data_len > max_bytes - total_bytes { return false; }
        total_bytes += ent.data_len;
    }
    return true;
}

fn tar_write_jailed_entry(dst_dir: const u8[:], nm: const u8[:], payload: const u8[:], dst_p: u8[>..]&) -> bool {
    dst_p.clear();
    fs::join(dst_p, dst_dir, nm);
    var p_len: i64 = dst_p.len;
    while p_len > 0 && dst_p[p_len - 1] != '/' && dst_p[p_len - 1] != '\\' { p_len -= 1; }
    if p_len > 1 { let _ = fs::make_dirs(dst_p[..p_len - 1]); }
    return cap_write_file_raw(dst_dir, nm, payload);
}

// Fail-closed jailed in-process POSIX tar extraction into `dst_dir` (handles `.tar`, `.tar.gz`, `.tar.zst`,
// `ustar`, `prefix`, PAX `'x'`/`'g'`, GNU `'L'`, rejects tar-slip, zip bombs > `max_bytes`, bad checksums,
// and symlink/reparse escapes via `cap_write_file_raw`).
fn tar_extract_to_dir(tar_raw: const u8[:], dst_dir: const u8[:],
                      max_bytes: i64 = TAR_DEFAULT_MAX_BYTES) -> bool {
    if dst_dir.len == 0 { return false; }
    var ents: TarEntry[>..] = [];
    var enames = csr::CsrBytes {};
    var decoded: u8[>..] = [];
    if !tar_list_entries_auto(tar_raw, ents, enames, decoded, max_bytes) { return false; }
    if !tar_validate_extract_entries(ents[..], enames, max_bytes) { return false; }
    if !fs::make_dirs(dst_dir) { return false; }
    let src = if decoded.len > 0 { decoded[..] } else { tar_raw };
    var dst_p: u8[>..] = [];
    for ei in 0..ents.len {
        let ent = ents[ei];
        if ent.typeflag != '0' { continue; }
        let nm = csr::csr_get(enames, ei);
        if !tar_write_jailed_entry(dst_dir, nm, src[ent.data_off..ent.data_off + ent.data_len], dst_p) { return false; }
    }
    return true;
}

// Streaming O(N_files) pread/seek jailed tar extractor (`53C-PERF-ON-FLOOR`): avoids slurping full plain `.tar`
// archives into RAM by scanning 512B headers via `tar_scan_fd` and streaming one file payload at a time into
// a reused buffer. Automatically falls back to bounded `tar_extract_to_dir` for `.tar.gz` / `.tar.zst`.
fn tar_extract_fd(path: const u8[:], dst_dir: const u8[:],
                  max_bytes: i64 = TAR_DEFAULT_MAX_BYTES) -> bool {
    if path.len == 0 || dst_dir.len == 0 || max_bytes <= 0 { return false; }
    let info, ok_st = stat(path);
    if !ok_st || !info.is_file || info.size <= 0 { return false; }
    var hdr4: u8[>..] = [];
    let sniff_n = if info.size < 4 { info.size } else { 4 };
    if read_file(path, 0, sniff_n, hdr4) != sniff_n { return false; }
    if tar_detect_compression(hdr4[..]) != TAR_COMP_NONE {
        // Bound compressed input read by `max_bytes + 4096` (saturating) to prevent OOM or TOCTOU growth.
        let raw_cap = if max_bytes > 0x7fffffffffffffff - 4096 { 0x7fffffffffffffff } else { max_bytes + 4096 };
        if info.size > raw_cap { return false; }
        let read_lim = if raw_cap < 0x7fffffffffffffff { raw_cap + 1 } else { raw_cap };
        var raw: u8[>..] = [];
        let got = read_file(path, 0, read_lim, raw);
        if got <= 0 || raw.len > raw_cap || raw.len != info.size { return false; }
        return tar_extract_to_dir(raw[..], dst_dir, max_bytes);
    }
    // Enforce archive byte ceiling before scanning headers (parity with `tar_extract_to_dir`, blocks 0B-file floods).
    if info.size > max_bytes { return false; }
    var ents: TarEntry[>..] = [];
    var enames = csr::CsrBytes {};
    if !tar_scan_fd(path, ents, enames) { return false; }
    if !tar_validate_extract_entries(ents[..], enames, max_bytes) { return false; }
    if !fs::make_dirs(dst_dir) { return false; }
    var payload: u8[>..] = [];
    var dst_p: u8[>..] = [];
    for ei in 0..ents.len {
        let ent = ents[ei];
        if ent.typeflag != '0' { continue; }
        let nm = csr::csr_get(enames, ei);
        if !tar_read_entry_fd(path, ent, payload, max_bytes) { return false; }
        if !tar_write_jailed_entry(dst_dir, nm, payload[..], dst_p) { return false; }
    }
    return true;
}
