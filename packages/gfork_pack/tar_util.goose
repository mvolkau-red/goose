// Stage 50C (`CP-181`) + Stage 52A-0 (`CP-206`): Shared Pure-Goose POSIX `ustar`/PAX/GNU-LongName Tar Utility
// (`packages/gfork_pack/tar_util.goose`, relocated from `tools/tar_util.goose` into Cone-Foundation `gfork_pack`).
// Eliminates shelling out to external `tar -xf` across `gfork_tla`, `upgrade_check`, & `evidence_bundle`.
namespace tar_util;

import std, binary, csr, fs;

const TAR_BLOCK: i64 = 512;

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

fn tar_list_entries_ext_inner(archive: const u8[:], out: TarEntry[>..]&, names: csr::CsrBytes&) -> bool {
    if archive.len < TAR_BLOCK * 2 || (archive.len % TAR_BLOCK) != 0 { return false; }
    var pos: i64 = 0;
    var saw_zero_eof = false;
    var full_name:    u8[>..] = [];
    var pax_path:     u8[>..] = [];
    var has_pax_path = false;
    var has_pending_meta = false;
    var pax_size:     i64 = -1;
    while pos + TAR_BLOCK <= archive.len {
        let hdr = archive[pos..pos + TAR_BLOCK];
        var all_zero = true;
        for b in hdr {
            if b != 0 { all_zero = false; break; }
        }
        if all_zero {
            if has_pending_meta { return false; }
            saw_zero_eof = true;
            break;
        }
        if !tar_verify_checksum(hdr) { return false; }
        let raw_sz, ok_sz = tar_parse_octal(hdr[124..136], true);
        if !ok_sz || raw_sz < 0 { return false; }
        let tflag = hdr[156];
        let fsize = if (tflag == 0 || tflag == '0') && pax_size >= 0 { pax_size } else { raw_sz };
        let data_off = pos + TAR_BLOCK;
        if fsize < 0 || fsize > archive.len - data_off { return false; }
        let blocks = (fsize + TAR_BLOCK - 1) / TAR_BLOCK;
        if blocks > (archive.len - data_off) / TAR_BLOCK { return false; }

        if tflag == 'x' {
            pax_path.clear();
            has_pax_path = false;
            pax_size = -1;
            if !tar_parse_pax_records(archive[data_off..data_off + fsize], pax_path, has_pax_path, pax_size) { return false; }
            has_pending_meta = true;
        } else if tflag == 'L' {
            let gn = archive[data_off..data_off + fsize];
            let ge = tar_cstr_end(gn);
            pax_path.clear();
            pax_path.append(gn[..ge]);
            has_pax_path = true;
            pax_size = -1;
            has_pending_meta = true;
        } else if tflag == 'g' {
            // Reject dangling `'x'`/`'L'` before `'g'`, validate `'g'` syntax, and fail closed on global `path=`/`size=`.
            if has_pending_meta { return false; }
            var g_path: u8[>..] = [];
            var g_has_p = false;
            var g_sz: i64 = -1;
            if !tar_parse_pax_records(archive[data_off..data_off + fsize], g_path, g_has_p, g_sz) { return false; }
            if g_has_p || g_sz >= 0 { return false; }
        } else if tflag == 0 || tflag == '0' || tflag == '5' {
            full_name.clear();
            if has_pax_path {
                full_name.append(pax_path[..]);
            } else {
                let nend = tar_cstr_end(hdr[0..100]);
                let pend = tar_cstr_end(hdr[345..500]);
                if pend > 0 {
                    full_name.append(hdr[345..345 + pend]);
                    if full_name[full_name.len - 1] != '/' { full_name.push('/'); }
                }
                full_name.append(hdr[0..nend]);
            }
            pax_path.clear();
            has_pax_path = false;
            has_pending_meta = false;
            pax_size = -1;
            if !tar_valid_rel_path(full_name[..]) { return false; }
            let _ = csr::csr_push(names, full_name[..]);
            out.push(TarEntry {
                name_off: pos,
                name_len: tar_cstr_end(hdr[0..100]),
                data_off: data_off,
                data_len: fsize,
                typeflag: if tflag == 0 { '0' } else { tflag },
            });
        } else {
            pax_path.clear();
            has_pax_path = false;
            has_pending_meta = false;
            pax_size = -1;
        }
        pos = data_off + blocks * TAR_BLOCK;
    }
    return saw_zero_eof && !has_pending_meta;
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

// Fail-closed in-process POSIX tar extraction into `dst_dir` (handles `ustar`, `prefix`, PAX `'x'`/`'g'`, GNU `'L'`,
// rejects tar-slip paths, malformed checksums, and partial writes). Eliminates spawning external `tar -xf`.
fn tar_extract_to_dir(tar_raw: const u8[:], dst_dir: const u8[:]) -> bool {
    var ents: TarEntry[>..] = [];
    var enames = csr::CsrBytes {};
    if !tar_list_entries_ext(tar_raw, ents, enames) { return false; }
    for ei in 0..ents.len {
        let ent = ents[ei];
        let nm = csr::csr_get(enames, ei);
        if nm.len == 0 || ent.typeflag == '5' { continue; }
        if ent.typeflag != 0 && ent.typeflag != '0' { continue; }
        var dst_p: u8[>..] = [];
        fs::join(dst_p, dst_dir, nm);
        var p_len: i64 = dst_p.len;
        while p_len > 0 && dst_p[p_len - 1] != '/' && dst_p[p_len - 1] != '\\' { p_len -= 1; }
        if p_len > 1 { let _ = fs::make_dirs(dst_p[..p_len - 1]); }
        if !write_file(dst_p[..], tar_raw[ent.data_off..ent.data_off + ent.data_len]) { return false; }
    }
    return true;
}
