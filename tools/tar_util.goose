// Stage 50C (`CP-181`): Shared Pure-Goose POSIX `ustar` Tar Utility (`tools/tar_util.goose`).
// Eliminates shelling out to external `tar -xf` across `audit.goose` / `upgrade_check.goose` / `evidence_bundle.goose`.
import std, binary;

namespace tar_util;

const TAR_BLOCK: i64 = 512;

struct TarEntry {
    name_off: i64 = 0,
    name_len: i64 = 0,
    data_off: i64 = 0,
    data_len: i64 = 0,
    typeflag: u8  = '0',
}

pure fn tar_parse_octal(buf: const u8[:]) -> i64, bool {
    var i: i64 = 0;
    while i < buf.len && (buf[i] == ' ' || buf[i] == 0) { i += 1; }
    if i >= buf.len { return 0, true; }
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

pure fn tar_verify_checksum(hdr: const u8[:]) -> bool {
    if hdr.len < TAR_BLOCK { return false; }
    let want, ok = tar_parse_octal(hdr[148..156]);
    if !ok { return false; }
    var sum: i64 = 0;
    for i in 0..TAR_BLOCK {
        sum += if i >= 148 && i < 156 { 32 } else { hdr[i] };
    }
    return sum == want;
}

// Parses a POSIX `ustar` archive buffer in-place (zero allocation for payload bytes, safe bounds checks!).
fn tar_list_entries(archive: const u8[:], out: TarEntry[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos + TAR_BLOCK <= archive.len {
        let hdr = archive[pos..pos + TAR_BLOCK];
        // Two consecutive all-zero 512 B blocks terminate a tar stream.
        var all_zero = true;
        for i in 0..TAR_BLOCK {
            if hdr[i] != 0 { all_zero = false; break; }
        }
        if all_zero { return true; }
        if !tar_verify_checksum(hdr) { return false; }
        var nlen: i64 = 0;
        while nlen < 100 && hdr[nlen] != 0 { nlen += 1; }
        let sz, ok_sz = tar_parse_octal(hdr[124..136]);
        if !ok_sz || sz < 0 { return false; }
        let data_off = pos + TAR_BLOCK;
        let rem = sz % TAR_BLOCK;
        let tpad = if rem == 0 { 0 } else { TAR_BLOCK - rem };
        if sz > archive.len - data_off || tpad > archive.len - data_off - sz { return false; }
        out.push(TarEntry {
            name_off: pos,
            name_len: nlen,
            data_off: data_off,
            data_len: sz,
            typeflag: hdr[156],
        });
        pos = data_off + sz + tpad;
    }
    return true;
}

// Appends one regular-file entry (`typeflag = '0'`) to a POSIX `ustar` archive buffer.
fn tar_append_file(out: u8[>..]&, name: const u8[:], data: const u8[:]) -> bool {
    if name.len == 0 || name.len > 99 || data.len < 0 || data.len >= (1 << 33) { return false; }
    for c in name { if c == 0 { return false; } }
    let base = out.len;
    out.resize(base + TAR_BLOCK, 0);
    for i in 0..name.len { out[base + i] = name[i]; }
    // Mode "0000644\0", uid/gid "0000000\0"
    let mode = "0000644";
    for i in 0..7 { out[base + 100 + i] = mode[i]; }
    let z7 = "0000000";
    for i in 0..7 { out[base + 108 + i] = z7[i]; out[base + 116 + i] = z7[i]; }
    // 11-digit octal size
    var sz = data.len;
    var k: i64 = 10;
    while k >= 0 {
        out[base + 124 + k] = (48 + (sz & 7)) as! u8;
        sz >>= 3;
        k -= 1;
    }
    // mtime "00000000000\0" (deterministic 0!)
    for i in 0..11 { out[base + 136 + i] = '0'; }
    for i in 148..156 { out[base + i] = ' '; }
    out[base + 156] = '0';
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
    out.append(data);
    let rem = data.len % TAR_BLOCK;
    if rem != 0 { out.resize(out.len + (TAR_BLOCK - rem), 0); }
    return true;
}

fn tar_finish(out: u8[>..]&) {
    out.resize(out.len + TAR_BLOCK * 2, 0);
}
