// Stage 53C (`53C-TAR-SEEK`): O(N_files) pread/seek `tar_scan_fd`, `tar_read_entry_fd`, and
// bounded `.tar.gz` / `.tar.zst` magic-byte auto-detect verification suite.
import std, os, fs, csr, gzip, zstd, test;
import gfork_pack.tar_util;

fn craft_raw_hdr(out: u8[>..]&, name: const u8[:], body: const u8[:], tflag: u8) {
    tar_util::tar_write_hdr_raw(out, name, body.len, tflag);
    out.append(body);
    let rem = body.len % 512;
    if rem != 0 { out.resize(out.len + (512 - rem), 0); }
}

fn test_scan_fd_parity(t: test::Suite&, tmp_dir: const u8[:]) {
    var arc: u8[>..] = [];
    assert(tar_util::tar_append_file(arc, "alpha.txt", "hello-alpha"));
    let long_p = "deep/nested/directory/structure/exceeding/one/hundred/bytes/for/posix/pax/extended/header/validation/file_payload_end.tla";
    assert(long_p.len > 100);
    assert(tar_util::tar_append_file(arc, long_p, "pax-payload-data"));
    // GNU LongName 'L' entry + empty file + directory '5'.
    craft_raw_hdr(arc, "././@LongLink", "gnu/long/path/entry.cfg\0", 'L');
    craft_raw_hdr(arc, "truncated", "gnu-body-123", '0');
    craft_raw_hdr(arc, "empty_dir/", "", '5');
    assert(tar_util::tar_append_file(arc, "empty.bin", ""));
    tar_util::tar_finish(arc);

    var fpath: u8[>..] = [];
    fs::join(fpath, tmp_dir, "parity.tar");
    assert(write_file(fpath[..], arc[..]));

    var m_ents: tar_util::TarEntry[>..] = [];
    var m_names = csr::CsrBytes {};
    let ok_mem = tar_util::tar_list_entries_ext(arc[..], m_ents, m_names);

    var f_ents: tar_util::TarEntry[>..] = [];
    var f_names = csr::CsrBytes {};
    let ok_fd = tar_util::tar_scan_fd(fpath[..], f_ents, f_names);

    var eq = ok_mem && ok_fd && m_ents.len == 5 && f_ents.len == m_ents.len;
    if eq {
        for i in 0..m_ents.len {
            if csr::csr_get(m_names, i) != csr::csr_get(f_names, i) { eq = false; }
            if m_ents[i].data_off != f_ents[i].data_off ||
               m_ents[i].data_len != f_ents[i].data_len ||
               m_ents[i].typeflag != f_ents[i].typeflag { eq = false; }
        }
    }

    // Random-access payload verification via `tar_read_entry_fd` (regular, PAX, GNU, empty).
    var buf: u8[>..] = [];
    let ok_r0 = eq && tar_util::tar_read_entry_fd(fpath[..], f_ents[0], buf) && buf[..] == "hello-alpha";
    let ok_r1 = eq && tar_util::tar_read_entry_fd(fpath[..], f_ents[1], buf) && buf[..] == "pax-payload-data";
    let ok_r2 = eq && tar_util::tar_read_entry_fd(fpath[..], f_ents[2], buf) && buf[..] == "gnu-body-123";
    let ok_r4 = eq && tar_util::tar_read_entry_fd(fpath[..], f_ents[4], buf) && buf.len == 0;
    let rej_cap = eq && !tar_util::tar_read_entry_fd(fpath[..], f_ents[1], buf, 4) && buf.len == 0;
    // PAX `size=` override + ustar `prefix` + PAX `'g'` on `tar_scan_fd` (seek-stride parity).
    var ext_arc: u8[>..] = [];
    craft_raw_hdr(ext_arc, "GlobalPax", "14 comment=ok\n", 'g');
    // PAX `size=7` overrides octal 0 in following header.
    craft_raw_hdr(ext_arc, "PaxSz", "10 size=7\n", 'x');
    tar_util::tar_write_hdr_raw(ext_arc, "pax_sized.txt", 0, '0');
    ext_arc.append("1234567");
    ext_arc.resize(ext_arc.len + (512 - 7), 0);
    // ustar `prefix` field (offset 345..500) combined with `name`.
    let pbase = ext_arc.len;
    tar_util::tar_write_hdr_raw(ext_arc, "leaf.txt", 4, '0');
    let pfx = "pref/dir";
    for j in 0..pfx.len { ext_arc[pbase + 345 + j] = pfx[j]; }
    // Recompute header checksum after setting prefix.
    for j in 148..156 { ext_arc[pbase + j] = ' '; }
    var pcs: i64 = 0;
    for j in 0..512 { pcs += ext_arc[pbase + j]; }
    var ck: i64 = 5;
    while ck >= 0 { ext_arc[pbase + 148 + ck] = (48 + (pcs & 7)) as! u8; pcs >>= 3; ck -= 1; }
    ext_arc[pbase + 154] = 0; ext_arc[pbase + 155] = ' ';
    ext_arc.append("abcd");
    ext_arc.resize(ext_arc.len + (512 - 4), 0);
    tar_util::tar_finish(ext_arc);

    var p_ext: u8[>..] = [];
    fs::join(p_ext, tmp_dir, "pax_ext.tar");
    assert(write_file(p_ext[..], ext_arc[..]));
    var e_ents: tar_util::TarEntry[>..] = [];
    var e_names = csr::CsrBytes {};
    let ok_ext_fd = tar_util::tar_scan_fd(p_ext[..], e_ents, e_names) && e_ents.len == 2 &&
                    csr::csr_get(e_names, 0) == "pax_sized.txt" && e_ents[0].data_len == 7 &&
                    csr::csr_get(e_names, 1) == "pref/dir/leaf.txt" &&
                    tar_util::tar_read_entry_fd(p_ext[..], e_ents[0], buf) && buf[..] == "1234567" &&
                    tar_util::tar_read_entry_fd(p_ext[..], e_ents[1], buf) && buf[..] == "abcd";
    // Reject invalid TarEntry bounds in `tar_read_entry_fd` (dir '5', unaligned, negative len, OOB).
    let rej_dir_ent = eq && !tar_util::tar_read_entry_fd(fpath[..], f_ents[3], buf);
    let rej_unaligned = !tar_util::tar_read_entry_fd(p_ext[..], tar_util::TarEntry { data_off: 513, data_len: 1, typeflag: '0' }, buf);
    let rej_neg_len = !tar_util::tar_read_entry_fd(p_ext[..], tar_util::TarEntry { data_off: 512, data_len: -1, typeflag: '0' }, buf);
    let rej_oob = !tar_util::tar_read_entry_fd(p_ext[..], tar_util::TarEntry { data_off: 512, data_len: ext_arc.len, typeflag: '0' }, buf);
    let _ = delete_file(p_ext[..]);
    let _ = delete_file(fpath[..]);
    test::check(t, "tar_scan_fd_parity_and_read_entry",
                eq && ok_r0 && ok_r1 && ok_r2 && ok_r4 && rej_cap &&
                ok_ext_fd && rej_dir_ent && rej_unaligned && rej_neg_len && rej_oob, "");
}

fn test_scan_fd_large_seek(t: test::Suite&, tmp_dir: const u8[:]) {
    // 16 MiB archive (4 x 4 MiB files + 1 trailing sentinel) scanned in O(N_files) pread/seek I/O.
    var big: u8[>..] = [];
    big.resize(4194304, 0x5A);
    var arc: u8[>..] = [];
    assert(tar_util::tar_append_file(arc, "chunk0.bin", big[..]));
    assert(tar_util::tar_append_file(arc, "chunk1.bin", big[..]));
    assert(tar_util::tar_append_file(arc, "chunk2.bin", big[..]));
    assert(tar_util::tar_append_file(arc, "chunk3.bin", big[..]));
    assert(tar_util::tar_append_file(arc, "meta/sentinel.json", "{\"ok\":true,\"n\":53}"));
    tar_util::tar_finish(arc);

    var fpath: u8[>..] = [];
    fs::join(fpath, tmp_dir, "large16m.tar");
    assert(write_file(fpath[..], arc[..]));

    var ents: tar_util::TarEntry[>..] = [];
    var names = csr::CsrBytes {};
    let ok_scan = tar_util::tar_scan_fd(fpath[..], ents, names);
    var sent: u8[>..] = [];
    let ok_last = ok_scan && ents.len == 5 &&
                  csr::csr_get(names, 4) == "meta/sentinel.json" &&
                  tar_util::tar_read_entry_fd(fpath[..], ents[4], sent) &&
                  sent[..] == "{\"ok\":true,\"n\":53}";
    let _ = delete_file(fpath[..]);
    test::check(t, "tar_scan_fd_16mib_seek_and_tail_read", ok_last, "");
}

fn test_compressed_auto_detect(t: test::Suite&, tmp_dir: const u8[:]) {
    var arc: u8[>..] = [];
    assert(tar_util::tar_append_file(arc, "dir/hello.txt", "compressed-hello"));
    assert(tar_util::tar_append_file(arc, "dir/sub/val.txt", "42"));
    tar_util::tar_finish(arc);

    var gz_arc: u8[>..] = [];
    gzip::compress(arc[..], gz_arc);
    var zst_arc: u8[>..] = [];
    zstd::compress(arc[..], zst_arc);

    let det_ok = tar_util::tar_detect_compression(arc[..]) == tar_util::TAR_COMP_NONE &&
                 tar_util::tar_detect_compression(gz_arc[..]) == tar_util::TAR_COMP_GZIP &&
                 tar_util::tar_detect_compression(zst_arc[..]) == tar_util::TAR_COMP_ZSTD;

    // `tar_list_entries_auto` on plain (zero-copy decoded_out empty), `.tar.gz`, and `.tar.zst`.
    var ents: tar_util::TarEntry[>..] = [];
    var names = csr::CsrBytes {};
    var dec: u8[>..] = [];
    let ok_plain = tar_util::tar_list_entries_auto(arc[..], ents, names, dec) &&
                   ents.len == 2 && dec.len == 0 && csr::csr_get(names, 0) == "dir/hello.txt";
    let ok_gz = tar_util::tar_list_entries_auto(gz_arc[..], ents, names, dec) &&
                ents.len == 2 && dec.len == arc.len && csr::csr_get(names, 1) == "dir/sub/val.txt";
    let ok_zst = tar_util::tar_list_entries_auto(zst_arc[..], ents, names, dec) &&
                 ents.len == 2 && dec.len == arc.len && csr::csr_get(names, 1) == "dir/sub/val.txt";

    // Transparent `tar_extract_to_dir` on `.tar.gz` and `.tar.zst`.
    var gz_dir: u8[>..] = [];
    var zst_dir: u8[>..] = [];
    fs::join(gz_dir, tmp_dir, "ex_gz");
    fs::join(zst_dir, tmp_dir, "ex_zst");
    let _ = fs::make_dirs(gz_dir[..]);
    let _ = fs::make_dirs(zst_dir[..]);
    let ex_gz = tar_util::tar_extract_to_dir(gz_arc[..], gz_dir[..]);
    let ex_zst = tar_util::tar_extract_to_dir(zst_arc[..], zst_dir[..]);

    var f1: u8[>..] = []; var f2: u8[>..] = [];
    fs::join(f1, gz_dir[..], "dir/hello.txt");
    fs::join(f2, zst_dir[..], "dir/sub/val.txt");
    let b1, r1 = read_file(f1[..]);
    let b2, r2 = read_file(f2[..]);
    test::check(t, "tar_auto_detect_gzip_zstd_list_and_extract",
                det_ok && ok_plain && ok_gz && ok_zst && ex_gz && ex_zst &&
                r1 && b1[..] == "compressed-hello" && r2 && b2[..] == "42", "");
}

fn test_zip_bomb_and_adversarial(t: test::Suite&, tmp_dir: const u8[:]) {
    // 256 KiB zero-filled tar compresses to <1 KiB in gzip/zstd; cap at 4096 B MUST fail closed!
    var zeros: u8[>..] = [];
    zeros.resize(262144, 0);
    var bomb_tar: u8[>..] = [];
    assert(tar_util::tar_append_file(bomb_tar, "zeros.bin", zeros[..]));
    tar_util::tar_finish(bomb_tar);

    var bomb_gz: u8[>..] = [];
    gzip::compress(bomb_tar[..], bomb_gz);
    var bomb_zst: u8[>..] = [];
    zstd::compress(bomb_tar[..], bomb_zst);

    var out_dec: u8[>..] = [];
    var ents: tar_util::TarEntry[>..] = [];
    var names = csr::CsrBytes {};
    let rej_gz_bomb = !tar_util::tar_auto_decompress(bomb_gz[..], out_dec, 4096) && out_dec.len == 0;
    let rej_zst_bomb = !tar_util::tar_auto_decompress(bomb_zst[..], out_dec, 4096) && out_dec.len == 0;
    let rej_plain_cap = !tar_util::tar_auto_decompress(bomb_tar[..], out_dec, 4096) && out_dec.len == 0;
    let rej_zero_cap = !tar_util::tar_auto_decompress(bomb_gz[..], out_dec, 0) &&
                       !tar_util::tar_auto_decompress(bomb_gz[..], out_dec, -1);

    // Corrupt gzip & zstd streams fail closed.
    let bad_gz: u8[6] = [0x1F, 0x8B, 0x08, 0x00, 0xFF, 0xFF];
    let bad_zst: u8[8] = [0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0xFF, 0xFF];
    let rej_bad_comp = !tar_util::tar_list_entries_auto(bad_gz[..], ents, names, out_dec) &&
                       !tar_util::tar_list_entries_auto(bad_zst[..], ents, names, out_dec) &&
                       ents.len == 0 && out_dec.len == 0;

    // Adversarial `tar_scan_fd`: tar-slip, bad checksum, dangling PAX, truncated, non-existent, compressed file.
    var slip_tar: u8[>..] = [];
    craft_raw_hdr(slip_tar, "../escape.txt", "x", '0');
    tar_util::tar_finish(slip_tar);
    var p_slip: u8[>..] = [];
    fs::join(p_slip, tmp_dir, "slip.tar");
    assert(write_file(p_slip[..], slip_tar[..]));

    var bad_cs = slip_tar;
    bad_cs[0] = 'a'; bad_cs[1] = 'b'; // corrupt header without updating checksum
    var p_cs: u8[>..] = [];
    fs::join(p_cs, tmp_dir, "badcs.tar");
    assert(write_file(p_cs[..], bad_cs[..]));

    var dang_pax: u8[>..] = [];
    craft_raw_hdr(dang_pax, "PaxHeader", "11 path=ok\n", 'x');
    tar_util::tar_finish(dang_pax);
    var p_dang: u8[>..] = [];
    fs::join(p_dang, tmp_dir, "dang.tar");
    assert(write_file(p_dang[..], dang_pax[..]));

    var p_trunc: u8[>..] = [];
    fs::join(p_trunc, tmp_dir, "trunc.tar");
    assert(write_file(p_trunc[..], slip_tar[..513]));

    var p_gz: u8[>..] = [];
    fs::join(p_gz, tmp_dir, "arc.tar.gz");
    assert(write_file(p_gz[..], bomb_gz[..]));

    // Pre-seed `ents` & `names` to prove clean-on-error clears prior contents!
    ents.push(tar_util::TarEntry {});
    let _ = csr::csr_push(names, "stale");
    let rej_slip = !tar_util::tar_scan_fd(p_slip[..], ents, names) && ents.len == 0 && csr::csr_len(names) == 0;
    let rej_cs = !tar_util::tar_scan_fd(p_cs[..], ents, names) && ents.len == 0;
    let rej_dang = !tar_util::tar_scan_fd(p_dang[..], ents, names) && ents.len == 0;
    let rej_trunc = !tar_util::tar_scan_fd(p_trunc[..], ents, names) && ents.len == 0;
    let rej_gz_fd = !tar_util::tar_scan_fd(p_gz[..], ents, names) && ents.len == 0;
    let rej_missing = !tar_util::tar_scan_fd("/nonexistent_gfork_53c_tar_seek.tar", ents, names) && ents.len == 0;
    let rej_dir = !tar_util::tar_scan_fd(tmp_dir, ents, names) && ents.len == 0;

    let _ = delete_file(p_slip[..]);
    let _ = delete_file(p_cs[..]);
    let _ = delete_file(p_dang[..]);
    let _ = delete_file(p_trunc[..]);
    let _ = delete_file(p_gz[..]);

    // Empty valid 1024B tar (plain / .tar.gz / .tar.zst / tar_scan_fd) + 0-byte compressed payloads fail closed.
    var empty_tar: u8[>..] = [];
    tar_util::tar_finish(empty_tar);
    var empty_gz: u8[>..] = []; gzip::compress(empty_tar[..], empty_gz);
    var empty_zst: u8[>..] = []; zstd::compress(empty_tar[..], empty_zst);
    var p_emp: u8[>..] = [];
    fs::join(p_emp, tmp_dir, "empty.tar");
    assert(write_file(p_emp[..], empty_tar[..]));
    let ok_empty = tar_util::tar_scan_fd(p_emp[..], ents, names) && ents.len == 0 &&
                   tar_util::tar_list_entries_auto(empty_tar[..], ents, names, out_dec) && ents.len == 0 &&
                   tar_util::tar_list_entries_auto(empty_gz[..], ents, names, out_dec) && ents.len == 0 &&
                   tar_util::tar_list_entries_auto(empty_zst[..], ents, names, out_dec) && ents.len == 0;
    let _ = delete_file(p_emp[..]);

    var z0_gz: u8[>..] = []; gzip::compress("", z0_gz);
    var z0_zst: u8[>..] = []; zstd::compress("", z0_zst);
    let rej_z0 = !tar_util::tar_list_entries_auto(z0_gz[..], ents, names, out_dec) && out_dec.len == 0 &&
                 !tar_util::tar_list_entries_auto(z0_zst[..], ents, names, out_dec) && out_dec.len == 0;

    // Stacked PAX 'x' + GNU 'L' metadata fails closed; trailing-slash regular file & empty dst_dir fail closed.
    var stacked_meta: u8[>..] = [];
    craft_raw_hdr(stacked_meta, "Pax1", "10 size=4\n", 'x');
    craft_raw_hdr(stacked_meta, "@LongLink", "foo.txt\0", 'L');
    craft_raw_hdr(stacked_meta, "foo.txt", "abcd", '0');
    tar_util::tar_finish(stacked_meta);
    let rej_stacked = !tar_util::tar_list_entries_ext(stacked_meta[..], ents, names);

    var trail_tar: u8[>..] = [];
    assert(tar_util::tar_append_file(trail_tar, "ok.txt", "must-not-be-written"));
    craft_raw_hdr(trail_tar, "dir_as_file/", "abc", '0');
    tar_util::tar_finish(trail_tar);
    var ex_bad: u8[>..] = [];
    fs::join(ex_bad, tmp_dir, "ex_bad");
    let rej_trail_call = !tar_util::tar_extract_to_dir(trail_tar[..], ex_bad[..]);
    let _, ex_bad_exists = stat(ex_bad[..]);
    let rej_extract_bad = rej_trail_call && !ex_bad_exists &&
                          !tar_util::tar_extract_to_dir(empty_tar[..], "");

    test::check(t, "tar_zip_bomb_and_adversarial_fail_closed",
                rej_gz_bomb && rej_zst_bomb && rej_plain_cap && rej_zero_cap && rej_bad_comp &&
                rej_slip && rej_cs && rej_dang && rej_trunc && rej_gz_fd && rej_missing && rej_dir &&
                ok_empty && rej_z0 && rej_stacked && rej_extract_bad, "");
}

fn main() {
    var t = test::begin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var tmp_dir: u8[>..] = [];
    format(tmp_dir, td[..], "/gfork_53c_tar_seek_", pid());
    let _ = fs::make_dirs(tmp_dir[..]);
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    test_scan_fd_parity(t, tmp_dir[..]);
    test_scan_fd_large_seek(t, tmp_dir[..]);
    test_compressed_auto_detect(t, tmp_dir[..]);
    test_zip_bomb_and_adversarial(t, tmp_dir[..]);

    let rc = test::finish(t, "phase53c_tar_seek_verify");
    if rc != 0 { exit(rc); }
}
