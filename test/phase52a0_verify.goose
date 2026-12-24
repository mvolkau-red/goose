// Stage 52A-0 (`CP-206`/`180r`/`195r`) Verification Gate (`test/phase52a0_verify.goose`):
//   1. `bits::Mask2048` (264 B POD) algebra, mismatched lengths, dirty tail-bit resistance & cross-64K `PAC` round-trip
//   2. Canonical `PAC` bijection (1 set <-> 1 exact wire & BLAKE3 digest across Inline64, ARRAY, BITMAP, RUN, INV_ARRAY + tie-breaks)
//   3. `PAC` set algebra (`or`, `and`, `xor`, `andnot`, aliasing, `subset`, `eq`, `intersects`, `to_u32s`) & `OP_DELTA`
//   4. Fail-closed `pac_decode` rejecting non-canonical tag, non-canonical inline64, malformed ARRAY/INV/RUN/BITMAP & bad EOF/mode
//   5. Relocated `gfork_pack.riblt` & upgraded `gfork_pack.tar_util` (ustar, `prefix`, PAX `'x'` path/size/scope, GNU `'L'`, tar-slip, signed/blank checksum)
//   6. `scripts/package_release.py` `--profile tla` bundles `packages/gfork_pack` & legacy files deleted
import std, os, fs, bits, csr, blake3, binary;
import gfork_pack.pac;
import gfork_pack.riblt;
import gfork_pack.tar_util;

// Helper to craft a raw 512-byte ustar header with valid checksum (for adversarial reader tests!).
fn craft_tar_hdr(out: u8[>..]&, name: const u8[:], prefix: const u8[:], data_len: i64, typeflag: u8) {
    let base = out.len;
    out.resize(base + 512, 0);
    for i in 0..min(name.len, 100) { out[base + i] = name[i]; }
    for i in 0..min(prefix.len, 155) { out[base + 345 + i] = prefix[i]; }
    let mode = "0000644";
    for i in 0..7 { out[base + 100 + i] = mode[i]; }
    var sz = data_len;
    var k: i64 = 10;
    while k >= 0 { out[base + 124 + k] = (48 + (sz & 7)) as! u8; sz >>= 3; k -= 1; }
    for i in 148..156 { out[base + i] = ' '; }
    out[base + 156] = typeflag;
    let magic = "ustar";
    for i in 0..5 { out[base + 257 + i] = magic[i]; }
    out[base + 263] = '0'; out[base + 264] = '0';
    var csum: i64 = 0;
    for i in 0..512 { csum += out[base + i]; }
    var ck: i64 = 5;
    while ck >= 0 { out[base + 148 + ck] = (48 + (csum & 7)) as! u8; csum >>= 3; ck -= 1; }
    out[base + 154] = 0; out[base + 155] = ' ';
}

fn pad_tar_block(out: u8[>..]&) {
    let rem = out.len % 512;
    if rem != 0 { out.resize(out.len + (512 - rem), 0); }
}

fn main() {
    var passed: i64 = 0;

    // ---- Test 1: `bits::Mask2048` (264 B POD), Tail-Bit Hygiene, Mismatched Lengths & Cross-64K PAC Round-Trip ----
    assert(sizeof<bits::Mask2048> == 264);
    let m0 = bits::mask2048_empty(0);
    assert(bits::mask2048_count(m0) == 0 && !bits::mask2048_any(m0));
    let mfull = bits::mask2048_all(2048);
    assert(bits::mask2048_count(mfull) == 2048 && bits::mask2048_any(mfull) && bits::mask2048_get(mfull, 2047));
    var m1 = bits::mask2048_all(130);
    assert(bits::mask2048_count(m1) == 130 && bits::mask2048_get(m1, 0) && bits::mask2048_get(m1, 129) && !bits::mask2048_get(m1, 130));
    // Inject dirty tail bits past `len == 130` -> MUST NOT corrupt count/any/andnot/is_subset/or/xor!
    m1.words[2] |= ~3 as u64;
    m1.words[3] = ~0 as u64;
    assert(bits::mask2048_count(m1) == 130);
    bits::mask2048_clear(m1, 64);
    assert(bits::mask2048_count(m1) == 129 && !bits::mask2048_get(m1, 64));
    var m2 = bits::mask2048_empty(130);
    bits::mask2048_set(m2, 5);
    bits::mask2048_set(m2, 64);
    bits::mask2048_set(m2, 129);
    // Mismatched-length `or` and `xor` MUST zero-extend shorter operand (never drop high bits!).
    let mor_mm = bits::mask2048_or(m0, m2);
    let mxor_mm = bits::mask2048_xor(m0, m2);
    assert(mor_mm.len == 130 && bits::mask2048_count(mor_mm) == 3);
    assert(mxor_mm.len == 130 && bits::mask2048_count(mxor_mm) == 3);
    let mor_12 = bits::mask2048_or(m1, m2);
    assert(bits::mask2048_count(mor_12) == 130);
    let mand = bits::mask2048_and(m1, m2);
    assert(bits::mask2048_count(mand) == 2 && bits::mask2048_get(mand, 5) && bits::mask2048_get(mand, 129));
    let mdiff = bits::mask2048_andnot(m2, m1);
    assert(bits::mask2048_count(mdiff) == 1 && bits::mask2048_get(mdiff, 64));
    assert(bits::mask2048_is_subset(mand, m1) && !bits::mask2048_is_subset(m2, m1));
    // Round-trip `Mask2048` <-> `PAC` across unaligned base AND cross-64K boundary (`65500..65630`) AND Inline64 (`base=10`)!
    var p_m = pac::Pac {};
    pac::pac_from_mask2048(m2, 65500, p_m);
    assert(p_m.chunks.len == 2 && pac::pac_card(p_m) == 3);
    assert(pac::pac_contains(p_m, 65505) && pac::pac_contains(p_m, 65564) && pac::pac_contains(p_m, 65629));
    let m2_rt = pac::pac_to_mask2048(p_m, 65500, 130);
    let m2_xor = bits::mask2048_xor(m2, m2_rt);
    assert(bits::mask2048_count(m2_xor) == 0);
    var m_lo = bits::mask2048_empty(20);
    bits::mask2048_set(m_lo, 0); bits::mask2048_set(m_lo, 19);
    var p_lo = pac::Pac {};
    pac::pac_from_mask2048(m_lo, 10, p_lo);
    assert(p_lo.chunks.len == 0 && pac::pac_contains(p_lo, 10) && pac::pac_contains(p_lo, 29));
    let m_lo_rt = pac::pac_to_mask2048(p_lo, 10, 20);
    let m_lo_xor = bits::mask2048_xor(m_lo, m_lo_rt);
    assert(bits::mask2048_count(m_lo_xor) == 0);
    passed += 1;
    print("[52A-0 1/6] bits::Mask2048 (264 B POD) + tail-hygiene + cross-64K PAC PASS\n"); flush_stdout();

    // ---- Test 2: Canonical `PAC` Bijection (All 5 Modes + Boundary Tie-Breaks!) ----
    assert(pac::choose_canonical_tag(65536, 1) == pac::PAC_TAG_INV_ARRAY);  // 0 B < 4 B RUN
    assert(pac::choose_canonical_tag(65534, 1) == pac::PAC_TAG_INV_ARRAY);  // 4 B == 4 B tie -> INV < RUN
    assert(pac::choose_canonical_tag(65533, 1) == pac::PAC_TAG_RUN);        // 4 B RUN < 6 B INV
    assert(pac::choose_canonical_tag(4096, 2048) == pac::PAC_TAG_RUN);      // 8192 B == 8192 B tie -> RUN < ARR < BMP
    assert(pac::choose_canonical_tag(4096, 2049) == pac::PAC_TAG_ARRAY);    // 8192 B ARR == 8192 B BMP -> ARR < BMP
    assert(pac::choose_canonical_tag(4097, 2049) == pac::PAC_TAG_BITMAP);   // >4096 & >2048 runs -> BMP
    assert(pac::choose_canonical_tag(61439, 3000) == pac::PAC_TAG_BITMAP);  // <61440 -> BMP
    assert(pac::choose_canonical_tag(61440, 3000) == pac::PAC_TAG_INV_ARRAY); // 8192 B INV == 8192 B BMP -> INV < BMP

    // Mode 0: Inline64 (`< 64`), built from unsorted vs incremental vs delta -> IDENTICAL BLAKE3!
    var p_in1 = pac::Pac {};
    var p_in2 = pac::Pac {};
    let s_in: u32[4] = [63, 0, 17, 42];
    pac::pac_from_u32s(s_in[..], p_in1);
    assert(p_in1.chunks.len == 0 && pac::pac_card(p_in1) == 4);
    assert(pac::pac_insert(p_in2, 42) && pac::pac_insert(p_in2, 0) && pac::pac_insert(p_in2, 63) && pac::pac_insert(p_in2, 17));
    assert(!pac::pac_insert(p_in2, 17));
    assert(pac::pac_eq(p_in1, p_in2) && pac::pac_blake3(p_in1)[..] == pac::pac_blake3(p_in2)[..]);

    // Mode 1: TAG_ARRAY (sparse high IDs)
    var p_arr = pac::Pac {};
    var arr_v: u32[>..] = [];
    for k in 0..20 { arr_v.push(70000 + (k as! u32) * 37); }
    pac::pac_from_u32s(arr_v[..], p_arr);
    assert(p_arr.chunks.len == 1 && p_arr.chunks[0].tag == pac::PAC_TAG_ARRAY && pac::pac_card(p_arr) == 20);
    var rt_u32: u32[>..] = [];
    pac::pac_to_u32s(p_arr, rt_u32);
    assert(rt_u32.len == 20 && rt_u32[0] == 70000 && rt_u32[19] == 70000 + 19 * 37);

    // Mode 2: TAG_RUN (dense contiguous run)
    var p_run = pac::Pac {};
    var run_v: u32[>..] = [];
    for k in 1000..5000 { run_v.push(131072 + (k as! u32)); }
    pac::pac_from_sorted(run_v[..], p_run);
    assert(p_run.chunks.len == 1 && p_run.chunks[0].tag == pac::PAC_TAG_RUN && p_run.chunks[0].len == 4);

    // Mode 3: TAG_BITMAP (alternating bits across 16K -> 8192 runs, 8192 card -> BITMAP)
    var p_bmp = pac::Pac {};
    var bmp_v: u32[>..] = [];
    for k in 0..8192 { bmp_v.push(131072 + (k as! u32) * 2); }
    pac::pac_from_sorted(bmp_v[..], p_bmp);
    assert(p_bmp.chunks.len == 1 && p_bmp.chunks[0].tag == pac::PAC_TAG_BITMAP && p_bmp.chunks[0].len == 8192);

    // Mode 4: TAG_INV_ARRAY (nearly full 65536 chunk with 3 holes -> 6 B payload!)
    var p_inv = pac::Pac {};
    var inv_v: u32[>..] = [];
    for k in 0..65536 {
        if k != 7 && k != 1024 && k != 65535 { inv_v.push(196608 + (k as! u32)); }
    }
    pac::pac_from_sorted(inv_v[..], p_inv);
    assert(p_inv.chunks.len == 1 && p_inv.chunks[0].tag == pac::PAC_TAG_INV_ARRAY && p_inv.chunks[0].len == 6);
    assert(!pac::pac_contains(p_inv, 196608 + 1024) && pac::pac_contains(p_inv, 196608 + 1025));

    // Re-insert the 3 holes -> FULL 65536 chunk MUST be `TAG_INV_ARRAY` with 0 B payload!
    assert(pac::pac_insert(p_inv, 196608 + 7) && pac::pac_insert(p_inv, 196608 + 1024) && pac::pac_insert(p_inv, 196608 + 65535));
    assert(p_inv.chunks[0].tag == pac::PAC_TAG_INV_ARRAY && p_inv.chunks[0].len == 0 && pac::pac_card(p_inv) == 65536);

    // Promote Inline64 -> chunked -> delete high elem -> MUST collapse back to IDENTICAL Inline64 BLAKE3!
    let h_in_orig = pac::pac_blake3(p_in1);
    assert(pac::pac_insert(p_in1, 70000));
    assert(p_in1.chunks.len == 2);
    assert(pac::pac_remove(p_in1, 70000));
    assert(p_in1.chunks.len == 0 && pac::pac_blake3(p_in1)[..] == h_in_orig[..]);
    // Unknown `op` MUST be a no-op returning false (both inline x>=64 and chunked)!
    assert(!pac::pac_apply_delta_u32(p_in1, 99, 70000) && p_in1.chunks.len == 0 && !pac::pac_contains(p_in1, 70000));
    assert(!pac::pac_apply_delta_u32(p_arr, 99, 70001) && !pac::pac_contains(p_arr, 70001));
    passed += 1;
    print("[52A-0 2/6] PAC 5-mode canonical bijection & tie-breaks == BLAKE3 PASS\n"); flush_stdout();

    // ---- Test 3: `PAC` Set Algebra, Aliasing Safety & `OP_DELTA` ----
    var p_u = pac::Pac {};
    var p_i = pac::Pac {};
    var p_d = pac::Pac {};
    var p_xor = pac::Pac {};
    var p_back = pac::Pac {};
    pac::pac_or(p_run, p_bmp, p_u);
    pac::pac_and(p_run, p_bmp, p_i);
    pac::pac_andnot(p_run, p_bmp, p_d);
    assert(pac::pac_card(p_i) == 2000 && pac::pac_card(p_d) == 2000 && pac::pac_card(p_u) == 10192);
    assert(pac::pac_subset(p_i, p_run) && pac::pac_subset(p_run, p_u) && !pac::pac_subset(p_u, p_run));
    assert(pac::pac_intersects(p_run, p_bmp) && !pac::pac_intersects(p_arr, p_run));
    // Inline-vs-chunked `subset` and `intersects`!
    var p_in_and_hi = pac::Pac {};
    pac::pac_or(p_in1, p_arr, p_in_and_hi);
    assert(pac::pac_subset(p_in1, p_in_and_hi) && !pac::pac_subset(p_in_and_hi, p_in1));
    assert(pac::pac_intersects(p_in1, p_in_and_hi) && pac::pac_intersects(p_in_and_hi, p_in1) && !pac::pac_intersects(p_in1, p_arr));
    // Aliasing-safe `pac_binop` (`pac_or(acc, b, acc)`) and `pac_copy(p, p)`!
    var acc = pac::Pac {};
    pac::pac_copy(acc, p_run);
    pac::pac_copy(acc, acc);
    assert(pac::pac_eq(acc, p_run));
    pac::pac_or(acc, p_bmp, acc);
    assert(pac::pac_eq(acc, p_u));
    pac::pac_and(acc, p_run, acc);
    assert(pac::pac_eq(acc, p_run));
    // `(A ^ B) ^ B == A` (exact BLAKE3 identity!)
    pac::pac_xor(p_run, p_bmp, p_xor);
    pac::pac_xor(p_xor, p_bmp, p_back);
    assert(pac::pac_eq(p_back, p_run) && pac::pac_blake3(p_back)[..] == pac::pac_blake3(p_run)[..]);
    let h_pre = pac::pac_blake3(p_arr);
    assert(pac::pac_apply_delta_u32(p_arr, pac::PAC_DELTA_XOR, 999999));
    assert(pac::pac_contains(p_arr, 999999));
    assert(pac::pac_apply_delta_u32(p_arr, pac::PAC_DELTA_XOR, 999999));
    assert(pac::pac_blake3(p_arr)[..] == h_pre[..]);
    passed += 1;
    print("[52A-0 3/6] PAC set algebra, aliasing safety & OP_DELTA PASS\n"); flush_stdout();

    // ---- Test 4: Canonical `pac_encode` / `pac_decode` Round-Trip & Fail-Closed Rejections ----
    var wire: u8[>..] = [];
    var dec = pac::Pac {};
    pac::pac_encode(p_inv, wire);
    assert(pac::pac_decode(wire[..], dec) && pac::pac_eq(dec, p_inv));
    // Trailing garbage byte MUST FAIL!
    wire.push(0);
    assert(!pac::pac_decode(wire[..], dec));
    // Bad mode `2` MUST FAIL!
    var bad_mode: u8[>..] = [];
    bad_mode.append("PAC1"); bad_mode.push(2); bad_mode.resize(13, 0);
    assert(!pac::pac_decode(bad_mode[..], dec));
    // Non-canonical chunked encoding of `{5}` (should be Inline64!) MUST FAIL!
    var forged: u8[>..] = [];
    forged.append("PAC1"); forged.push(1);
    binary::write_u32le(forged, 1); binary::write_u16le(forged, 0); forged.push(pac::PAC_TAG_ARRAY);
    binary::write_u32le(forged, 1); binary::write_u32le(forged, 2); binary::write_u16le(forged, 5);
    assert(!pac::pac_decode(forged[..], dec));
    // Non-canonical tag: single run `[100..200]` as ARRAY instead of RUN -> MUST FAIL!
    var bad_tag: u8[>..] = [];
    bad_tag.append("PAC1"); bad_tag.push(1);
    binary::write_u32le(bad_tag, 1); binary::write_u16le(bad_tag, 1); bad_tag.push(pac::PAC_TAG_ARRAY);
    binary::write_u32le(bad_tag, 101); binary::write_u32le(bad_tag, 202);
    for k in 100..201 { binary::write_u16le(bad_tag, k as! u16); }
    assert(!pac::pac_decode(bad_tag[..], dec));
    // Unsorted/duplicate ARRAY -> MUST FAIL!
    var bad_arr: u8[>..] = [];
    bad_arr.append("PAC1"); bad_arr.push(1);
    binary::write_u32le(bad_arr, 1); binary::write_u16le(bad_arr, 1); bad_arr.push(pac::PAC_TAG_ARRAY);
    binary::write_u32le(bad_arr, 2); binary::write_u32le(bad_arr, 4);
    binary::write_u16le(bad_arr, 10); binary::write_u16le(bad_arr, 10);
    assert(!pac::pac_decode(bad_arr[..], dec));
    // Adjacent non-coalesced RUN `[10..15], [16..20]` -> MUST FAIL!
    var bad_run_adj: u8[>..] = [];
    bad_run_adj.append("PAC1"); bad_run_adj.push(1);
    binary::write_u32le(bad_run_adj, 1); binary::write_u16le(bad_run_adj, 1); bad_run_adj.push(pac::PAC_TAG_RUN);
    binary::write_u32le(bad_run_adj, 11); binary::write_u32le(bad_run_adj, 8);
    binary::write_u16le(bad_run_adj, 10); binary::write_u16le(bad_run_adj, 5);
    binary::write_u16le(bad_run_adj, 16); binary::write_u16le(bad_run_adj, 4);
    assert(!pac::pac_decode(bad_run_adj[..], dec));
    // OOB RUN (`st=65530, lm1=10 -> en=65540 > 65535`) -> MUST FAIL!
    var bad_run_oob: u8[>..] = [];
    bad_run_oob.append("PAC1"); bad_run_oob.push(1);
    binary::write_u32le(bad_run_oob, 1); binary::write_u16le(bad_run_oob, 1); bad_run_oob.push(pac::PAC_TAG_RUN);
    binary::write_u32le(bad_run_oob, 11); binary::write_u32le(bad_run_oob, 4);
    binary::write_u16le(bad_run_oob, 65530); binary::write_u16le(bad_run_oob, 10);
    assert(!pac::pac_decode(bad_run_oob[..], dec));
    // BITMAP with wrong claimed card -> MUST FAIL!
    var bad_bmp: u8[>..] = [];
    pac::pac_encode(p_bmp, bad_bmp);
    bad_bmp[12] ^= 1; // flip card LSB in chunk header
    assert(!pac::pac_decode(bad_bmp[..], dec));
    passed += 1;
    print("[52A-0 4/6] PAC canonical wire codec & fail-closed rejections PASS\n"); flush_stdout();

    // ---- Test 5: Relocated `gfork_pack.riblt` & Upgraded `gfork_pack.tar_util` ----
    var lk: u64[>..] = [];
    var rk: u64[>..] = [];
    for k in 0..200 { lk.push(1000 + k as! u64); rk.push(1000 + k as! u64); }
    lk.push(9001); lk.push(9002);
    rk.push(8001); rk.push(8002); rk.push(8003);
    var ol: u64[>..] = [];
    var or: u64[>..] = [];
    let _, ok_rib = riblt::reconcile_adaptive(lk[..], rk[..], ol, or);
    assert(ok_rib && ol.len == 2 && or.len == 3);

    // 5a: short ustar + >100 B PAX `'x'` path + PAX scoping + `tar_list_entries` fail-closed on PAX!
    var arc: u8[>..] = [];
    let long_p = "deep/nested/directory/structure/exceeding/one/hundred/bytes/easily/for/posix/pax/extended/header/verification/model.tla";
    assert(long_p.len > 100);
    assert(tar_util::tar_append_file(arc, "spec/a.tla", "---- MODULE a ----\n====\n"));
    assert(tar_util::tar_append_file(arc, long_p, "---- MODULE long ----\n====\n"));
    assert(tar_util::tar_append_file(arc, "spec/b.tla", "after-pax"));
    assert(!tar_util::tar_append_file(arc, "../escape.tla", "bad"));
    assert(!tar_util::tar_append_file(arc, "/etc/passwd", "bad"));
    assert(!tar_util::tar_append_file(arc, "a\\b.tla", "bad"));
    assert(!tar_util::tar_append_file(arc, "C:evil.tla", "bad"));
    tar_util::tar_finish(arc);
    var ents: tar_util::TarEntry[>..] = [];
    var names = csr::CsrBytes {};
    assert(tar_util::tar_list_entries_ext(arc[..], ents, names));
    assert(ents.len == 3 && csr::csr_len(names) == 3);
    assert(csr::csr_get(names, 0) == "spec/a.tla" && csr::csr_get(names, 1) == long_p && csr::csr_get(names, 2) == "spec/b.tla");
    assert(arc[ents[1].data_off..ents[1].data_off + ents[1].data_len] == "---- MODULE long ----\n====\n");
    // Plain-ustar `tar_list_entries` MUST reject archives containing PAX `'x'` entries (no truncation/bypass)!
    assert(!tar_util::tar_list_entries(arc[..], ents) && ents.len == 0);

    // 5b: GNU LongName `'L'`, ustar `prefix`, and PAX `size=`!
    var adv: u8[>..] = [];
    let gnu_name = "gnu/long/path/entry.tla\0";
    craft_tar_hdr(adv, "././@LongLink", "", gnu_name.len, 'L');
    adv.append(gnu_name); pad_tar_block(adv);
    craft_tar_hdr(adv, "short", "", 3, '0');
    adv.append("gnu"); pad_tar_block(adv);
    craft_tar_hdr(adv, "file.tla", "pref/dir", 4, '0');
    adv.append("pref"); pad_tar_block(adv);
    let pax_sz_rec = "10 size=5\n";
    craft_tar_hdr(adv, "PaxHeader", "", pax_sz_rec.len, 'x');
    adv.append(pax_sz_rec); pad_tar_block(adv);
    craft_tar_hdr(adv, "sized.txt", "", 0, '0');
    adv.append("12345"); pad_tar_block(adv);
    tar_util::tar_finish(adv);
    assert(tar_util::tar_list_entries_ext(adv[..], ents, names));
    assert(ents.len == 3);
    assert(csr::csr_get(names, 0) == "gnu/long/path/entry.tla");
    assert(csr::csr_get(names, 1) == "pref/dir/file.tla");
    assert(csr::csr_get(names, 2) == "sized.txt" && ents[2].data_len == 5 && adv[ents[2].data_off..ents[2].data_off + 5] == "12345");

    // 5c: Fail-closed adversarial tar tests (empty PAX `path=`, malformed PAX, dangling `'x'`, blank checksum `s_sum==0`, mid-archive slip clears out/names, missing EOF)!
    // Empty PAX `path=` MUST NOT fall back to ustar `name`!
    var bad_epax: u8[>..] = [];
    let epax = "8 path=\n";
    craft_tar_hdr(bad_epax, "PaxHeader", "", epax.len, 'x'); bad_epax.append(epax); pad_tar_block(bad_epax);
    craft_tar_hdr(bad_epax, "fallback.txt", "", 1, '0'); bad_epax.append("x"); pad_tar_block(bad_epax);
    tar_util::tar_finish(bad_epax);
    assert(!tar_util::tar_list_entries_ext(bad_epax[..], ents, names) && ents.len == 0 && csr::csr_len(names) == 0);
    // Malformed PAX (`6 foo\n` without `=`, `+10 path=a\n` with leading `+`) -> MUST FAIL!
    var bad_mpax: u8[>..] = [];
    let mpax = "6 foo\n";
    craft_tar_hdr(bad_mpax, "PaxHeader", "", mpax.len, 'x'); bad_mpax.append(mpax); pad_tar_block(bad_mpax);
    craft_tar_hdr(bad_mpax, "ok.txt", "", 0, '0'); tar_util::tar_finish(bad_mpax);
    assert(!tar_util::tar_list_entries_ext(bad_mpax[..], ents, names));
    var bad_plus: u8[>..] = [];
    let ppax = "+10 path=a\n";
    craft_tar_hdr(bad_plus, "PaxHeader", "", ppax.len, 'x'); bad_plus.append(ppax); pad_tar_block(bad_plus);
    craft_tar_hdr(bad_plus, "ok.txt", "", 0, '0'); tar_util::tar_finish(bad_plus);
    assert(!tar_util::tar_list_entries_ext(bad_plus[..], ents, names));
    // Dangling `'x'` right before EOF -> MUST FAIL!
    var bad_dang: u8[>..] = [];
    let dpax = "10 path=a\n";
    craft_tar_hdr(bad_dang, "PaxHeader", "", dpax.len, 'x'); bad_dang.append(dpax); pad_tar_block(bad_dang);
    tar_util::tar_finish(bad_dang);
    assert(!tar_util::tar_list_entries_ext(bad_dang[..], ents, names));
    // All-NUL checksum with crafted `s_sum == 0` (two `0x80` bytes: -128 - 128 + 8*32 == 0) -> MUST FAIL!
    var bad_nul_cs: u8[>..] = [];
    bad_nul_cs.resize(512, 0);
    bad_nul_cs[0] = 0x80; bad_nul_cs[1] = 0x80;
    tar_util::tar_finish(bad_nul_cs);
    assert(!tar_util::tar_list_entries_ext(bad_nul_cs[..], ents, names));
    // Mid-archive tar-slip MUST fail AND clear `ents`/`names`!
    var bad_mid: u8[>..] = [];
    craft_tar_hdr(bad_mid, "good.tla", "", 2, '0'); bad_mid.append("ok"); pad_tar_block(bad_mid);
    craft_tar_hdr(bad_mid, "sub/../../pwn.tla", "", 2, '0'); bad_mid.append("no"); pad_tar_block(bad_mid);
    tar_util::tar_finish(bad_mid);
    assert(!tar_util::tar_list_entries_ext(bad_mid[..], ents, names) && ents.len == 0 && csr::csr_len(names) == 0);
    // Missing zero-EOF block -> MUST FAIL!
    var no_eof: u8[>..] = [];
    craft_tar_hdr(no_eof, "good.tla", "", 2, '0'); no_eof.append("ok"); pad_tar_block(no_eof);
    assert(!tar_util::tar_list_entries_ext(no_eof[..], ents, names));
    passed += 1;
    print("[52A-0 5/6] Relocated gfork_pack.{riblt,tar_util} (ustar/prefix/PAX/GNU-L/fail-closed) PASS\n"); flush_stdout();

    // ---- Test 6: Cone Relocation & `scripts/package_release.py` `--profile tla` Bundling ----
    assert(!file_exists("packages/gfork_cluster/riblt.goose"));
    assert(!file_exists("tools/tar_util.goose"));
    assert(file_exists("packages/gfork_pack/pac.goose"));
    assert(file_exists("packages/gfork_pack/riblt.goose"));
    assert(file_exists("packages/gfork_pack/tar_util.goose"));
    var rel_py: u8[>..] = [];
    assert(read_file("scripts/package_release.py", rel_py));
    assert(find(rel_py[..], "copy_tracked(\"packages/gfork_pack\", out)") >= 0);
    passed += 1;
    print("[52A-0 6/6] Cone relocation & package_release.py --profile tla bundling PASS\n");

    print("\n=== Step 52A-0 Verify: ", passed, "/6 PASS ===\n");
}
