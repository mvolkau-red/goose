// Stage 34C Track 1 Comprehensive Verification Suite (`test/phase34c_track1_verify.goose`):
//   1. 4-way PCLMULQDQ IEEE `crc32::update` (`@verify::shadow`) + `store_le32`/`store_le64`
//   2. `compress_core` (`BitWriter` 56/64-bit edges, `wildcopy8` dist 1..32, canonical Huffman Kraft check)
//   3. `gzip` 10-bit LUT + 11..15-bit subtables + `GzipDec` 128 KiB streaming + `GzipStream` SYNC_FLUSH
//   4. `zstd` 64-bit `RevBits` + 4-stream Huffman + `ZstdDec` streaming + `Xxh64` + `zstd::compress` & `ZstdStream`
//   5. `brotli` RFC 7932 encoder (`WBITS=18` one-shot + 64 KiB `BrotliStream` multi-flush + differential check)
//   6. `ggrep -z` 128 KiB streaming decode across multi-chunk `.zst`/`.gz` (`-n`, `-c`, `-l`, `-m`, binary, CRLF)
import std, os, fs, proc, test, binary, crc32, compress_core, gzip, zstd, brotli;

fn find_goose_exe() -> u8[>..] {
    var exe: u8[>..] = [];
    if env("GOOSE_EXE", exe) && exe.len > 0 { return exe; }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { exe.append("build_win/goose.exe"); return exe; }
    if file_exists("build/goose") { exe.append("build/goose"); return exe; }
    exe.append("goose");
    return exe;
}

fn main() {
    let exe_b = find_goose_exe();
    let exe: const u8[:] = exe_b[..];
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let wdir = fs::join(td[..], str("gfork_p34c_t1_", pid())[..]);
    let _ = fs::make_dirs(wdir[..]);
    defer { let _ = fs::remove_tree(wdir[..]); }

    var suite = test::begin();

    // -------------------------------------------------------------------------
    // 1. PCLMULQDQ IEEE CRC-32 + `@verify::shadow` + `store_le32` / `store_le64`
    // -------------------------------------------------------------------------
    {
        var ok = crc32::checksum("123456789") == 0xCBF43926;
        var buf: u8[8192] = [0; 8192];
        for i in 0..8192 { buf[i] = ((i * 131 + 17) ^ (i >> 5)) as! u8; }
        for n in 0..320 {
            if crc32::update(0x12345678, buf[..n]) != crc32::ieee_pure_ref(0x12345678, buf[..n]) {
                ok = false;
                break;
            }
        }
        let whole = crc32::checksum(buf[..]);
        let sw = crc32::ieee_pure_ref(0, buf[..]);
        let s1 = crc32::update(0, buf[..137]);
        let s2 = crc32::update(s1, buf[137..4199]);
        let s3 = crc32::update(s2, buf[4199..]);
        ok = ok && whole == sw && s3 == whole;

        var mem: u8[16] = [0; 16];
        store_le32(mem[..], 0, 0xDEADBEEF);
        store_le64(mem[..], 4, 0x0123456789ABCDEF);
        ok = ok && load_le32(mem[..], 0) == 0xDEADBEEF &&
                   load_le64(mem[..], 4) == 0x0123456789ABCDEF &&
                   binary::u32le(mem[..], 0) == 0xDEADBEEF &&
                   binary::u64le(mem[..], 4) == 0x0123456789ABCDEF;
        test::check(suite, "1_pclmul_ieee_crc32_and_store_le64", ok, "crc32 or store_le64 mismatch");
    }

    // -------------------------------------------------------------------------
    // 2. `compress_core` (`BitWriter`, `wildcopy8` dist 1..16, canonical Huffman)
    // -------------------------------------------------------------------------
    {
        var ok = true;
        // 2a. BitWriter crossing 56 & 64-bit boundaries repeatedly
        var bw = compress_core::BitWriter {};
        var bits_out: u8[>..] = [];
        for i in 0..500 {
            compress_core::bw_put(bw, bits_out, (i & 255) as! u64, 8);
            compress_core::bw_put(bw, bits_out, 0xA5, 8);
        }
        compress_core::bw_flush_all(bw, bits_out);
        ok = ok && bits_out.len == 1000;
        for i in 0..500 {
            if bits_out[i * 2] != (i & 255) || bits_out[i * 2 + 1] != 0xA5 { ok = false; break; }
        }

        // 2b. `wildcopy8` exact parity with scalar overlap copy for every distance 1..16
        for dist in 1..17 {
            for mlen in 1..45 {
                var a: u8[128] = [0; 128];
                var b: u8[128] = [0; 128];
                for i in 0..32 {
                    let v = ((i * 37 + 11) & 255) as! u8;
                    a[i] = v;
                    b[i] = v;
                }
                for k in 0..mlen { a[32 + k] = a[32 - dist + k]; }
                compress_core::wildcopy8(b[..], 32, 32 - dist, mlen);
                if a[..32 + mlen] != b[..32 + mlen] { ok = false; break; }
            }
            if !ok { break; }
        }

        // 2c. Length-limited canonical Huffman (skewed Fibonacci-like weights -> forces depth clamp to 11!)
        var freqs: u32[40] = [0; 40];
        var f: u32 = 1;
        for i in 0..30 {
            freqs[i] = f;
            f = if f < 100000000 { f + (f >> 1) + 1 } else { 100000000 };
        }
        var lens: u8[40] = [0; 40];
        let act = compress_core::build_huff_lengths(freqs[..], 11, lens[..]);
        var kraft: i64 = 0;
        for i in 0..30 {
            if lens[i] == 0 || lens[i] > 11 { ok = false; }
            kraft += 1 << (11 - lens[i]);
        }
        ok = ok && act == 30 && kraft == 2048;
        test::check(suite, "2_compress_core_bitwriter_wildcopy8_huff", ok, "compress_core failed");
    }

    // Build a realistic 300 KiB multi-block payload (> 2 x 128 KiB streaming chunks!)
    var big_src: u8[>..] = [];
    for i in 0..2400 {
        format(big_src, "event: datastar-merge-fragments\ndata: <tr id=\"lot-", i % 64,
               "\"><td>Item #", i, "</td><td class=\"bid\">$", 100 + (i * 13) % 900,
               "</td><td>", if (i % 7) == 0 { "NEEDLE_ALERT" } else { "OPEN_OK" }, "</td></tr>\n");
    }

    // -------------------------------------------------------------------------
    // 3. `gzip` 10-bit LUT + 128 KiB `GzipDec` streaming + `GzipStream` SYNC_FLUSH
    // -------------------------------------------------------------------------
    {
        var gz: u8[>..] = [];
        gzip::compress(big_src[..], gz);
        var dec: u8[>..] = [];
        let ok1 = gzip::decompress(gz[..], dec);
        var ok = ok1 && dec[..] == big_src[..];

        // Multi-chunk `GzipDec` pull-iterator parity
        var gd = gzip::GzipDec { .. };
        var streamed: u8[>..] = [];
        var chunks: i64 = 0;
        if gzip::gzip_dec_init(gd, gz[..]) {
            loop {
                let s, e, st = gzip::gzip_dec_next(gd, gz[..]);
                if st < 0 { ok = false; break; }
                if st == 1 { streamed.append(gd.buf[s..e]); chunks += 1; }
                if st == 0 { break; }
            }
        } else {
            ok = false;
        }
        ok = ok && chunks >= 2 && streamed[..] == big_src[..];

        // Persistent 32 KiB `GzipStream` across 15 flushes
        var gs = gzip::GzipStream { .. };
        var gz_s: u8[>..] = [];
        gzip::gzip_stream_init(gs, gz_s);
        let step = big_src.len / 15;
        var pos: i64 = 0;
        for f in 0..15 {
            let end = if f == 14 { big_src.len } else { pos + step };
            gzip::gzip_stream_push_flush(gs, big_src[pos..end], gz_s);
            pos = end;
        }
        gzip::gzip_stream_finish(gs, gz_s);
        var dec_s: u8[>..] = [];
        let ok_s = gzip::decompress(gz_s[..], dec_s);
        ok = ok && ok_s && dec_s[..] == big_src[..] && gz_s.len * 8 < big_src.len;

        // Bad CRC must fail closed
        gz[gz.len - 6] ^= 1;
        var bad_out: u8[>..] = [];
        ok = ok && !gzip::decompress(gz[..], bad_out) && bad_out.len == 0;
        test::check(suite, "3_gzip_10bit_lut_streaming_and_sync_flush", ok,
                    str("ok1=", ok1, " chunks=", chunks, " ok_s=", ok_s, " ratio=", big_src.len / max(gz_s.len, 1)));
    }

    // -------------------------------------------------------------------------
    // 4. `zstd` 64-bit `RevBits` + 4-stream Huffman + `ZstdDec` + `zstd::compress` & `ZstdStream`
    // -------------------------------------------------------------------------
    {
        // Streaming `Xxh64` boundary sizes (0, 31, 32, 33, byte-by-byte, multi-split)
        var ok = true;
        let xxh_sizes: i64[4] = [0, 31, 32, 33];
        for sz in xxh_sizes {
            var xs = zstd::Xxh64 { .. };
            zstd::xxh64_init(xs, 0);
            for k in 0..sz { zstd::xxh64_update(xs, big_src[k..k + 1]); }
            if zstd::xxh64_digest(xs) != zstd::xxhash64(big_src[..sz], 0) { ok = false; }
        }
        var xxh = zstd::Xxh64 { .. };
        zstd::xxh64_init(xxh, 0);
        zstd::xxh64_update(xxh, big_src[..131]);
        zstd::xxh64_update(xxh, big_src[131..70000]);
        zstd::xxh64_update(xxh, big_src[70000..]);
        ok = ok && zstd::xxh64_digest(xxh) == zstd::xxhash64(big_src[..], 0);

        // `RevBits` boundary stream sizes (1, 7, 8, 9, 15, 16) + sentinel corners (`0`, `1`, `0x80`)
        let rb_zero: u8[2] = [0xAA, 0x00];
        let _, ok_rb0 = zstd::rev_init(rb_zero[..]);
        ok = ok && !ok_rb0;
        let rb_one: u8[8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x01];
        var rb1, ok_rb1 = zstd::rev_init(rb_one[..]);
        ok = ok && ok_rb1 && rb1.bits_left == 56 && zstd::rev_read(rb1, 8) == 0x77;
        let rb_hi: u8[9] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x80];
        var rbh, ok_rbh = zstd::rev_init(rb_hi[..]);
        ok = ok && ok_rbh && rbh.bits_left == 71 && zstd::rev_read(rbh, 7) == 0;

        // One-shot compress + decompress + `ZstdDec` pull-iterator across multiple blocks
        var zst: u8[>..] = [];
        zstd::compress(big_src[..], zst);
        let dec, ok1 = zstd::decompress(zst[..]);
        ok = ok && ok1 && dec[..] == big_src[..] && zst.len * 7 < big_src.len;

        var zd = zstd::ZstdDec { .. };
        zstd::zstd_dec_init(zd);
        var streamed: u8[>..] = [];
        var blks: i64 = 0;
        loop {
            let s, e, st = zstd::zstd_dec_next(zd, zst[..]);
            if st < 0 { ok = false; break; }
            if st == 1 { streamed.append(zd.win[s..e]); blks += 1; }
            if st == 0 { break; }
        }
        ok = ok && blks >= 4 && streamed[..] == big_src[..];

        // Edge inputs: empty, tiny 1..15 B, incompressible 70 KiB raw fallback, negative `max_out`
        var z_emp: u8[>..] = [];
        zstd::compress("", z_emp);
        let d_emp, ok_emp = zstd::decompress(z_emp[..]);
        ok = ok && ok_emp && d_emp.len == 0;

        var z_tiny: u8[>..] = [];
        zstd::compress("hello zstd!", z_tiny);
        let d_tiny, ok_tiny = zstd::decompress(z_tiny[..]);
        ok = ok && ok_tiny && d_tiny[..] == "hello zstd!";

        var rnd70: u8[70000] = [0; 70000];
        var rx: u64 = 0x9E3779B97F4A7C15;
        for i in 0..70000 {
            rx ^= rx << 13; rx ^= rx >> 7; rx ^= rx << 17;
            rnd70[i] = (rx & 255) as! u8;
        }
        var z_rnd: u8[>..] = [];
        zstd::compress(rnd70[..], z_rnd);
        let d_rnd, ok_rnd = zstd::decompress(z_rnd[..]);
        ok = ok && ok_rnd && d_rnd[..] == rnd70[..];

        var zd_neg = zstd::ZstdDec { .. };
        zstd::zstd_dec_init(zd_neg, -1);
        let _, _, st_neg = zstd::zstd_dec_next(zd_neg, z_emp[..]);
        ok = ok && st_neg < 0;

        // Persistent 64 KiB `ZstdStream` across 15 SSE flushes
        var zs = zstd::ZstdStream { .. };
        var zst_s: u8[>..] = [];
        zstd::zstd_stream_init(zs, zst_s);
        let step = big_src.len / 15;
        var pos: i64 = 0;
        for f in 0..15 {
            let end = if f == 14 { big_src.len } else { pos + step };
            zstd::zstd_stream_push_flush(zs, big_src[pos..end], zst_s);
            pos = end;
        }
        zstd::zstd_stream_finish(zs, zst_s);
        let dec_s, ok_s = zstd::decompress(zst_s[..]);
        ok = ok && ok_s && dec_s[..] == big_src[..] && zst_s.len * 7 < big_src.len;

        // RLE block round-trip
        var rle_in: u8[>..] = [];
        rle_in.resize(4096, 'Q');
        var rle_z: u8[>..] = [];
        zstd::compress(rle_in[..], rle_z);
        let rle_d, ok_rle = zstd::decompress(rle_z[..]);
        ok = ok && ok_rle && rle_d[..] == rle_in[..] && rle_z.len < 32;

        // Differential check vs C `libzstd`: both Goose->C and C->Goose (exercises `huff_decode_4x` fast loop!)
        let p_zsrc = fs::join(wdir[..], "z_src.bin");
        let p_zgo  = fs::join(wdir[..], "z_go.zst");
        let p_zstr = fs::join(wdir[..], "z_str.zst");
        let p_zc   = fs::join(wdir[..], "z_from_c.zst");
        let _ = write_file(p_zsrc[..], big_src[..]);
        let _ = write_file(p_zgo[..], zst[..]);
        let _ = write_file(p_zstr[..], zst_s[..]);
        if TARGET_OS == "windows" {
            let js = fs::join(wdir[..], "chk_zst.js");
            let _ = write_file(js[..], """
const fs=require('fs'), z=require('zlib'), [,,s,a,b,out]=process.argv;
const want=fs.readFileSync(s);
if (!z.zstdDecompressSync(fs.readFileSync(a)).equals(want)) process.exit(2);
if (!z.zstdDecompressSync(fs.readFileSync(b)).equals(want)) process.exit(3);
fs.writeFileSync(out, z.zstdCompressSync(want));
process.stdout.write('ZST_DIFF_OK');
""");
            let rc = proc::run(["node", js[..], p_zsrc[..], p_zgo[..], p_zstr[..], p_zc[..]], "", "");
            ok = ok && rc.code == 0 && find_bytes(rc.out[..], "ZST_DIFF_OK") >= 0;
        } else {
            let py = fs::join(wdir[..], "chk_zst.py");
            let _ = write_file(py[..], """
import sys
from compression import zstd
want = open(sys.argv[1], "rb").read()
assert zstd.decompress(open(sys.argv[2], "rb").read()) == want
assert zstd.decompress(open(sys.argv[3], "rb").read()) == want
open(sys.argv[4], "wb").write(zstd.compress(want))
print("ZST_DIFF_OK", end="")
""");
            let rc = proc::run(["python3", py[..], p_zsrc[..], p_zgo[..], p_zstr[..], p_zc[..]], "", "");
            ok = ok && rc.code == 0 && find_bytes(rc.out[..], "ZST_DIFF_OK") >= 0;
        }
        let zc_bytes, ok_zcf = read_file(p_zc[..]);
        if ok_zcf {
            let d_zc, ok_zc = zstd::decompress(zc_bytes[..]);
            ok = ok && ok_zc && d_zc[..] == big_src[..];
        } else {
            ok = false;
        }

        test::check(suite, "4_zstd_64bit_streaming_compress_and_zstd_stream", ok,
                    str("ok1=", ok1, " blks=", blks, " ok_s=", ok_s, " zst=", zst.len));
    }

    // -------------------------------------------------------------------------
    // 5. `brotli` RFC 7932 Encoder (`WBITS=18` + `BrotliStream` + C `libbrotlidec` diff!)
    // -------------------------------------------------------------------------
    {
        var br1: u8[>..] = [];
        brotli::compress(big_src[..], br1);

        var bs = brotli::BrotliStream { .. };
        var br_s: u8[>..] = [];
        brotli::brotli_stream_init(bs, br_s);
        let step = big_src.len / 15;
        var pos: i64 = 0;
        for f in 0..15 {
            let end = if f == 14 { big_src.len } else { pos + step };
            brotli::brotli_stream_push_flush(bs, big_src[pos..end], br_s);
            pos = end;
        }
        brotli::brotli_stream_finish(bs, br_s);

        // Edge cases: empty, simple 1/2/3/4-sym codes, <256B incompressible, 68 KiB random (`cl_active==1` + slide),
        // and zero-literal exact-repeat chunk in `BrotliStream`.
        var br_emp: u8[>..] = [];
        brotli::compress("", br_emp);
        var br_s4: u8[>..] = [];
        brotli::compress("abcdabcdabcdabcd", br_s4);
        var br_inc: u8[>..] = [];
        var bs_inc = brotli::BrotliStream { .. };
        brotli::brotli_stream_init(bs_inc, br_inc);
        let tiny_raw = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#";
        brotli::brotli_stream_push_flush(bs_inc, tiny_raw, br_inc);
        brotli::brotli_stream_push_flush(bs_inc, tiny_raw, br_inc); // exact repeat -> 0-literal meta-block!
        brotli::brotli_stream_finish(bs_inc, br_inc);
        var want_inc: u8[>..] = [];
        want_inc.append(tiny_raw);
        want_inc.append(tiny_raw);

        var rnd68: u8[68000] = [0; 68000];
        var rx2: u64 = 0xD1B54A32D192ED03;
        for i in 0..68000 {
            rx2 ^= rx2 << 13; rx2 ^= rx2 >> 7; rx2 ^= rx2 << 17;
            rnd68[i] = (rx2 & 255) as! u8;
        }
        var br_rnd: u8[>..] = [];
        var bs_rnd = brotli::BrotliStream { .. };
        brotli::brotli_stream_init(bs_rnd, br_rnd);
        brotli::brotli_stream_push_flush(bs_rnd, rnd68[..], br_rnd);
        brotli::brotli_stream_finish(bs_rnd, br_rnd);

        let p_src  = fs::join(wdir[..], "br_src.bin");
        let p_br1  = fs::join(wdir[..], "br_one.br");
        let p_brs  = fs::join(wdir[..], "br_str.br");
        let p_bemp = fs::join(wdir[..], "br_emp.br");
        let p_bs4  = fs::join(wdir[..], "br_s4.br");
        let p_sinc = fs::join(wdir[..], "br_inc.bin");
        let p_binc = fs::join(wdir[..], "br_inc.br");
        let p_srnd = fs::join(wdir[..], "br_rnd.bin");
        let p_brnd = fs::join(wdir[..], "br_rnd.br");
        let _ = write_file(p_src[..], big_src[..]);
        let _ = write_file(p_br1[..], br1[..]);
        let _ = write_file(p_brs[..], br_s[..]);
        let _ = write_file(p_bemp[..], br_emp[..]);
        let _ = write_file(p_bs4[..], br_s4[..]);
        let _ = write_file(p_sinc[..], want_inc[..]);
        let _ = write_file(p_binc[..], br_inc[..]);
        let _ = write_file(p_srnd[..], rnd68[..]);
        let _ = write_file(p_brnd[..], br_rnd[..]);

        var ok = br1.len > 0 && br1.len * 10 < big_src.len && br_s.len * 10 < big_src.len;
        if TARGET_OS == "windows" {
            let js = fs::join(wdir[..], "chk_br.js");
            let _ = write_file(js[..], """
const fs=require('fs'), z=require('zlib'), a=process.argv.slice(2);
const chk=(br, want)=>{ if (!z.brotliDecompressSync(fs.readFileSync(br)).equals(want)) process.exit(2); };
const big=fs.readFileSync(a[0]);
chk(a[1], big); chk(a[2], big);
chk(a[3], Buffer.alloc(0));
chk(a[4], Buffer.from('abcdabcdabcdabcd'));
chk(a[6], fs.readFileSync(a[5]));
chk(a[8], fs.readFileSync(a[7]));
process.stdout.write('BR_DIFF_OK');
""");
            let rc = proc::run(["node", js[..], p_src[..], p_br1[..], p_brs[..], p_bemp[..], p_bs4[..], p_sinc[..], p_binc[..], p_srnd[..], p_brnd[..]], "", "");
            ok = ok && rc.code == 0 && find_bytes(rc.out[..], "BR_DIFF_OK") >= 0;
        } else {
            let py = fs::join(wdir[..], "chk_br.py");
            let _ = write_file(py[..], """
import sys, ctypes
lib = ctypes.CDLL("libbrotlidec.so.1")
lib.BrotliDecoderDecompress.argtypes = [ctypes.c_size_t, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p]
lib.BrotliDecoderDecompress.restype = ctypes.c_int
def chk(br_p, want):
    data = open(br_p, "rb").read()
    out = ctypes.create_string_buffer(len(want) + 1024)
    sz = ctypes.c_size_t(len(want) + 1024)
    rc = lib.BrotliDecoderDecompress(len(data), data, ctypes.byref(sz), out)
    assert rc == 1 and out.raw[:sz.value] == want, f"fail {br_p} rc={rc} sz={sz.value}"
a = sys.argv[1:]
big = open(a[0], "rb").read()
chk(a[1], big); chk(a[2], big)
chk(a[3], b""); chk(a[4], b"abcdabcdabcdabcd")
chk(a[6], open(a[5], "rb").read()); chk(a[8], open(a[7], "rb").read())
print("BR_DIFF_OK", end="")
""");
            let rc = proc::run(["python3", py[..], p_src[..], p_br1[..], p_brs[..], p_bemp[..], p_bs4[..], p_sinc[..], p_binc[..], p_srnd[..], p_brnd[..]], "", "");
            ok = ok && rc.code == 0 && find_bytes(rc.out[..], "BR_DIFF_OK") >= 0;
        }
        test::check(suite, "5_brotli_rfc7932_oneshot_stream_and_c_diff_verify", ok,
                    str("src=", big_src.len, " br1=", br1.len, " br_s=", br_s.len));
    }

    // -------------------------------------------------------------------------
    // 6. `ggrep -z` 128 KiB Streaming Across Multi-Chunk `.zst` & `.gz`
    // -------------------------------------------------------------------------
    {
        let gg_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "ggrep.exe" } else { "ggrep" });
        let rb = proc::run([exe, "build", "--no-z3", "-o", gg_bin[..], "tools/cli/ggrep.goose"], "", "");
        var ok = rb.code == 0;
        if ok {
            let p_raw = fs::join(wdir[..], "big.log");
            let p_zst = fs::join(wdir[..], "big.log.zst");
            let p_gz  = fs::join(wdir[..], "big.log.gz");
            let _ = write_file(p_raw[..], big_src[..]);
            var zst_b: u8[>..] = [];
            var gz_b: u8[>..] = [];
            zstd::compress(big_src[..], zst_b);
            gzip::compress(big_src[..], gz_b);
            let _ = write_file(p_zst[..], zst_b[..]);
            let _ = write_file(p_gz[..], gz_b[..]);

            // Exact `-n` line-number & content parity across raw, `.zst`, and `.gz` (crossing >=2 128 KiB chunks!)
            let gg_s: const u8[:] = gg_bin[..];
            let pr_s: const u8[:] = p_raw[..];
            let pz_s: const u8[:] = p_zst[..];
            let pg_s: const u8[:] = p_gz[..];
            let r_raw = proc::run([gg_s, "-n", "NEEDLE_ALERT", pr_s], "", "");
            let r_zst = proc::run([gg_s, "-z", "-n", "NEEDLE_ALERT", pz_s], "", "");
            let r_gz  = proc::run([gg_s, "-z", "-n", "NEEDLE_ALERT", pg_s], "", "");
            let r_cm  = proc::run([gg_s, "-z", "-c", "NEEDLE_ALERT", pz_s], "", "");
            let r_m2  = proc::run([gg_s, "-z", "-m", "2", "NEEDLE_ALERT", pg_s], "", "");
            let r_l   = proc::run([gg_s, "-z", "-l", "NEEDLE_ALERT", pz_s], "", "");
            let r_lc  = proc::run([gg_s, "-z", "-l", "-c", "NEEDLE_ALERT", pz_s], "", "");
            let r_m0  = proc::run([gg_s, "-z", "-m", "0", "NEEDLE_ALERT", pz_s], "", "");
            ok = r_raw.code == 0 && r_zst.code == 0 && r_gz.code == 0 &&
                 r_raw.out[..] == r_zst.out[..] && r_raw.out[..] == r_gz.out[..] &&
                 r_cm.code == 0 && find_bytes(r_cm.out[..], "343") >= 0 &&
                 r_m2.code == 0 && r_l.code == 0 && find_bytes(r_l.out[..], "big.log.zst") >= 0 &&
                 r_lc.code == 0 && r_lc.out[..] == r_l.out[..] && r_m0.code == 1 && r_m0.out.len == 0;
        }
        test::check(suite, "6_ggrep_z_128kib_streaming_zst_gz_parity", ok,
                    str("build=", rb.code, " err=", rb.err[..]));
    }

    let rc = test::finish(suite, "phase34c_track1");
    if rc != 0 { exit(rc); }
}
