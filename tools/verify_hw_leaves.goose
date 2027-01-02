// Stage 48C-0 (`CP-035`): Dual-Body Hardware-Leaf Symmetry & A/B Parity Verifier
// Usage:
//   goose run tools/verify_hw_leaves.goose -- [--self-bin <exe>] [--cas-dir <dir>] [--format=text|json] [--self-test]
//   <compiled_bin> --child
//
// Runs the exact same binary under `hw-auto` (GOOSE_NO_HW="") vs `GOOSE_NO_HW=all` (sw-only),
// asserts `vsimd::caps() != 0` on hardware-capable CPUs (proving HW paths actually fired, never
// vacuous SW==SW), verifies bit-exact parity across all 7 accelerated leaves, and persists a
// canonical `gfork.receipt.v1` receipt in `.gfork/cas`.

import std, os, proc, binary, vsimd, blake3, crypto, ct_sort, zstd, gzip, gfork_columns, cas, json, prof, cli, tla.tla_text;
import gfork_opt;
#import checks;

const CAP_AES: u64 = 1 << 13;
const CAP_SHA: u64 = 1 << 14;

// `CP-202` Law 1 + `53A-VERIF-SOUNDNESS` non-vacuous `#hot` & `@verify::shadow` kernels!
#hot
pure fn leaf_ct_eq_hot(a: const u8[:], b: const u8[:]) -> bool {
    return crypto::ct_eq(a, b);
}

pure fn leaf_xor_fold_ref(xs: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for x in xs { acc ^= x; }
    return acc;
}

#hot
@verify::shadow("leaf_xor_fold_ref")
pure fn leaf_xor_fold_hot(xs: const u64[:]) -> u64 {
    var a0: u64 = 0; var a1: u64 = 0;
    var i: i64 = 0;
    while i + 2 <= xs.len { a0 ^= xs[i]; a1 ^= xs[i + 1]; i += 2; }
    if i < xs.len { a0 ^= xs[i]; }
    return a0 ^ a1;
}

#check #run checks::no_alloc_hot("verify_hw_leaves");
#check #run checks::audit_dormant_verified();

const SIZES: i64[13] = [0, 1, 7, 15, 16, 31, 32, 33, 63, 64, 65, 255, 4096];

pure fn xorshift64(s: u64) -> u64 {
    var x: u64 = if s == 0 { 0x9E3779B97F4A7C15 } else { s };
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return x;
}

fn fill_det_bytes(dst: u8[>..]&, n: i64, seed0: u64) {
    dst.clear();
    var st = seed0;
    for _ in 0..n {
        st = xorshift64(st);
        dst.push((st & 0xFF) as! u8);
    }
}

fn append_u64_le(out: u8[>..]&, v: u64) {
    for k in 0..8 {
        out.push(((v >> (k * 8)) & 0xFF) as! u8);
    }
}

fn digest_hex(data: const u8[:], hex_out: u8[>..]&) {
    hex_out.clear();
    blake3::hash_hex(data, hex_out);
}

var g_ct_a:  u8[32] = [0x5A; 32];
var g_ct_b:  u8[64] = [0x5A; 64];
var g_ct_sink: u64 = 0;

fn ct_eq_dudect_run(cls: i64) {
    let base = (cls & 1) * 32;
    var acc: u64 = 0;
    for _ in 0..8 {
        acc ^= crypto::ct_eq(g_ct_a[..], g_ct_b[base..base + 32]) as u8;
    }
    g_ct_sink ^= acc;
}

var g_ct_sort_in: u64[32] = [0; 32];
var g_ct_sort_buf: u64[16] = [0; 16];
var g_ct_cmp_keep: u8[32] = [0; 32];
var g_ct_cmp_dist: u64[16] = [0; 16];

fn ct_sort_dudect_run(cls: i64) {
    let base = (cls & 1) * 16;
    for i in 0..16 { g_ct_sort_buf[i] = g_ct_sort_in[base + i]; }
    ct_sort::ct_sort_u64(g_ct_sort_buf[..]);
    g_ct_sink ^= g_ct_sort_buf[0] ^ g_ct_sort_buf[15];
}

fn ct_compact_dudect_run(cls: i64) {
    let base = (cls & 1) * 16;
    for i in 0..16 { g_ct_sort_buf[i] = g_ct_sort_in[base + i]; }
    let kept = ct_sort::ct_compact_u64_with_scratch(g_ct_sort_buf[..], g_ct_cmp_keep[base..(base + 16)], g_ct_cmp_dist[..]);
    g_ct_sink ^= (kept as! u64) ^ g_ct_sort_buf[0];
}

fn leaf_ct_dudect_ok() -> bool {
    for i in 0..32 { g_ct_b[i] = 0x5A; g_ct_b[32 + i] = 0xA5; }
    g_ct_b[63] = 0x00;
    for i in 0..16 {
        g_ct_sort_in[i] = i as! u64;
        g_ct_sort_in[16 + i] = (15 - i) as! u64;
        g_ct_cmp_keep[i] = 1;
        g_ct_cmp_keep[16 + i] = (i & 1) as! u8;
    }
    let res = prof::dudect_t_stat_cls(2500, 200, ct_eq_dudect_run);
    let res_s = prof::dudect_t_stat_cls(2500, 200, ct_sort_dudect_run);
    let res_c = prof::dudect_t_stat_cls(2500, 200, ct_compact_dudect_run);
    // `53A-VERIF-SOUNDNESS`: Strict dudect Welch |t| < 6.0 threshold (2,500 trials/class on non-core-0)!
    return res.trials_per_class >= 1000 && res.max_abs_t == res.max_abs_t && res.max_abs_t < 6.0 &&
           res_s.trials_per_class >= 1000 && res_s.max_abs_t == res_s.max_abs_t && res_s.max_abs_t < 6.0 &&
           res_c.trials_per_class >= 1000 && res_c.max_abs_t == res_c.max_abs_t && res_c.max_abs_t < 6.0;
}

fn leaf_find_bytes(acc: u8[>..]&) {
    acc.clear();
    var buf: u8[>..] = [];
    for si in 0..SIZES.len {
        let n = SIZES[si];
        fill_det_bytes(buf, n, 0x1001 + (si as! u64) * 37);
        let p0 = find_bytes(buf[..], "gfork_48c0");
        append_u64_le(acc, p0 as! u64);
        if n >= 6 {
            let mid = n / 2;
            let nlen = if n - mid >= 6 { 6 } else { n - mid };
            let p1 = find_bytes(buf[..], buf[mid..mid + nlen]);
            append_u64_le(acc, p1 as! u64);
            let p2 = find_bytes(buf[..], buf[n - 2..n]);
            append_u64_le(acc, p2 as! u64);
        }
        // Inject a rare-pair needle near the end across every alignment offset.
        if n >= 32 {
            let pos = n - 11;
            buf[pos] = 0xFE; buf[pos + 1] = 0xED; buf[pos + 2] = 0xFA; buf[pos + 3] = 0xCE;
            let p3 = find_bytes(buf[..], [0xFE, 0xED, 0xFA, 0xCE]);
            append_u64_le(acc, p3 as! u64);
        }
    }
}

fn leaf_crc(acc: u8[>..]&) {
    acc.clear();
    var buf: u8[>..] = [];
    for si in 0..SIZES.len {
        fill_det_bytes(buf, SIZES[si], 0x2002 + (si as! u64) * 53);
        append_u64_le(acc, crc32_ieee(buf[..]));
        append_u64_le(acc, crc32c(buf[..]));
    }
}

fn leaf_crypto(acc: u8[>..]&) {
    acc.clear();
    var buf: u8[>..] = [];
    var key: u8[32] = [0; 32];
    var nonce: u8[12] = [0; 12];
    for i in 0..32 { key[i] = ((i * 17 + 3) & 255) as! u8; }
    for i in 0..12 { nonce[i] = ((i * 29 + 7) & 255) as! u8; }
    let aad = "gfork.hw.leaf.v1";
    var ct: u8[>..] = [];
    var pt: u8[>..] = [];
    var hex_a: u8[>..] = [];
    var hex_b: u8[>..] = [];
    var ctr_dst: u8[>..] = [];
    for si in 0..SIZES.len {
        fill_det_bytes(buf, SIZES[si], 0x3003 + (si as! u64) * 71);
        let h = blake3::hash(buf[..]);
        acc.append(h[..]);
        // SHA-256 (SHA-NI vs FIPS 180-4 SW) + Skovoroda hex parity
        let sh = crypto::sha256(buf[..]);
        acc.append(sh[..]);
        if buf.len > 1 {
            let shm = crypto::sha256(buf[1..]);
            acc.append(shm[..]);
        }
        hex_a.clear(); hex_b.clear();
        crypto::to_hex(sh[..], hex_a);
        binary::append_hex(hex_b, sh[..]);
        assert(hex_a[..] == hex_b[..]);
        acc.append(hex_a[..]);
        // Keyed AES-NI hash64 (aligned + misaligned)
        append_u64_le(acc, crypto::aes_hash64(buf[..], 0x0123456789abcdef, 0xfedcba9876543210));
        if buf.len > 3 {
            append_u64_le(acc, crypto::aes_hash64(buf[3..], 0x1111222233334444, 0x5555666677778888));
        }
        // ChaCha20-Poly1305 AEAD
        ct.clear(); pt.clear();
        assert(crypto::chacha20_poly1305_seal(key[..], nonce[..], aad, buf[..], ct));
        assert(crypto::chacha20_poly1305_open(key[..], nonce[..], aad, ct[..], pt));
        assert(pt.len == buf.len);
        for k in 0..pt.len { assert(pt[k] == buf[k]); }
        acc.append(ct[ct.len - 16..]);
        // 1-pass NT AES-128-GCM AEAD (4-way Karatsuba PCLMULQDQ + AES-NI vs SW)
        ct.clear(); pt.clear();
        assert(crypto::aes128_gcm_seal(key[..16], nonce[..], aad, buf[..], ct));
        assert(crypto::aes128_gcm_open(key[..16], nonce[..], aad, ct[..], pt));
        assert(pt.len == buf.len);
        for k in 0..pt.len { assert(pt[k] == buf[k]); }
        acc.append(ct[ct.len - 16..]);
        // Triple-fused AES-128-CTR + CRC32C
        ctr_dst.resize(buf.len, 0);
        let ctr_crc, ctr_ok = crypto::aes128_ctr_nt_crc32c(key[..16], nonce[..], 2, 0x12345678, ctr_dst[..], buf[..]);
        assert(ctr_ok);
        append_u64_le(acc, ctr_crc);
    }
    // UTF-8 SIMD leaf (`gs_valid_utf8`) parity + linkage guarantee for C-leaf `.text` pin
    let utf_ok = valid_utf8("Gfork UTF-8 \xc3\xa9 \xe2\x9c\x93 \xf0\x9f\xa6\x86 0123456789abcdef0123456789abcdef");
    let utf_bad = valid_utf8("\xc0\xaf invalid overlong utf8 0123456789abcdef0123456789abcdef");
    assert(utf_ok && !utf_bad);
    append_u64_le(acc, if utf_ok { 1 } else { 0 });
}

fn leaf_zstd(acc: u8[>..]&) {
    acc.clear();
    var buf: u8[>..] = [];
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    for si in 0..SIZES.len {
        let n = SIZES[si];
        buf.clear();
        for i in 0..n {
            // Mix compressible patterns + pseudo-random bytes so both literals & FSE/RLE paths run.
            buf.push(if (i & 3) == 0 { ((i / 4) & 63) as! u8 } else { ((i * 13 + si * 7) & 255) as! u8 });
        }
        comp.clear(); dec.clear();
        zstd::compress(buf[..], comp);
        assert(zstd::decompress(comp[..], dec));
        assert(dec.len == buf.len);
        for k in 0..dec.len { assert(dec[k] == buf[k]); }
        let h = blake3::hash(comp[..]);
        acc.append(h[..]);
    }
}

fn leaf_gzip(acc: u8[>..]&) {
    acc.clear();
    var buf: u8[>..] = [];
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    for si in 0..SIZES.len {
        let n = SIZES[si];
        buf.clear();
        for i in 0..n {
            buf.push(if (i & 7) < 5 { (65 + ((i + si) % 26)) as! u8 } else { ((i * 31) & 255) as! u8 });
        }
        comp.clear(); dec.clear();
        gzip::compress(buf[..], comp);
        assert(gzip::decompress(comp[..], dec));
        assert(dec.len == buf.len);
        for k in 0..dec.len { assert(dec[k] == buf[k]); }
        let h = blake3::hash(comp[..]);
        acc.append(h[..]);
    }
}

#noinline
pure simd fn leaf_vsimd_fma_kernel(a: vsimd::f32x8, b: vsimd::f32x8, c: vsimd::f32x8) -> vsimd::f32x8 {
    return vsimd::fma_f32x8(a, b, c);
}

fn leaf_vsimd(acc: u8[>..]&) {
    acc.clear();
    let a = vsimd::f32x8 { v: [1.0, -2.5, 3.25, 0.5, -0.75, 4.0, 2.0, -1.5] };
    let b = vsimd::f32x8 { v: [0.5, 2.0, -1.0, 4.0, 3.0, -0.25, 1.5, 2.5] };
    let c = vsimd::f32x8 { v: [0.25, 0.5, 0.75, 1.0, -0.5, 0.125, -1.0, 0.0] };
    let mn = vsimd::min_f32x8(a, b);
    let mx = vsimd::max_f32x8(a, b);
    let fm = leaf_vsimd_fma_kernel(a, b, c);
    acc.append(bytes_of(mn.v[..]));
    acc.append(bytes_of(mx.v[..]));
    for i in 0..8 {
        let diff = fm.v[i] - (a.v[i] * b.v[i] + c.v[i]);
        assert(diff >= -1.0e-5 && diff <= 1.0e-5);
    }
    var u0 = vsimd::u8x32 { v: [0; 32] };
    var u1 = vsimd::u8x32 { v: [0; 32] };
    for i in 0..32 {
        u0.v[i] = ((i * 7 + 5) & 127) as! u8;
        u1.v[i] = (((i * 11) - 60) & 255) as! u8;
    }
    let mp = vsimd::maddubs_u8_i8(u0, u1);
    for i in 0..16 { append_u64_le(acc, mp.v[i] as! u64); }
    let m8 = vsimd::movemask_f32x8(vsimd::cmplt_f32x8(vsimd::splat_f32x8(0.0), a));
    append_u64_le(acc, m8);

    // `53C-VERIF-P999-SOUNDS` (V5): IEEE-754 edge lanes (NaN, +0.0, -0.0, +Inf, -Inf, subnormals)
    // and deterministic lossy float-to-int `as!` parity across HW AVX2/NEON and SW scalar fallback!
    let zero_f: f32 = 0.0;
    let one_f: f32 = 1.0;
    let qnan_f: f32 = zero_f / zero_f;
    let pinf_f: f32 = one_f / zero_f;
    let ninf_f: f32 = -one_f / zero_f;
    let nzero_f: f32 = -zero_f;
    let sub_p: f32 = 1.0e-40;
    let sub_n: f32 = -1.0e-40;
    let ea = vsimd::f32x8 { v: [qnan_f, zero_f, nzero_f, pinf_f, ninf_f, sub_p, sub_n, 1.0] };
    let eb = vsimd::f32x8 { v: [1.0,    nzero_f, zero_f, 1.0,    -1.0,   sub_n, sub_p, qnan_f] };
    let emn = vsimd::min_f32x8(ea, eb);
    let emx = vsimd::max_f32x8(ea, eb);
    // Ordered comparisons: NaN is never <, <=, or ==; -0.0 == +0.0 is true!
    let m_lt = vsimd::movemask_f32x8(vsimd::cmplt_f32x8(ea, eb));
    let m_le = vsimd::movemask_f32x8(vsimd::cmple_f32x8(ea, eb));
    let m_eq = vsimd::movemask_f32x8(vsimd::cmpeq_f32x8(ea, eb));
    assert(m_lt == ((1 << 4) | (1 << 6)));
    assert(m_le == ((1 << 1) | (1 << 2) | (1 << 4) | (1 << 6)));
    assert(m_eq == ((1 << 1) | (1 << 2)));
    // x86 `vminps`/`vmaxps` & SW `(a < b ? a : b)` agree bit-exact on all 8 edge lanes (incl. -0.0/+0.0 sign bits)!
    assert(emn.v[0] == 1.0 && emx.v[0] == 1.0);
    assert(emn.v[3] == 1.0 && emx.v[3] == pinf_f && emn.v[4] == ninf_f && emx.v[4] == -1.0);
    assert(emn.v[5] == sub_n && emx.v[5] == sub_p && emn.v[7] != emn.v[7] && emx.v[7] != emx.v[7]);
    // Lane 1=(+0.0, -0.0) -> min/max return second operand (-0.0, sign bit 0x80); lane 2=(-0.0, +0.0) -> (+0.0, sign bit 0x00).
    let emn_b = bytes_of(emn.v[..]);
    let emx_b = bytes_of(emx.v[..]);
    assert(emn_b[7] == 0x80 && emx_b[7] == 0x80 && emn_b[11] == 0x00 && emx_b[11] == 0x00);
    let efma = vsimd::fma_f32x8(ea, eb, vsimd::splat_f32x8(0.5));
    assert(efma.v[0] != efma.v[0] && efma.v[7] != efma.v[7] && efma.v[1] == 0.5 && efma.v[3] == pinf_f && efma.v[4] == pinf_f);
    // Append canonicalized non-NaN edge lane bits (`0..6` for min/max, `1..6` for fma) into digest!
    acc.append(emn_b[0..28]);
    acc.append(emx_b[0..28]);
    acc.append(bytes_of(efma.v[..])[4..28]);
    append_u64_le(acc, m_lt);
    append_u64_le(acc, m_le);
    append_u64_le(acc, m_eq);
    // Deterministic `as!` float-to-int edge wrap (`NaN`/`±Inf` -> 0, finite truncation toward 0)
    let f2i_nan: i64 = (qnan_f as f64) as! i64;
    let f2i_pinf: i64 = (pinf_f as f64) as! i64;
    let f2i_ninf: i64 = (ninf_f as f64) as! i64;
    let f2i_pos: i64 = 3.75 as! i64;
    let f2i_neg: i64 = -3.75 as! i64;
    assert(f2i_nan == 0 && f2i_pinf == 0 && f2i_ninf == 0 && f2i_pos == 3 && f2i_neg == -3);
    append_u64_le(acc, f2i_nan as! u64);
    append_u64_le(acc, f2i_pinf as! u64);
    append_u64_le(acc, f2i_ninf as! u64);
    append_u64_le(acc, f2i_pos as! u64);
    append_u64_le(acc, f2i_neg as! u64);
}

fn leaf_columns(acc: u8[>..]&) {
    acc.clear();
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "k", gfork_columns::ColType.F64);
    gfork_columns::table_add_col(tbl, "v", gfork_columns::ColType.F64);
    var ks: f64[>..] = [];
    var vs: f64[>..] = [];
    for i in 0..512 {
        ks.push((i * 17) % 100);
        vs.push(((i * 31) % 97) * 0.25);
    }
    gfork_columns::push_rg_header(tbl, ks.len);
    gfork_columns::append_f64_chunk(tbl, ks[..]);
    gfork_columns::append_f64_chunk(tbl, vs[..]);
    let s, c = gfork_columns::par_filter_sum_f64(tbl, 0, 50.0, 1);
    append_u64_le(acc, c as! u64);
    let sv: f64[1] = [s];
    acc.append(bytes_of(sv[..]));
}

fn leaf_tla_lex(acc: u8[>..]&) {
    acc.clear();
    let sample = "---- MODULE HwLeaf ----\n(* outer (* nested *) comment *)\n\\* @sometimes Reach\nEXTENDS Naturals, Foo\nInit == x = \"a\\\"b\\\\c\" /\\ y = 10 - 7 % 3 \\* trailing\n====\n";
    var padded: u8[>..] = [];
    var norm: u8[>..] = [];
    // Verify bit-exact parity across ALL 0..32 byte alignment shifts + PCLMULQDQ 64B quote/escape mask!
    for shift in 0..33 {
        padded.clear();
        for _ in 0..shift { padded.push(' '); }
        padded.append(sample);
        tla_text::normalize_tla(padded[..], norm, true);
        let h = blake3::hash(norm[..]);
        acc.append(h[..]);
        if padded.len >= shift + 64 {
            let qm, uq, ne, ni = vsimd::scan_quote_escape64(padded[..], shift, '"', 0, 0);
            append_u64_le(acc, qm ^ uq ^ ne ^ ni);
        }
    }
}

fn run_child() {
    let caps = vsimd::caps();
    var out: u8[>..] = [];
    format(out, "CAPS=", caps, "\n");
    var acc: u8[>..] = [];
    var hex: u8[>..] = [];
    leaf_find_bytes(acc); digest_hex(acc[..], hex); format(out, "LEAF find_bytes ", hex[..], "\n");
    leaf_crc(acc);        digest_hex(acc[..], hex); format(out, "LEAF crc ", hex[..], "\n");
    leaf_crypto(acc);     digest_hex(acc[..], hex); format(out, "LEAF crypto ", hex[..], "\n");
    leaf_zstd(acc);       digest_hex(acc[..], hex); format(out, "LEAF zstd ", hex[..], "\n");
    leaf_gzip(acc);       digest_hex(acc[..], hex); format(out, "LEAF gzip ", hex[..], "\n");
    leaf_vsimd(acc);      digest_hex(acc[..], hex); format(out, "LEAF vsimd ", hex[..], "\n");
    leaf_columns(acc);    digest_hex(acc[..], hex); format(out, "LEAF columns ", hex[..], "\n");
    leaf_tla_lex(acc);    digest_hex(acc[..], hex); format(out, "LEAF tla_lex ", hex[..], "\n");
    write_stdout(out[..]);
}

pure fn parse_child_caps(s: const u8[:]) -> u64, bool {
    let p = find_bytes(s, "CAPS=");
    if p < 0 { return 0, false; }
    let i = p + 5;
    var e = i;
    while e < s.len && s[e] >= '0' && s[e] <= '9' { e += 1; }
    if e <= i { return 0, false; }
    let v, ok = parse_int(s[i..e]);
    if !ok || v < 0 { return 0, false; }
    return v as! u64, true;
}

const REQUIRED_LEAVES: (const u8[:])[8] = [
    "find_bytes", "crc", "crypto", "zstd", "gzip", "vsimd", "columns", "tla_lex"
];

fn extract_leaf_digest(text: const u8[:], lname: const u8[:], out_dig: u8[>..]&) -> i64 {
    out_dig.clear();
    var hits: i64 = 0;
    var pfx: u8[>..] = [];
    format(pfx, "LEAF ", lname, " ");
    each_split(text, '\n') { raw =>
        let ln = if raw.len > 0 && raw[raw.len - 1] == '\r' { raw[..raw.len - 1] } else { raw };
        if starts_with(ln, pfx[..]) {
            hits += 1;
            let val = trim(ln[pfx.len..]);
            if hits == 1 && val.len > 0 {
                out_dig.append(val);
            }
        }
    };
    return hits;
}

fn verify_ab_outputs(hw_out: const u8[:], sw_out: const u8[:], require_hw: bool,
                     mismatches_out: u8[>..]&) -> bool, u64, u64, i64 {
    mismatches_out.clear();
    let hw_caps, ok_hc = parse_child_caps(hw_out);
    let sw_caps, ok_sc = parse_child_caps(sw_out);
    if !ok_hc || !ok_sc {
        mismatches_out.append("missing CAPS header");
        return false, hw_caps, sw_caps, 0;
    }
    if sw_caps != 0 {
        format(mismatches_out, "GOOSE_NO_HW=all failed to zero caps (got ", sw_caps, ")");
        return false, hw_caps, sw_caps, 0;
    }
    if require_hw && hw_caps == 0 {
        mismatches_out.append("hw-auto reported caps=0 (vacuous SW==SW)");
        return false, hw_caps, sw_caps, 0;
    }
    var n_leaves: i64 = 0;
    var ok = true;
    var hdig: u8[>..] = [];
    var sdig: u8[>..] = [];
    for lname in REQUIRED_LEAVES {
        let hh = extract_leaf_digest(hw_out, lname, hdig);
        let sh = extract_leaf_digest(sw_out, lname, sdig);
        if hh != 1 || sh != 1 || hdig.len == 0 || sdig.len == 0 {
            ok = false;
            format(mismatches_out, "invalid/duplicate/missing leaf ", lname, " (hw=", hh, " sw=", sh, "); ");
        } else if hdig[..] != sdig[..] {
            ok = false;
            format(mismatches_out, "parity mismatch on ", lname, "; ");
        } else {
            n_leaves += 1;
        }
    }
    return ok, hw_caps, sw_caps, n_leaves;
}

fn find_goose_bin(out: u8[>..]&) { resolve_goose_bin(out); }

// Stage 54A (`54A-HW-CRYPTO-GOOSE`): ISA Mnemonic Audit & `simdutf#1232` C-Leaf `.text` Pinning.
// Parses `llvm-objdump -d --no-show-raw-insn -M intel` (identical format to `goose asm`) in one pass:
//   1. Audits hardware ISA mnemonics (`crc32`, `vpshufb`, `vpadd`, `sha256`, `aesenc`, `vfmadd`)
//   2. Normalizes instruction mnemonics (address/layout-invariant, skipping nop/int3/ud2/endbr64) for
//      C-runtime leaves (`gs_valid_utf8`, `gs_sha256`, `gs_aes_gcm`), sorts matched symbols deterministically,
//      and hashes each leaf family with BLAKE3 into `gfork.receipt.v1` to catch silent C-leaf drift!
struct IsaDisasmAudit {
    n_crc32:         i64 = 0,
    n_vpshufb:       i64 = 0,
    n_vpadd:         i64 = 0,
    n_sha256:        i64 = 0,
    n_aesenc:        i64 = 0,
    n_vfmadd:        i64 = 0,
    utf8_syms:       i64 = 0,
    sha_syms:        i64 = 0,
    aes_gcm_syms:    i64 = 0,
    pin_valid_utf8:  u8[64] = [0; 64],
    pin_sha256:      u8[64] = [0; 64],
    pin_aes_gcm:     u8[64] = [0; 64],
}

struct SymMnemonicBlock {
    family:   i32 = 0, // 1=gs_valid_utf8, 2=gs_sha256, 3=gs_aes_gcm
    name_off: i64 = 0,
    name_len: i64 = 0,
    mn_off:   i64 = 0,
    mn_len:   i64 = 0,
    n_insn:   i64 = 0,
}

pure fn ascii_lower_byte(b: u8) -> u8 {
    return if b >= 'A' && b <= 'Z' { b + 32 } else { b };
}

pure fn is_hex_digit_b(b: u8) -> bool {
    return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
}

pure fn pin_slice(p: const u8[64]&) -> const u8[:] {
    return if p[0] == 0 { "" } else { p[..] };
}

fn append_isa_and_pins_json(dst: u8[>..]&, isa_ok: bool, rep: const IsaDisasmAudit&, tool: const u8[:]) {
    format(dst, ",\"isa_ok\":", if isa_ok { "true" } else { "false" },
           ",\"disasm_tool\":");
    json::format_string(dst, tool);
    format(dst, ",\"isa_audit\":{\"crc32\":", rep.n_crc32,
           ",\"vpshufb\":", rep.n_vpshufb,
           ",\"vpadd\":", rep.n_vpadd,
           ",\"sha256\":", rep.n_sha256,
           ",\"aesenc\":", rep.n_aesenc,
           ",\"vfmadd\":", rep.n_vfmadd,
           "},\"c_leaf_pins\":{\"gs_valid_utf8\":");
    json::format_string(dst, pin_slice(rep.pin_valid_utf8));
    dst.append(",\"gs_sha256\":");
    json::format_string(dst, pin_slice(rep.pin_sha256));
    dst.append(",\"gs_aes_gcm\":");
    json::format_string(dst, pin_slice(rep.pin_aes_gcm));
    dst.push('}');
}

fn parse_sym_header(ln: const u8[:], sym_out: u8[>..]&) -> bool {
    sym_out.clear();
    var end = ln.len;
    while end > 0 && (ln[end - 1] == ' ' || ln[end - 1] == '\t') { end -= 1; }
    if end < 4 || ln[end - 1] != ':' || ln[end - 2] != '>' { return false; }
    var lt: i64 = -1;
    for i in 0..end {
        if ln[i] == '<' { lt = i; break; }
    }
    if lt <= 0 || lt + 1 >= end - 2 { return false; }
    // Verify `<hex_addr> <sym>:` prefix (rejects arbitrary lines ending in `>:`).
    var has_hex = false;
    var has_ws = false;
    for i in 0..lt {
        let c = ln[i];
        if c == ' ' || c == '\t' { has_ws = true; continue; }
        if has_ws || !is_hex_digit_b(c) { return false; }
        has_hex = true;
    }
    if !has_hex || !has_ws { return false; }
    var s = lt + 1;
    let e = end - 2;
    if e - s > 1 && ln[s] == '_' && starts_with(ln[s + 1..e], "gs_") { s += 1; }
    if s >= e { return false; }
    // Reject PLT/offset pseudo-headers (`<sym@plt>:`, `<sym-0x30>:`, `<sym+0x10>:`).
    for i in s..e {
        let c = ln[i];
        if c == '@' || c == '+' || c == '-' { return false; }
    }
    sym_out.append(ln[s..e]);
    return true;
}

pure fn is_x86_prefix_tok(tok: const u8[:]) -> bool {
    return tok == "data16" || tok == "addr32" || tok == "cs" || tok == "ds" ||
           tok == "es" || tok == "fs" || tok == "gs" || tok == "ss" ||
           tok == "bnd" || tok == "notrack" || tok == "rex" || tok == "rex.w" ||
           tok == "rex64" || tok == "rep" || tok == "repe" || tok == "repz" ||
           tok == "repne" || tok == "repnz" || tok == "lock" || tok == "xacquire" ||
           tok == "xrelease";
}

fn parse_insn_mnemonic(ln: const u8[:], mn_out: u8[>..]&) -> bool {
    mn_out.clear();
    var colon: i64 = -1;
    for i in 0..ln.len {
        if ln[i] == ':' { colon = i; break; }
    }
    if colon <= 0 || colon + 1 >= ln.len { return false; }
    // Require whitespace after `:` so Win32 drive headers (`e:\...exe:`) never parse as hex addrs!
    if ln[colon + 1] != ' ' && ln[colon + 1] != '\t' { return false; }
    var has_hex = false;
    for i in 0..colon {
        let c = ln[i];
        if c == ' ' || c == '\t' { continue; }
        if !is_hex_digit_b(c) { return false; }
        has_hex = true;
    }
    if !has_hex { return false; }
    var p = colon + 1;
    // Skip GNU/LLVM x86 instruction prefixes (`cs nop`, `data16 cs nop`, `notrack jmp`, `rep ret`, `lock ...`).
    for _ in 0..6 {
        while p < ln.len && (ln[p] == ' ' || ln[p] == '\t') { p += 1; }
        if p >= ln.len || ln[p] == ';' || ln[p] == '.' || ln[p] == '#' { return false; }
        var e = p;
        mn_out.clear();
        while e < ln.len && ln[e] != ' ' && ln[e] != '\t' && ln[e] != ';' && ln[e] != '#' {
            mn_out.push(ascii_lower_byte(ln[e]));
            e += 1;
        }
        if mn_out.len == 0 { return false; }
        if !is_x86_prefix_tok(mn_out[..]) { return true; }
        p = e;
    }
    return mn_out.len > 0 && !is_x86_prefix_tok(mn_out[..]);
}

pure fn c_leaf_family(sym: const u8[:]) -> i32 {
    if starts_with(sym, "gs_valid_utf8") { return 1; }
    if starts_with(sym, "gs_sha256_blocks") { return 2; }
    if starts_with(sym, "gs_aes128_gcm") { return 3; }
    return 0;
}

pure fn is_pad_mnemonic(mn: const u8[:]) -> bool {
    return mn == "nop" || mn == "int3" || mn == "ud2" || mn == "endbr64" || mn == "endbr32" || mn == "nopl" || mn == "nopw";
}

fn pin_family_blocks(blocks: const SymMnemonicBlock[:], name_pool: const u8[:], mn_pool: const u8[:],
                     fam: i32, pin_out: u8[64]&) -> i64 {
    for i in 0..64 { pin_out[i] = 0; }
    var idx: i64[>..] = [];
    for i in 0..blocks.len {
        if blocks[i].family == fam && blocks[i].n_insn > 0 {
            idx.push(i);
        }
    }
    if idx.len == 0 { return 0; }
    // Deterministic symbol-name order so link order never perturbs the C-leaf BLAKE3 pin.
    for i in 1..idx.len {
        let key_idx = idx[i];
        let kb = blocks[key_idx];
        let kname = name_pool[kb.name_off..kb.name_off + kb.name_len];
        var j = i - 1;
        while j >= 0 {
            let jb = blocks[idx[j]];
            let jname = name_pool[jb.name_off..jb.name_off + jb.name_len];
            if compare(jname, kname) <= 0 { break; }
            idx[j + 1] = idx[j];
            j -= 1;
        }
        idx[j + 1] = key_idx;
    }
    var buf: u8[>..] = [];
    for k in 0..idx.len {
        let b = blocks[idx[k]];
        buf.append(name_pool[b.name_off..b.name_off + b.name_len]);
        buf.push(':');
        buf.append(mn_pool[b.mn_off..b.mn_off + b.mn_len]);
        buf.push('\n');
    }
    var hex: u8[>..] = [];
    digest_hex(buf[..], hex);
    if hex.len == 64 { copy_from(pin_out[..], hex[..]); }
    return idx.len;
}

fn analyze_disasm_isa_and_pins(disasm: const u8[:], hw_caps: u64, is_x86: bool,
                               rep: IsaDisasmAudit&, detail_out: u8[>..]&) -> bool {
    rep = IsaDisasmAudit {};
    detail_out.clear();
    var blocks: SymMnemonicBlock[>..] = [];
    var name_pool: u8[>..] = [];
    var mn_pool: u8[>..] = [];
    var cur_idx: i64 = -1;
    var sym_tmp: u8[>..] = [];
    var mn_tmp: u8[>..] = [];
    each_split(disasm, '\n') { raw =>
        let ln = if raw.len > 0 && raw[raw.len - 1] == '\r' { raw[..raw.len - 1] } else { raw };
        if ln.len == 0 {
            cur_idx = -1;
        } else if parse_sym_header(ln, sym_tmp) {
            let fam = c_leaf_family(sym_tmp[..]);
            if fam > 0 {
                let noff = name_pool.len;
                name_pool.append(sym_tmp[..]);
                let moff = mn_pool.len;
                blocks.push(SymMnemonicBlock {
                    family: fam,
                    name_off: noff,
                    name_len: sym_tmp.len,
                    mn_off: moff,
                    mn_len: 0,
                    n_insn: 0,
                });
                cur_idx = blocks.len - 1;
            } else {
                cur_idx = -1;
            }
        } else if parse_insn_mnemonic(ln, mn_tmp) {
            let mn = mn_tmp[..];
            if starts_with(mn, "crc32") { rep.n_crc32 += 1; }
            if mn == "vpshufb" { rep.n_vpshufb += 1; }
            if starts_with(mn, "vpadd") { rep.n_vpadd += 1; }
            if starts_with(mn, "sha256") { rep.n_sha256 += 1; }
            if mn == "aesenc" || mn == "vaesenc" { rep.n_aesenc += 1; }
            if starts_with(mn, "vfmadd") || starts_with(mn, "fmadd") { rep.n_vfmadd += 1; }
            if cur_idx >= 0 && !is_pad_mnemonic(mn) {
                if blocks[cur_idx].n_insn > 0 { mn_pool.push(','); blocks[cur_idx].mn_len += 1; }
                mn_pool.append(mn);
                blocks[cur_idx].mn_len += mn.len;
                blocks[cur_idx].n_insn += 1;
            }
        }
    };
    rep.utf8_syms = pin_family_blocks(blocks[..], name_pool[..], mn_pool[..], 1, rep.pin_valid_utf8);
    rep.sha_syms = pin_family_blocks(blocks[..], name_pool[..], mn_pool[..], 2, rep.pin_sha256);
    rep.aes_gcm_syms = pin_family_blocks(blocks[..], name_pool[..], mn_pool[..], 3, rep.pin_aes_gcm);
    var ok = true;
    if rep.utf8_syms == 0 { ok = false; detail_out.append("missing_c_leaf:gs_valid_utf8; "); }
    if rep.sha_syms == 0 { ok = false; detail_out.append("missing_c_leaf:gs_sha256; "); }
    if rep.aes_gcm_syms == 0 { ok = false; detail_out.append("missing_c_leaf:gs_aes_gcm; "); }
    if is_x86 {
        if (hw_caps & vsimd::CAP_SSE42) != 0 && rep.n_crc32 == 0 { ok = false; detail_out.append("missing_isa:crc32; "); }
        if (hw_caps & vsimd::CAP_AVX2) != 0 && rep.n_vpshufb == 0 { ok = false; detail_out.append("missing_isa:vpshufb; "); }
        if (hw_caps & vsimd::CAP_AVX2) != 0 && rep.n_vpadd == 0 { ok = false; detail_out.append("missing_isa:vpadd; "); }
        if rep.n_sha256 == 0 { ok = false; detail_out.append("missing_isa:sha256; "); }
        if rep.n_aesenc == 0 { ok = false; detail_out.append("missing_isa:aesenc; "); }
        if (hw_caps & vsimd::CAP_FMA) != 0 && rep.n_vfmadd == 0 { ok = false; detail_out.append("missing_isa:vfmadd; "); }
    }
    return ok;
}

fn verify_expected_pins(rep: const IsaDisasmAudit&, exp_utf8: const u8[:], exp_sha: const u8[:],
                        exp_aes: const u8[:], detail_out: u8[>..]&) -> bool {
    var ok = true;
    if exp_utf8.len > 0 && pin_slice(rep.pin_valid_utf8) != exp_utf8 { ok = false; detail_out.append("c_leaf_drift:gs_valid_utf8; "); }
    if exp_sha.len > 0 && pin_slice(rep.pin_sha256) != exp_sha { ok = false; detail_out.append("c_leaf_drift:gs_sha256; "); }
    if exp_aes.len > 0 && pin_slice(rep.pin_aes_gcm) != exp_aes { ok = false; detail_out.append("c_leaf_drift:gs_aes_gcm; "); }
    return ok;
}

pure fn is_pin_hex64(s: const u8[:]) -> bool {
    if s.len == 0 { return true; }
    if s.len != 64 { return false; }
    for b in s {
        if !is_hex_digit_b(b) { return false; }
    }
    return true;
}

fn parse_expect_pins_arg(spec: const u8[:], u_out: u8[>..]&, s_out: u8[>..]&, a_out: u8[>..]&) -> bool {
    u_out.clear(); s_out.clear(); a_out.clear();
    var c1: i64 = -1;
    var c2: i64 = -1;
    for i in 0..spec.len {
        if spec[i] == ',' {
            if c1 < 0 { c1 = i; } else if c2 < 0 { c2 = i; } else { return false; }
        }
    }
    if c1 < 0 || c2 < 0 { return false; }
    u_out.append(spec[0..c1]);
    s_out.append(spec[c1 + 1..c2]);
    a_out.append(spec[c2 + 1..]);
    if u_out.len + s_out.len + a_out.len == 0 { return false; }
    return is_pin_hex64(u_out[..]) && is_pin_hex64(s_out[..]) && is_pin_hex64(a_out[..]);
}

fn run_mid_isa_sweep(sb: const u8[:], sw_out: const u8[:], env_spec: const u8[:],
                     cap_mask: u64, label: const u8[:], mm: u8[>..]&) -> bool {
    let r_mid = proc::run([sb, "--child"], "", env_spec);
    var mm_mid: u8[>..] = [];
    var ok_mid = false;
    if r_mid.code == 0 {
        let m_ok, mid_caps, _, _ = verify_ab_outputs(r_mid.out[..], sw_out, false, mm_mid);
        ok_mid = m_ok && (mid_caps & cap_mask) == 0;
        if m_ok && (mid_caps & cap_mask) != 0 { mm_mid.append("cap_not_disabled"); }
    } else {
        format(mm_mid, "rc=", r_mid.code);
    }
    if !ok_mid {
        if mm.len > 0 { mm.append("; "); }
        format(mm, "mid_isa_", label, "_mismatch:", mm_mid[..]);
    }
    return ok_mid;
}

fn disassemble_bin(bin_path: const u8[:], is_x86: bool, disasm_out: u8[>..]&, tool_out: u8[>..]&) -> bool {
    disasm_out.clear();
    tool_out.clear();
    let tools: (const u8[:])[2] = ["llvm-objdump", "objdump"];
    for t in tools {
        let probe = proc::run([t, "--version"]);
        if probe.code != 0 { continue; }
        let dr = if is_x86 {
            proc::run([t, "-d", "--no-show-raw-insn", "-M", "intel", bin_path])
        } else {
            proc::run([t, "-d", "--no-show-raw-insn", bin_path])
        };
        if dr.code == 0 && dr.out.len > 0 {
            tool_out.append(t);
            disasm_out.append(dr.out[..]);
            return true;
        }
    }
    return false;
}

fn scaling_linear_work(n: i64) -> u64 {
    var acc: u64 = 0x9E3779B97F4A7C15;
    for i in 0..n { acc = (acc ^ (i as! u64)) * 0x100000001B3; }
    return acc;
}

fn scaling_quad_control(n: i64) -> u64 {
    var acc: u64 = 1;
    for i in 0..n {
        for j in 0..n {
            acc = acc ^ ((i * 31 + j) as! u64);
        }
    }
    return acc;
}

fn crossover_lo_work() { g_ct_sink ^= scaling_linear_work(4096); }
fn crossover_hi_work() { g_ct_sink ^= scaling_linear_work(4096); }

// Real timed SAVI micro-kernels (`53A-VERIF-SOUNDNESS`: replaces tautological `20 vs 10`!)
fn savi_base_work(n: i64) -> f64 {
    let t0 = clock_ns();
    let v = scaling_linear_work(8192 + (n & 7)) ^ scaling_linear_work(8192 + (n & 7));
    g_ct_sink ^= prof::black_box(v);
    return max(1.0, (clock_ns() - t0) as f64);
}
fn savi_cand_work(n: i64) -> f64 {
    let t0 = clock_ns();
    let v = scaling_linear_work(2048 + (n & 7));
    g_ct_sink ^= prof::black_box(v);
    return max(1.0, (clock_ns() - t0) as f64);
}

fn run_4law_self_audits(hw_pmu_ok_out: bool&) -> bool {
    hw_pmu_ok_out = false;
    // Also exercise our `#hot` + `@verify::shadow` kernels so both are live!
    let xs_s: u64[4] = [1, 2, 3, 4];
    if leaf_xor_fold_hot(xs_s[..]) != leaf_xor_fold_ref(xs_s[..]) { return false; }
    if !leaf_ct_eq_hot(g_ct_a[..], g_ct_a[..]) { return false; }
    // Law 2: `prof::audit_crossover` on equal-work leaf (ratio bounded).
    let ca = prof::audit_crossover(32, 3.0, crossover_lo_work, crossover_hi_work);
    if !ca.passed { return false; }
    // Law 3 (`53A-ZEDC-HARDEN` #3): `prof::audit_scaling_pmu` positive O(n) control + MANDATORY failing O(n^2) control!
    let sa_lin = prof::audit_scaling_pmu(10000, 40000, 1.5, 11, 0, scaling_linear_work);
    let sa_quad = prof::audit_scaling_pmu(120, 480, 1.5, 9, -1, scaling_quad_control);
    hw_pmu_ok_out = sa_lin.used_hw_pmu;
    if !sa_lin.passed || sa_quad.passed { return false; }
    // Law 4: Real timed `gfork_opt::savi_audit_dispatch` + mandatory negative control (swapped base/cand MUST reject)!
    let sd_ok = gfork_opt::savi_audit_dispatch(24, 0.05, savi_base_work, savi_cand_work);
    let sd_neg = gfork_opt::savi_audit_dispatch(24, 0.05, savi_cand_work, savi_base_work);
    if !sd_ok.accepted || sd_neg.accepted { return false; }
    return true;
}

fn main() {
    let av = args();
    var is_child = false;
    var self_test = false;
    var as_json = false;
    var no_cache = false;
    var self_bin: u8[>..] = [];
    var cas_dir: u8[>..] = [];
    var exp_u: u8[>..] = [];
    var exp_s: u8[>..] = [];
    var exp_a: u8[>..] = [];
    var has_exp_pins = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        let cf = cli::parse_common_flag(a);
        if cf == cli::CommonFlag.Help {
            print("Usage: verify_hw_leaves [--self-bin <exe>] [--cas-dir <dir>] [--expect-pins <u,s,a>] [--no-cache] [--format=text|json|agent|--json] [--self-test]\n");
            return;
        }
        if a == "--child" { is_child = true; i += 1; continue; }
        if cf == cli::CommonFlag.SelfTest { self_test = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent { as_json = true; i += 1; continue; }
        if cf == cli::CommonFlag.FormatText { as_json = false; i += 1; continue; }
        if a == "--no-cache" { no_cache = true; i += 1; continue; }
        if a == "--self-bin" {
            if i + 1 >= av.len { eprint("verify_hw_leaves: --self-bin requires a path"); exit(2); }
            self_bin.clear(); self_bin.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--self-bin=") { self_bin.clear(); self_bin.append(a[11..]); i += 1; continue; }
        if a == "--cas-dir" {
            if i + 1 >= av.len { eprint("verify_hw_leaves: --cas-dir requires a path"); exit(2); }
            cas_dir.clear(); cas_dir.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--cas-dir=") { cas_dir.clear(); cas_dir.append(a[10..]); i += 1; continue; }
        if a == "--expect-pins" {
            if i + 1 >= av.len || !parse_expect_pins_arg(av[i + 1], exp_u, exp_s, exp_a) {
                eprint("verify_hw_leaves: --expect-pins requires <utf8_hex64>,<sha_hex64>,<aes_hex64>"); exit(2);
            }
            has_exp_pins = true; i += 2; continue;
        }
        if starts_with(a, "--expect-pins=") {
            if !parse_expect_pins_arg(a[14..], exp_u, exp_s, exp_a) {
                eprint("verify_hw_leaves: --expect-pins requires <utf8_hex64>,<sha_hex64>,<aes_hex64>"); exit(2);
            }
            has_exp_pins = true; i += 1; continue;
        }
        if starts_with(a, "-") {
            eprint("verify_hw_leaves: unknown option: ", a);
            exit(2);
        }
        i += 1;
    }
    if is_child {
        run_child();
        return;
    }
    if self_test {
        let good_hw = "CAPS=63\nLEAF find_bytes aaa\nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        let good_sw = "CAPS=0\nLEAF find_bytes aaa\nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        let bad_sw  = "CAPS=0\nLEAF find_bytes aaa\nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd XXX\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        let bad_lex = "CAPS=0\nLEAF find_bytes aaa\nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex BAD\n";
        let vac_hw  = "CAPS=0\nLEAF find_bytes aaa\nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        let bad_cap = "CAPS=32\nLEAF find_bytes aaa\nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        let dup_hw  = "CAPS=63\nLEAF crc bbb\nLEAF crc bbb\nLEAF crc bbb\nLEAF crc bbb\nLEAF crc bbb\nLEAF crc bbb\nLEAF crc bbb\nLEAF crc bbb\n";
        let emp_hw  = "CAPS=63\nLEAF find_bytes \nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        let emp_sw  = "CAPS=0\nLEAF find_bytes \nLEAF crc bbb\nLEAF crypto ccc\nLEAF zstd ddd\nLEAF gzip eee\nLEAF vsimd fff\nLEAF columns 000\nLEAF tla_lex 111\n";
        var mm: u8[>..] = [];
        let ok0, _, _, nl0 = verify_ab_outputs(good_hw, good_sw, true, mm);
        assert(ok0 && nl0 == 8);
        let ok1, _, _, _ = verify_ab_outputs(good_hw, bad_sw, true, mm);
        assert(!ok1);
        let ok1b, _, _, _ = verify_ab_outputs(good_hw, bad_lex, true, mm);
        assert(!ok1b);
        let ok2, _, _, _ = verify_ab_outputs(vac_hw, good_sw, true, mm);
        assert(!ok2);
        let ok3, _, _, _ = verify_ab_outputs(good_hw, bad_cap, true, mm);
        assert(!ok3);
        let ok4, _, _, _ = verify_ab_outputs(dup_hw, dup_hw, true, mm);
        assert(!ok4);
        let ok5, _, _, _ = verify_ab_outputs(emp_hw, emp_sw, true, mm);
        assert(!ok5);
        assert(leaf_ct_dudect_ok());
        var hw_pmu_ok = false;
        assert(run_4law_self_audits(hw_pmu_ok));
        // `54A-HW-CRYPTO-GOOSE`: Planted fault tests for ISA mnemonic audit & `simdutf#1232` C-leaf `.text` pins!
        let syn_a = "e:\\Dev\\goose\\bin.exe:\tfile format coff-x86-64\n\n00001000 <gs_valid_utf8>:\n  1000:\tvpshufb\tymm0, ymm1, ymm2\n  1005:\tvpaddb\tymm0, ymm0, ymm3\n  100a:\tnop\n  100b:\tnotrack jmp\trax\n\n00002000 <gs_sha256_blocks_shani>:\n  2000:\tsha256rnds2\txmm0, xmm1, xmm0\n  2006:\tsha256msg1\txmm2, xmm3\n\n00003000 <gs_aes128_gcm_seal_nt_bytes>:\n  3000:\taesenc\txmm0, xmm1\n  3005:\tcrc32\teax, r8d\n  300a:\tvfmadd213ps\tymm0, ymm1, ymm2\n";
        let syn_b = "00009000 <gs_aes128_gcm_seal_nt_bytes>:  \n  9000:\taesenc\txmm0, xmm1\n  9005:\tcrc32\teax, r8d\n  900a:\tvfmadd213ps\tymm0, ymm1, ymm2\n\n00008000 <gs_sha256_blocks_shani>:\n  8000:\tsha256rnds2\txmm0, xmm1, xmm0\n  8006:\tsha256msg1\txmm2, xmm3\n  800c:\tdata16 cs nop\tWORD PTR [rax+rax*1+0x0]\n\n00007000 <gs_valid_utf8>:\n  7000:\tvpshufb\tymm0, ymm1, ymm2\n  7005:\tvpaddb\tymm0, ymm0, ymm3\n  700a:\tcs nop\tWORD PTR [rax+rax*1+0x0]\n  700f:\tjmp\trax\n\n00007500 <gs_valid_utf8-0x30>:\n  7500:\tadd\teax, 1\n\n00007600 <gs_valid_utf8@plt>:\n  7600:\tjmp\tQWORD PTR [rip+0x0]\n";
        let syn_drift = "00001000 <gs_valid_utf8>:\n  1000:\tvpshufb\tymm0, ymm1, ymm2\n  1005:\tvpaddq\tymm0, ymm0, ymm3\n  100b:\tjmp\trax\n\n00002000 <gs_sha256_blocks_shani>:\n  2000:\tsha256rnds2\txmm0, xmm1, xmm0\n  2006:\tsha256msg1\txmm2, xmm3\n\n00003000 <gs_aes128_gcm_seal_nt_bytes>:\n  3000:\taesenc\txmm0, xmm1\n  3005:\tcrc32\teax, r8d\n  300a:\tvfmadd213ps\tymm0, ymm1, ymm2\n";
        let syn_no_sha = "00001000 <gs_valid_utf8>:\n  1000:\tvpshufb\tymm0, ymm1, ymm2\n  1005:\tvpaddb\tymm0, ymm0, ymm3\n\n00002000 <gs_sha256_blocks_sw>:\n  2000:\tadd\teax, ebx\n\n00003000 <gs_aes128_gcm_seal_nt_bytes>:\n  3000:\taesenc\txmm0, xmm1\n  3005:\tcrc32\teax, r8d\n  300a:\tvfmadd213ps\tymm0, ymm1, ymm2\n";
        let syn_sse_only = "00001000 <gs_valid_utf8>:\n  1000:\tpshufb\txmm0, xmm1\n  1005:\tpaddb\txmm0, xmm2\n\n00002000 <gs_sha256_blocks_shani>:\n  2000:\tsha256rnds2\txmm0, xmm1, xmm0\n\n00003000 <gs_aes128_gcm_seal_nt_bytes>:\n  3000:\taesenc\txmm0, xmm1\n  3005:\tcrc32\teax, r8d\n  300a:\tvfmadd213ps\tymm0, ymm1, ymm2\n";
        let syn_miss_leaf = "00001000 <gs_valid_utf8>:\n  1000:\tvpshufb\tymm0, ymm1, ymm2\n  1005:\tvpaddb\tymm0, ymm0, ymm3\n\n00003000 <gs_aes128_gcm_seal_nt_bytes>:\n  3000:\taesenc\txmm0, xmm1\n  3005:\tcrc32\teax, r8d\n  300a:\tvfmadd213ps\tymm0, ymm1, ymm2\n  3010:\tsha256rnds2\txmm0, xmm1, xmm0\n";
        let full_caps: u64 = vsimd::CAP_SSE42 | vsimd::CAP_AVX2 | vsimd::CAP_FMA | CAP_AES | CAP_SHA;
        var ra = IsaDisasmAudit {};
        var rb = IsaDisasmAudit {};
        var rd = IsaDisasmAudit {};
        var dm: u8[>..] = [];
        assert(analyze_disasm_isa_and_pins(syn_a, full_caps, true, ra, dm));
        assert(analyze_disasm_isa_and_pins(syn_b, full_caps, true, rb, dm));
        assert(pin_slice(ra.pin_valid_utf8) == pin_slice(rb.pin_valid_utf8) && pin_slice(ra.pin_valid_utf8).len == 64);
        assert(pin_slice(ra.pin_sha256) == pin_slice(rb.pin_sha256) && pin_slice(ra.pin_sha256).len == 64);
        assert(pin_slice(ra.pin_aes_gcm) == pin_slice(rb.pin_aes_gcm) && pin_slice(ra.pin_aes_gcm).len == 64);
        assert(verify_expected_pins(rb, pin_slice(ra.pin_valid_utf8), pin_slice(ra.pin_sha256), pin_slice(ra.pin_aes_gcm), dm));
        assert(analyze_disasm_isa_and_pins(syn_drift, full_caps, true, rd, dm));
        assert(pin_slice(rd.pin_valid_utf8) != pin_slice(ra.pin_valid_utf8));
        assert(!verify_expected_pins(rd, pin_slice(ra.pin_valid_utf8), pin_slice(ra.pin_sha256), pin_slice(ra.pin_aes_gcm), dm));
        assert(!analyze_disasm_isa_and_pins(syn_no_sha, full_caps, true, rd, dm));
        assert(!analyze_disasm_isa_and_pins(syn_sse_only, full_caps, true, rd, dm));
        assert(rd.n_vpshufb == 0 && rd.n_vpadd == 0);
        assert(!analyze_disasm_isa_and_pins(syn_miss_leaf, full_caps, true, rd, dm));
        // Direct parser & `--expect-pins` negative controls (Win32 drive-letter header & all-empty/malformed pins)
        var mn_chk: u8[>..] = [];
        assert(!parse_insn_mnemonic("e:\\Dev\\goose\\bin.exe:\tfile format coff-x86-64", mn_chk));
        assert(!parse_insn_mnemonic("e:\\sha256\\x.exe:\tfile format coff-x86-64", mn_chk));
        var pu: u8[>..] = []; var ps: u8[>..] = []; var pa: u8[>..] = [];
        assert(!parse_expect_pins_arg(",,", pu, ps, pa));
        assert(!parse_expect_pins_arg("abc,def", pu, ps, pa));
        var bad_nonhex: u8[>..] = [];
        for _ in 0..64 { bad_nonhex.push('z'); }
        bad_nonhex.append(",,");
        assert(!parse_expect_pins_arg(bad_nonhex[..], pu, ps, pa));
        var good_pins: u8[>..] = [];
        format(good_pins, pin_slice(ra.pin_valid_utf8), ",,", pin_slice(ra.pin_aes_gcm));
        assert(parse_expect_pins_arg(good_pins[..], pu, ps, pa) && pu[..] == pin_slice(ra.pin_valid_utf8) && ps.len == 0 && pa[..] == pin_slice(ra.pin_aes_gcm));
        // Failed/empty audit MUST serialize as valid NUL-free JSON!
        var empty_json: u8[>..] = [];
        let empty_rep = IsaDisasmAudit {};
        empty_json.append("{\"ok\":false");
        append_isa_and_pins_json(empty_json, false, empty_rep, "");
        empty_json.push('}');
        var ej_nodes: json::Node[>..] = [];
        var ej_dec: u8[>..] = [];
        let _, ej_err = json::parse(empty_json[..], ej_nodes, ej_dec);
        assert(ej_err.len == 0);
        if as_json {
            print("{\"schema\":\"gfork.hw_leaves.v1\",\"self_test\":true,\"ok\":true,\"hw_pmu_ok\":",
                  if hw_pmu_ok { "true" } else { "false" }, "}");
        } else {
            print("verify_hw_leaves --self-test: PASS (11/11 planted faults rejected, 8 leaves + ISA/C-leaf pins + dudect CT + 4-Law PMU scaling gate, hw_pmu_ok=",
                  hw_pmu_ok, ")");
        }
        return;
    }

    // `53A-VERIF-FLOW-PERF` + `53C-VERIF-CI-DOGFOOD` + `54A-HW-CRYPTO-GOOSE`: Sound CAS short-circuit keyed on compiler binary + all leaf/support sources + OS/arch + live `vsimd::caps()`!
    let live_caps = vsimd::caps();
    var fast_key_in: u8[>..] = [];
    format(fast_key_in, "hw_leaves.fast.v6|", TARGET_OS, "|", TARGET_ARCH, "|", live_caps);
    var gbin_k: u8[>..] = [];
    find_goose_bin(gbin_k);
    var src_raw: u8[>..] = [];
    var src_hex: u8[>..] = [];
    var all_hashed = false;
    if gbin_k.len > 0 && read_file(gbin_k[..], src_raw) {
        digest_hex(src_raw[..], src_hex);
        format(fast_key_in, "|bin:", src_hex[..]);
        all_hashed = true;
        let leaf_srcs: (const u8[:])[20] = [
            "tools/verify_hw_leaves.goose", "stdlib/vsimd.goose", "stdlib/blake3.goose",
            "stdlib/crypto.goose", "stdlib/binary.goose", "stdlib/ct_sort.goose", "stdlib/zstd.goose",
            "stdlib/gzip.goose", "stdlib/gfork_columns.goose", "stdlib/prof.goose",
            "stdlib/search.goose", "tools/tla/tla_text.goose",
            "stdlib/std.goose", "stdlib/os.goose", "stdlib/cas.goose",
            "stdlib/json.goose", "stdlib/proc.goose",
            "stdlib/cli.goose", "stdlib/checks.goose", "packages/gfork_opt/gfork_opt.goose",
        ];
        for ls in leaf_srcs {
            src_raw.clear();
            if !read_file(ls, src_raw) { all_hashed = false; break; }
            digest_hex(src_raw[..], src_hex);
            format(fast_key_in, "|", ls, ":", src_hex[..]);
        }
    }
    var fast_key: u8[>..] = [];
    digest_hex(fast_key_in[..], fast_key);
    if !no_cache && !has_exp_pins && !cas::is_cold_judge() && self_bin.len == 0 && all_hashed {
        var cached_rcpt: u8[>..] = [];
        if cas::get_receipt(fast_key[..], cached_rcpt, cas_dir[..]) && cas::verify_receipt(cached_rcpt[..], true, fast_key[..]) {
            if as_json {
                print("{\"schema\":\"gfork.hw_leaves.v1\",\"ok\":true,\"cache_hit\":true,\"hw_caps\":",
                      live_caps, ",\"receipt_key\":\"", fast_key[..], "\"}");
            } else {
                print("verify_hw_leaves: PASS (CAS hit, hw_caps=", live_caps, " key=", fast_key[..12], ")");
            }
            return;
        }
    }

    var tmp_bin: u8[>..] = [];
    var built_tmp = false;
    if self_bin.len == 0 {
        var gbin: u8[>..] = [];
        find_goose_bin(gbin);
        let tdir = temp_dir();
        let stamp = clock_ns();
        if TARGET_OS == "windows" {
            format(tmp_bin, tdir, "/gfork_hw_leaves_", stamp, ".exe");
        } else {
            format(tmp_bin, tdir, "/gfork_hw_leaves_", stamp);
        }
        let g: const u8[:] = gbin[..];
        let tb: const u8[:] = tmp_bin[..];
        let br = proc::run([g, "build", "--release", "--fp-contract=off",
                            "-o", tb, "tools/verify_hw_leaves.goose"]);
        if br.code != 0 {
            eprint("verify_hw_leaves: build failed:\n", br.err[..], br.out[..]);
            exit(1);
        }
        self_bin.append(tmp_bin[..]);
        built_tmp = true;
    }
    defer {
        if built_tmp && tmp_bin.len > 0 { let _ = delete_file(tmp_bin[..]); }
    }

    let sb: const u8[:] = self_bin[..];
    let r_hw = proc::run([sb, "--child"], "", "GOOSE_NO_HW=\0");
    let r_sw = proc::run([sb, "--child"], "", "GOOSE_NO_HW=all\0");
    if r_hw.code != 0 || r_sw.code != 0 {
        eprint("verify_hw_leaves: child execution failed (hw=", r_hw.code, " sw=", r_sw.code, ")\n",
               r_hw.err[..], r_sw.err[..]);
        exit(1);
    }
    let req_hw = (TARGET_ARCH == "x86_64" || TARGET_ARCH == "aarch64");
    var mm: u8[>..] = [];
    var ok, hw_caps, sw_caps, n_leaves = verify_ab_outputs(r_hw.out[..], r_sw.out[..], req_hw, mm);
    // `53C-VERIF-CI-DOGFOOD` + `54A-HW-CRYPTO-GOOSE`: Intermediate ISA parity sweeps gated on clean child `hw_caps`.
    if ok && (hw_caps & vsimd::CAP_AVX2) != 0 {
        if !run_mid_isa_sweep(sb, r_sw.out[..], "GOOSE_NO_HW=avx2\0", vsimd::CAP_AVX2, "avx2", mm) { ok = false; }
    }
    if ok && (hw_caps & vsimd::CAP_AVX512) != 0 {
        if !run_mid_isa_sweep(sb, r_sw.out[..], "GOOSE_NO_HW=avx512\0", vsimd::CAP_AVX512, "avx512", mm) { ok = false; }
    }
    if ok && (hw_caps & (CAP_AES | CAP_SHA)) != 0 {
        if !run_mid_isa_sweep(sb, r_sw.out[..], "GOOSE_NO_HW=aes,sha\0", CAP_AES | CAP_SHA, "crypto", mm) { ok = false; }
    }
    // `54A-HW-CRYPTO-GOOSE`: Disassemble `self_bin` once for ISA mnemonic audit + `simdutf#1232` C-leaf `.text` BLAKE3 pins!
    let is_x86 = (TARGET_ARCH == "x86_64");
    var disasm_txt: u8[>..] = [];
    var disasm_tool: u8[>..] = [];
    var isa_rep = IsaDisasmAudit {};
    var isa_mm: u8[>..] = [];
    var isa_ok = false;
    if disassemble_bin(sb, is_x86, disasm_txt, disasm_tool) {
        isa_ok = analyze_disasm_isa_and_pins(disasm_txt[..], hw_caps, is_x86, isa_rep, isa_mm);
        if isa_ok && has_exp_pins {
            isa_ok = verify_expected_pins(isa_rep, exp_u[..], exp_s[..], exp_a[..], isa_mm);
        }
    } else {
        isa_mm.append("disassembler_unavailable");
    }
    if !isa_ok {
        ok = false;
        if mm.len > 0 { mm.append("; "); }
        format(mm, "isa_disasm_audit:", isa_mm[..]);
    }
    // `53A-VERIF-SOUNDNESS`: Also run `dudect` CT + 4-Law PMU scaling in normal mode (not only --self-test)!
    var hw_pmu_ok = false;
    let ct_ok = leaf_ct_dudect_ok();
    let laws_ok = run_4law_self_audits(hw_pmu_ok);
    if !ct_ok { ok = false; if mm.len > 0 { mm.append("; "); } mm.append("dudect_ct_failed"); }
    if !laws_ok { ok = false; if mm.len > 0 { mm.append("; "); } mm.append("4law_pmu_or_savi_failed"); }

    var key_in: u8[>..] = [];
    format(key_in, "hw_leaves.v2|", TARGET_OS, "|", TARGET_ARCH, "|", hw_caps, "|",
           pin_slice(isa_rep.pin_valid_utf8), "|", pin_slice(isa_rep.pin_sha256), "|",
           pin_slice(isa_rep.pin_aes_gcm), "|");
    key_in.append(r_hw.out[..]);
    var rkey: u8[>..] = [];
    digest_hex(key_in[..], rkey);

    var payload: u8[>..] = [];
    format(payload, "{\"hw_caps\":", hw_caps, ",\"sw_caps\":", sw_caps,
           ",\"leaves\":", n_leaves, ",\"ct_ok\":", if ct_ok { "true" } else { "false" },
           ",\"laws_ok\":", if laws_ok { "true" } else { "false" },
           ",\"hw_pmu_ok\":", if hw_pmu_ok { "true" } else { "false" });
    append_isa_and_pins_json(payload, isa_ok, isa_rep, disasm_tool[..]);
    payload.append(",\"target_os\":");
    json::format_string(payload, TARGET_OS);
    payload.append(",\"target_arch\":");
    json::format_string(payload, TARGET_ARCH);
    payload.append(",\"detail\":");
    json::format_string(payload, mm[..]);
    payload.push('}');
    let manifest_hex: const u8[:] = if all_hashed && built_tmp { fast_key[..] } else { "" };
    let saved = cas::put_receipt(rkey[..], "verify_hw_leaves", ok, payload[..], cas_dir[..], manifest_hex);
    if ok && all_hashed && built_tmp && !has_exp_pins {
        let _ = cas::put_receipt(fast_key[..], "verify_hw_leaves", true, payload[..], cas_dir[..], manifest_hex);
    }

    var out: u8[>..] = [];
    if as_json {
        format(out, "{\"schema\":\"gfork.hw_leaves.v1\",\"ok\":", if ok { "true" } else { "false" },
               ",\"hw_caps\":", hw_caps, ",\"sw_caps\":", sw_caps,
               ",\"leaves\":", n_leaves, ",\"hw_pmu_ok\":", if hw_pmu_ok { "true" } else { "false" });
        append_isa_and_pins_json(out, isa_ok, isa_rep, disasm_tool[..]);
        out.append(",\"receipt_key\":");
        json::format_string(out, rkey[..]);
        format(out, ",\"receipt_cached\":", if saved { "true" } else { "false" },
               ",\"detail\":");
        json::format_string(out, mm[..]);
        out.append("}\n");
    } else {
        format(out, "verify_hw_leaves: ", if ok { "PASS" } else { "FAIL" },
               " (leaves=", n_leaves, " hw_caps=", hw_caps, " sw_caps=", sw_caps,
               " isa_ok=", isa_ok, " hw_pmu_ok=", hw_pmu_ok, " cas=", saved, " key=", rkey[..12],
               if mm.len > 0 { " detail=" } else { "" }, mm[..], ")\n");
    }
    write_stdout(out[..]);
    if !ok { exit(1); }
}
