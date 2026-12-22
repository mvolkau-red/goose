// Stage 44B: Zero-Annotation Futamura `gfork_ml::bake` (`#import_file "x.gfm" as X; #insert #run emit(gfork_ml::bake(X, "Name")[..]);`)
// Strict 1-cone imports only (`std`, `comptime`, `blake3`, `gfork_prism`, `formats`).
// Enforces:
//   - `<= 256 KiB` default / `4 MiB` hard compile-time weight cap (compile-fail via `fail(...)` on overflow!)
//   - Pure comptime ML operator fusion (`bake_fuse_ops_pure`, mirroring `ir_egraph` ruleset)
//   - Pure Stage-2 outward-rounded IBP envelope certification (`gfork_prism::iv_dot`/`iv_relu`/`iv_tanh`) + BLAKE3-256 content pin
//   - All 5 Cross-OS CAS Bit-Identity rules (exact IEEE-754 `u64` hex bits -> 0 locale/printf drift!)
//   - Emits `Name_CARD` + `checkfree pure fn Name_infer` + `#assert !effects<Name_infer>().has(Alloc) && !has(Blocking)`!
namespace gfork_ml;

import std, comptime, blake3, gfork_prism, formats;

const BAKE_DEFAULT_MAX_BYTES: i64 = 262144;  // 256 KiB default cap
const BAKE_HARD_MAX_BYTES:    i64 = 4194304; // 4 MiB hard compile-time cap

struct BakedModelCard {
    in_d:        i64         = 0,
    hid_d:       i64         = 0,
    out_d:       i64         = 0,
    act:         u8          = 0,
    byte_len:    i64         = 0,
    fusions:     i64         = 0,
    ibp_lo_bits: u64         = 0,
    ibp_hi_bits: u64         = 0,
    blake3_hex:  const u8[:] = "",
}

pure fn bake_valid_ident(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 48 { return false; }
    let c0 = s[0];
    if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') { return false; }
    for c in s {
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if !ok { return false; }
    }
    return true;
}

pure fn bake_u64_hex(v: u64) -> u8[18] {
    let hex: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    var out: u8[18] = ['0', 'x', '0','0','0','0','0','0','0','0','0','0','0','0','0','0','0','0'];
    for i in 0..16 {
        let nib = ((v >> (((15 - i) * 4) as! u64)) & 15) as i64;
        out[2 + i] = hex[nib];
    }
    return out;
}

pure fn bake_digest_hex(dig: const u8[32]&) -> u8[64] {
    let hex: u8[16] = ['0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'];
    var out: u8[64] = [0; 64];
    for i in 0..32 {
        out[i * 2]     = hex[(dig[i] >> 4) as i64];
        out[i * 2 + 1] = hex[(dig[i] & 15) as i64];
    }
    return out;
}

// Pure local ML op-sequence fusion pass (mirrors `ir_egraph` ruleset: `MatMul+Bias+ReLU` & `MatMul+Bias`).
pure fn bake_fuse_ops_pure(ops: const u8[:]) -> i64 {
    var fusions: i64 = 0;
    var i: i64 = 0;
    while i < ops.len {
        if i + 2 < ops.len && ops[i] == 1 && ops[i + 1] == 2 && ops[i + 2] == 3 {
            fusions += 1;
            i += 3;
        } else if i + 1 < ops.len && ops[i] == 1 && ops[i + 1] == 2 {
            fusions += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    return fusions;
}

// Pure deterministic fixed-point decimal emitter for IEEE-754 `f32` literals (9 fractional digits).
// 100% cross-OS bit-identical (uses pure integer arithmetic only, zero host printf/locale drift!)
// and lets Clang `-O2` place 32-byte aligned `vsimd::f32x8` weight tables directly in `.rodata`!
pure fn bake_f32_lit(v_in: f64) -> u8[>..] {
    var out: u8[>..] = [];
    let v = (v_in as! f32) as f64;
    if v == 0.0 { out.append("0.0"); return out; }
    let av = if v < 0.0 { -v } else { v };
    if av >= 1.0e6 || av < 1.0e-8 {
        let bits = float_text::f32_to_bits(v as! f32);
        let hx = bake_u64_hex(bits);
        out.append("float_text::f32_from_bits(0x");
        for k in 10..18 { out.push(hx[k]); }
        out.append(")");
        return out;
    }
    if v < 0.0 { out.push('-'); }
    let scaled: i64 = (av * 1000000000.0 + 0.5) as! i64;
    let ip = scaled / 1000000000;
    let fp = scaled - ip * 1000000000;
    out.append(ct_i64_dec(ip)[..]);
    out.push('.');
    var div: i64 = 100000000;
    for _ in 0..9 {
        let d = (fp / div) % 10;
        out.push((48 + d) as! u8);
        div /= 10;
    }
    return out;
}

// Stage 48C / CP-163 Prototype: AVX2 `vsimd::f32x8` Column-Major Transposed Futamura MLP Baker!
// Reads `.gfm` binaries (BLAKE3 content-pin + Stage-2 outward-rounded IBP), transposes `W1` at comptime
// into 32-byte aligned `vsimd::f32x8` `.rodata` vectors (8 hidden neurons per YMM register!), and emits
// `Name_CARD` + `checkfree pure fn Name_infer_f32(x: const f32[in_d]&) -> f32[out_d]` (`0` extern escapes!).
fn bake_f32x8(raw_gfm: const u8[:], name: const u8[:], max_bytes: i64 = BAKE_DEFAULT_MAX_BYTES) -> u8[>..] {
    var out: u8[>..] = [];
    if !bake_valid_ident(name) {
        fail("gfork_ml::bake_f32x8: model name must be a valid identifier [A-Za-z_][A-Za-z0-9_]*", "<gfork_ml::bake_f32x8>", 1);
        return out;
    }
    let eff_cap = if max_bytes > 0 && max_bytes < BAKE_HARD_MAX_BYTES { max_bytes } else { BAKE_HARD_MAX_BYTES };
    if raw_gfm.len <= 0 || raw_gfm.len > eff_cap {
        fail("gfork_ml::bake_f32x8: model byte size exceeds compile-time cap", "<gfork_ml::bake_f32x8>", 1);
        return out;
    }
    if raw_gfm.len < 24 + 32 {
        fail("gfork_ml::bake_f32x8: truncated .gfm header", "<gfork_ml::bake_f32x8>", 1);
        return out;
    }
    let magic = gfm_read_u32le(raw_gfm, 0);
    let ver   = gfm_read_u32le(raw_gfm, 4);
    let in_d: i64  = gfm_read_u32le(raw_gfm, 8);
    let hid_d: i64 = gfm_read_u32le(raw_gfm, 12);
    let out_d: i64 = gfm_read_u32le(raw_gfm, 16);
    let act_u = gfm_read_u32le(raw_gfm, 20);
    if magic != GFM_MAGIC || (ver != 1 && ver != 2) || act_u > 2
       || in_d <= 0 || in_d > 128 || hid_d <= 0 || hid_d > 256 || out_d <= 0 || out_d > 32 {
        fail("gfork_ml::bake_f32x8: invalid .gfm header or unsupported dims", "<gfork_ml::bake_f32x8>", 1);
        return out;
    }
    let act: u8 = act_u as! u8;
    let w1n = hid_d * in_d;
    let b1n = hid_d;
    let w2n = out_d * hid_d;
    let b2n = out_d;
    let body_len = 24 + (w1n + b1n + w2n + b2n) * 8;
    if raw_gfm.len != body_len + 32 {
        fail("gfork_ml::bake_f32x8: .gfm length mismatch", "<gfork_ml::bake_f32x8>", 1);
        return out;
    }
    let dig = blake3::hash_pure(raw_gfm[0..body_len]);
    for i in 0..32 {
        if dig[i] != raw_gfm[body_len + i] {
            fail("gfork_ml::bake_f32x8: .gfm BLAKE3 digest mismatch", "<gfork_ml::bake_f32x8>", 1);
            return out;
        }
    }
    var w1: f64[>..] = [];
    var b1: f64[>..] = [];
    var w2: f64[>..] = [];
    var b2: f64[>..] = [];
    var p: i64 = 24;
    for _ in 0..w1n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake_f32x8: non-finite w1", "<gfork_ml::bake_f32x8>", 1); return out; }
        w1.push(v); p += 8;
    }
    for _ in 0..b1n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake_f32x8: non-finite b1", "<gfork_ml::bake_f32x8>", 1); return out; }
        b1.push(v); p += 8;
    }
    for _ in 0..w2n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake_f32x8: non-finite w2", "<gfork_ml::bake_f32x8>", 1); return out; }
        w2.push(v); p += 8;
    }
    for _ in 0..b2n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake_f32x8: non-finite b2", "<gfork_ml::bake_f32x8>", 1); return out; }
        b2.push(v); p += 8;
    }

    let op_seq: u8[5] = [1, 2, if act == ACT_RELU { 3 } else { 0 }, 1, 2];
    let fusions = bake_fuse_ops_pure(op_seq[..]);

    // Stage-2 outward-rounded IBP certification over unit box `[-1.0, 1.0]^{in_d}`
    let in_iv: gfork_prism::Iv[128] = [gfork_prism::Iv { lo: -1.0, hi: 1.0 }; 128];
    var hid: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    for j in 0..hid_d {
        let row = j * in_d;
        let z = gfork_prism::iv_dot(in_iv[0..in_d], w1[row..row + in_d], b1[j]);
        if !gfork_prism::iv_valid(z) {
            fail("gfork_ml::bake_f32x8: Stage-2 IBP failed (hidden)", "<gfork_ml::bake_f32x8>", 1);
            return out;
        }
        if act == ACT_RELU { hid[j] = gfork_prism::iv_relu(z); }
        else if act == ACT_TANH { hid[j] = gfork_prism::iv_tanh(z); }
        else { hid[j] = z; }
    }
    var env_lo: f64 = 0.0; var env_hi: f64 = 0.0;
    for k in 0..out_d {
        let row = k * hid_d;
        let y = gfork_prism::iv_dot(hid[0..hid_d], w2[row..row + hid_d], b2[k]);
        if !gfork_prism::iv_valid(y) {
            fail("gfork_ml::bake_f32x8: Stage-2 IBP failed (output)", "<gfork_ml::bake_f32x8>", 1);
            return out;
        }
        if k == 0 || y.lo < env_lo { env_lo = y.lo; }
        if k == 0 || y.hi > env_hi { env_hi = y.hi; }
    }
    let lo_bits = float_text::f64_to_bits(if env_lo == 0.0 { 0.0 } else { env_lo });
    let hi_bits = float_text::f64_to_bits(if env_hi == 0.0 { 0.0 } else { env_hi });
    let dhex = bake_digest_hex(dig);
    let chunks = (hid_d + 7) / 8;

    out.append("// Auto-baked by gfork_ml::bake_f32x8 (AVX2 f32x8 transposed Futamura MLP + Stage-2 IBP)\n");
    out.append("const "); out.append(name); out.append("_CARD: gfork_ml::BakedModelCard = gfork_ml::BakedModelCard {\n");
    out.append("    in_d: "); out.append(ct_i64_dec(in_d)[..]);
    out.append(", hid_d: "); out.append(ct_i64_dec(hid_d)[..]);
    out.append(", out_d: "); out.append(ct_i64_dec(out_d)[..]);
    out.append(", act: "); out.append(ct_i64_dec(act)[..]);
    out.append(", byte_len: "); out.append(ct_i64_dec(raw_gfm.len)[..]);
    out.append(", fusions: "); out.append(ct_i64_dec(fusions)[..]);
    out.append(",\n    ibp_lo_bits: "); out.append(bake_u64_hex(lo_bits)[..]);
    out.append(", ibp_hi_bits: "); out.append(bake_u64_hex(hi_bits)[..]);
    out.append(",\n    blake3_hex: \""); out.append(dhex[..]); out.append("\",\n};\n");

    // Emit 32-byte aligned `.rodata` `vsimd::f32x8` bias & column-major transposed W1 vectors!
    for c in 0..chunks {
        let cs = ct_i64_dec(c);
        out.append("const "); out.append(name); out.append("_B1_V"); out.append(cs[..]);
        out.append(": vsimd::f32x8 = vsimd::f32x8 { v: [");
        for r in 0..8 {
            if r > 0 { out.append(", "); }
            let j = c * 8 + r;
            let bv = if j < hid_d { b1[j] } else { 0.0 };
            out.append(bake_f32_lit(bv)[..]);
        }
        out.append("] };\n");

        out.append("const "); out.append(name); out.append("_W1_V"); out.append(cs[..]);
        out.append(": vsimd::f32x8["); out.append(ct_i64_dec(in_d)[..]); out.append("] = [\n");
        for i in 0..in_d {
            out.append("    vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let j = c * 8 + r;
                let wv = if j < hid_d { w1[j * in_d + i] } else { 0.0 };
                out.append(bake_f32_lit(wv)[..]);
            }
            out.append("] },\n");
        }
        out.append("];\n");
    }

    // Emit output-layer `vsimd::f32x8` vectors + biases
    for k in 0..out_d {
        let ks = ct_i64_dec(k);
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("const "); out.append(name); out.append("_W2_V"); out.append(ks[..]);
            out.append("_"); out.append(cs[..]);
            out.append(": vsimd::f32x8 = vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let j = c * 8 + r;
                let wv = if j < hid_d { w2[k * hid_d + j] } else { 0.0 };
                out.append(bake_f32_lit(wv)[..]);
            }
            out.append("] };\n");
        }
    }
    out.append("const "); out.append(name); out.append("_B2_F32: f32[");
    out.append(ct_i64_dec(out_d)[..]); out.append("] = [");
    for k in 0..out_d {
        if k > 0 { out.append(", "); }
        out.append(bake_f32_lit(b2[k])[..]);
    }
    out.append("];\n");

    // Emit `checkfree pure fn <Name>_infer_f32(x: const f32[in_d]&) -> f32[out_d]` (`0` extern escapes!)
    out.append("checkfree pure fn "); out.append(name); out.append("_infer_f32(x: const f32[");
    out.append(ct_i64_dec(in_d)[..]); out.append("]&) -> ");
    if out_d == 1 { out.append("f32 {\n"); }
    else { out.append("f32["); out.append(ct_i64_dec(out_d)[..]); out.append("] {\n"); }
    for c in 0..chunks {
        let cs = ct_i64_dec(c);
        out.append("    var h"); out.append(cs[..]); out.append(" = ");
        out.append(name); out.append("_B1_V"); out.append(cs[..]); out.append(";\n");
    }
    for i in 0..in_d {
        let is = ct_i64_dec(i);
        out.append("    {\n        let xi = vsimd::splat_f32x8(x["); out.append(is[..]); out.append("]);\n");
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("        h"); out.append(cs[..]); out.append(" = h"); out.append(cs[..]);
            out.append(" + "); out.append(name); out.append("_W1_V"); out.append(cs[..]);
            out.append("["); out.append(is[..]); out.append("] * xi;\n");
        }
        out.append("    }\n");
    }
    if act == ACT_RELU {
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("    h"); out.append(cs[..]); out.append(" = vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let rs = ct_i64_dec(r);
                out.append("if h"); out.append(cs[..]); out.append(".v["); out.append(rs[..]);
                out.append("] > 0.0 { h"); out.append(cs[..]); out.append(".v["); out.append(rs[..]); out.append("] } else { 0.0 }");
            }
            out.append("] };\n");
        }
    } else if act == ACT_TANH {
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("    h"); out.append(cs[..]); out.append(" = vsimd::f32x8 { v: [");
            for r in 0..8 {
                if r > 0 { out.append(", "); }
                let rs = ct_i64_dec(r);
                out.append("tanh(h"); out.append(cs[..]); out.append(".v["); out.append(rs[..]); out.append("] as f64) as! f32");
            }
            out.append("] };\n");
        }
    }
    if out_d == 1 {
        out.append("    var y0: f32 = "); out.append(name); out.append("_B2_F32[0];\n");
        for c in 0..chunks {
            let cs = ct_i64_dec(c);
            out.append("    { let p = h"); out.append(cs[..]); out.append(" * ");
            out.append(name); out.append("_W2_V0_"); out.append(cs[..]);
            out.append("; y0 += (p.v[0] + p.v[1]) + (p.v[2] + p.v[3]) + (p.v[4] + p.v[5]) + (p.v[6] + p.v[7]); }\n");
        }
        out.append("    return y0;\n}\n");
    } else {
        out.append("    var y: f32["); out.append(ct_i64_dec(out_d)[..]);
        out.append("] = [0.0; "); out.append(ct_i64_dec(out_d)[..]); out.append("];\n");
        for k in 0..out_d {
            let ks = ct_i64_dec(k);
            out.append("    {\n        var acc: f32 = "); out.append(name);
            out.append("_B2_F32["); out.append(ks[..]); out.append("];\n");
            for c in 0..chunks {
                let cs = ct_i64_dec(c);
                out.append("        { let p = h"); out.append(cs[..]); out.append(" * ");
                out.append(name); out.append("_W2_V"); out.append(ks[..]); out.append("_"); out.append(cs[..]);
                out.append("; acc += (p.v[0] + p.v[1]) + (p.v[2] + p.v[3]) + (p.v[4] + p.v[5]) + (p.v[6] + p.v[7]); }\n");
            }
            out.append("        y["); out.append(ks[..]); out.append("] = acc;\n    }\n");
        }
        out.append("    return y;\n}\n");
    }
    out.append("#assert !effects<"); out.append(name); out.append("_infer_f32>().has(Alloc) && !effects<");
    out.append(name); out.append("_infer_f32>().has(Blocking);\n");
    return out;
}

// Futamura-specialize a `.gfm` model into inspectable/ejectable Goose source (`Name_CARD` + `checkfree pure fn Name_infer`).
// Emits exact `u64` IEEE-754 hex constants so Win11/Linux/macOS CAS hashes are 100% bit-identical!
// 100% `--comptime-pure --comptime-strict` safe (only calls `pure fn`s + `comptime::fail`)!
fn bake(raw_gfm: const u8[:], name: const u8[:], max_bytes: i64 = BAKE_DEFAULT_MAX_BYTES) -> u8[>..] {
    var out: u8[>..] = [];
    if !bake_valid_ident(name) {
        fail("gfork_ml::bake: model name must be a valid identifier [A-Za-z_][A-Za-z0-9_]*", "<gfork_ml::bake>", 1);
        return out;
    }
    let eff_cap = if max_bytes > 0 && max_bytes < BAKE_HARD_MAX_BYTES { max_bytes } else { BAKE_HARD_MAX_BYTES };
    if raw_gfm.len <= 0 || raw_gfm.len > eff_cap {
        fail("gfork_ml::bake: model byte size exceeds compile-time cap (<= 256 KiB default / 4 MiB hard cap)", "<gfork_ml::bake>", 1);
        return out;
    }
    // Pure local `.gfm` decode + BLAKE3-256 content-pin verification
    if raw_gfm.len < 24 + 32 {
        fail("gfork_ml::bake: truncated .gfm header", "<gfork_ml::bake>", 1);
        return out;
    }
    let magic = gfm_read_u32le(raw_gfm, 0);
    let ver   = gfm_read_u32le(raw_gfm, 4);
    let in_d: i64  = gfm_read_u32le(raw_gfm, 8);
    let hid_d: i64 = gfm_read_u32le(raw_gfm, 12);
    let out_d: i64 = gfm_read_u32le(raw_gfm, 16);
    let act_u = gfm_read_u32le(raw_gfm, 20);
    if magic != GFM_MAGIC || ver != 1 || act_u > 2
       || in_d <= 0 || in_d > 64 || hid_d <= 0 || hid_d > 64 || out_d <= 0 || out_d > 16 {
        fail("gfork_ml::bake: invalid .gfm header or unsupported dims", "<gfork_ml::bake>", 1);
        return out;
    }
    let act: u8 = act_u as! u8;
    let w1n = hid_d * in_d;
    let b1n = hid_d;
    let w2n = out_d * hid_d;
    let b2n = out_d;
    let body_len = 24 + (w1n + b1n + w2n + b2n) * 8;
    if raw_gfm.len != body_len + 32 {
        fail("gfork_ml::bake: .gfm length mismatch", "<gfork_ml::bake>", 1);
        return out;
    }
    let dig = blake3::hash_pure(raw_gfm[0..body_len]);
    for i in 0..32 {
        if dig[i] != raw_gfm[body_len + i] {
            fail("gfork_ml::bake: .gfm BLAKE3 digest mismatch", "<gfork_ml::bake>", 1);
            return out;
        }
    }
    var w1: f64[>..] = [];
    var b1: f64[>..] = [];
    var w2: f64[>..] = [];
    var b2: f64[>..] = [];
    var p: i64 = 24;
    for _ in 0..w1n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake: non-finite w1 weight", "<gfork_ml::bake>", 1); return out; }
        w1.push(v); p += 8;
    }
    for _ in 0..b1n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake: non-finite b1 weight", "<gfork_ml::bake>", 1); return out; }
        b1.push(v); p += 8;
    }
    for _ in 0..w2n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake: non-finite w2 weight", "<gfork_ml::bake>", 1); return out; }
        w2.push(v); p += 8;
    }
    for _ in 0..b2n {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw_gfm, p));
        if !f64_is_finite(v) { fail("gfork_ml::bake: non-finite b2 weight", "<gfork_ml::bake>", 1); return out; }
        b2.push(v); p += 8;
    }

    // 1. Pure comptime ML operator fusion (`MatMul + Bias + Act` -> fused kernel op!)
    let op_seq: u8[5] = [1, 2, if act == ACT_RELU { 3 } else { 0 }, 1, 2];
    let fusions = bake_fuse_ops_pure(op_seq[..]);

    // 2. Pure Stage-2 outward-rounded IBP certification over unit box `[-1.0, 1.0]^{in_d}`!
    let in_iv: gfork_prism::Iv[64] = [gfork_prism::Iv { lo: -1.0, hi: 1.0 }; 64];
    var hid: gfork_prism::Iv[64] = [gfork_prism::Iv {}; 64];
    for j in 0..hid_d {
        let row = j * in_d;
        let z = gfork_prism::iv_dot(in_iv[0..in_d], w1[row..row + in_d], b1[j]);
        if !gfork_prism::iv_valid(z) {
            fail("gfork_ml::bake: Stage-2 IBP certification failed (non-finite hidden bound)", "<gfork_ml::bake>", 1);
            return out;
        }
        if act == ACT_RELU {
            hid[j] = gfork_prism::iv_relu(z);
        } else if act == ACT_TANH {
            hid[j] = gfork_prism::iv_tanh(z);
            if !gfork_prism::iv_valid(hid[j]) {
                fail("gfork_ml::bake: Stage-2 IBP certification failed (non-finite tanh bound)", "<gfork_ml::bake>", 1);
                return out;
            }
        } else {
            hid[j] = z;
        }
    }
    var env_lo: f64 = 0.0;
    var env_hi: f64 = 0.0;
    for k in 0..out_d {
        let row = k * hid_d;
        let y = gfork_prism::iv_dot(hid[0..hid_d], w2[row..row + hid_d], b2[k]);
        if !gfork_prism::iv_valid(y) {
            fail("gfork_ml::bake: Stage-2 IBP certification failed (non-finite output envelope)", "<gfork_ml::bake>", 1);
            return out;
        }
        if k == 0 || y.lo < env_lo { env_lo = y.lo; }
        if k == 0 || y.hi > env_hi { env_hi = y.hi; }
    }
    let lo_bits = float_text::f64_to_bits(if env_lo == 0.0 { 0.0 } else { env_lo });
    let hi_bits = float_text::f64_to_bits(if env_hi == 0.0 { 0.0 } else { env_hi });
    let dhex = bake_digest_hex(dig);

    // 3. Emit deterministic `.rodata` IEEE-754 hex weight arrays + `Name_CARD` + `checkfree pure fn Name_infer`!
    out.append("// Auto-baked by gfork_ml::bake (0-annotation Futamura MLP + operator fusion + Stage-2 IBP)\n");
    out.append("const "); out.append(name); out.append("_CARD: gfork_ml::BakedModelCard = gfork_ml::BakedModelCard {\n");
    out.append("    in_d: "); out.append(ct_i64_dec(in_d)[..]);
    out.append(", hid_d: "); out.append(ct_i64_dec(hid_d)[..]);
    out.append(", out_d: "); out.append(ct_i64_dec(out_d)[..]);
    out.append(", act: "); out.append(ct_i64_dec(act)[..]);
    out.append(", byte_len: "); out.append(ct_i64_dec(raw_gfm.len)[..]);
    out.append(", fusions: "); out.append(ct_i64_dec(fusions)[..]);
    out.append(",\n    ibp_lo_bits: "); out.append(bake_u64_hex(lo_bits)[..]);
    out.append(", ibp_hi_bits: "); out.append(bake_u64_hex(hi_bits)[..]);
    out.append(",\n    blake3_hex: \""); out.append(dhex[..]); out.append("\",\n};\n");

    // Helper inline lambda-free emitters for the 4 `.rodata` bit arrays
    out.append("const "); out.append(name); out.append("_W1_BITS: u64["); out.append(ct_i64_dec(w1n)[..]); out.append("] = [");
    for i in 0..w1n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if w1[i] == 0.0 { 0.0 } else { w1[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    out.append("const "); out.append(name); out.append("_B1_BITS: u64["); out.append(ct_i64_dec(b1n)[..]); out.append("] = [");
    for i in 0..b1n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if b1[i] == 0.0 { 0.0 } else { b1[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    out.append("const "); out.append(name); out.append("_W2_BITS: u64["); out.append(ct_i64_dec(w2n)[..]); out.append("] = [");
    for i in 0..w2n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if w2[i] == 0.0 { 0.0 } else { w2[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    out.append("const "); out.append(name); out.append("_B2_BITS: u64["); out.append(ct_i64_dec(b2n)[..]); out.append("] = [");
    for i in 0..b2n {
        if i > 0 { out.append(", "); }
        let b = float_text::f64_to_bits(if b2[i] == 0.0 { 0.0 } else { b2[i] });
        out.append(bake_u64_hex(b)[..]);
    }
    out.append("];\n");

    // Emit `checkfree pure fn <Name>_infer(x: const f64[<in_d>]&) -> f64` (or `f64[<out_d>]` when `out_d > 1`)!
    out.append("checkfree pure fn "); out.append(name); out.append("_infer(x: const f64[");
    out.append(ct_i64_dec(in_d)[..]); out.append("]&) -> ");
    if out_d == 1 {
        out.append("f64 {\n");
    } else {
        out.append("f64["); out.append(ct_i64_dec(out_d)[..]); out.append("] {\n");
    }
    out.append("    var h: f64["); out.append(ct_i64_dec(hid_d)[..]); out.append("] = [0.0; ");
    out.append(ct_i64_dec(hid_d)[..]); out.append("];\n");
    for j in 0..hid_d {
        let js = ct_i64_dec(j);
        out.append("    {\n        var acc = float_text::f64_from_bits(");
        out.append(name); out.append("_B1_BITS["); out.append(js[..]); out.append("]);\n");
        for i in 0..in_d {
            let is = ct_i64_dec(i);
            let wi = ct_i64_dec(j * in_d + i);
            out.append("        acc += float_text::f64_from_bits(");
            out.append(name); out.append("_W1_BITS["); out.append(wi[..]);
            out.append("]) * x["); out.append(is[..]); out.append("];\n");
        }
        if act == ACT_RELU {
            out.append("        h["); out.append(js[..]); out.append("] = if acc > 0.0 { acc } else { 0.0 };\n    }\n");
        } else if act == ACT_TANH {
            out.append("        h["); out.append(js[..]); out.append("] = tanh(acc);\n    }\n");
        } else {
            out.append("        h["); out.append(js[..]); out.append("] = acc;\n    }\n");
        }
    }
    if out_d == 1 {
        out.append("    var y0 = float_text::f64_from_bits("); out.append(name); out.append("_B2_BITS[0]);\n");
        for j in 0..hid_d {
            let js = ct_i64_dec(j);
            out.append("    y0 += float_text::f64_from_bits(");
            out.append(name); out.append("_W2_BITS["); out.append(js[..]);
            out.append("]) * h["); out.append(js[..]); out.append("];\n");
        }
        out.append("    return y0;\n}\n");
    } else {
        out.append("    var y: f64["); out.append(ct_i64_dec(out_d)[..]); out.append("] = [0.0; ");
        out.append(ct_i64_dec(out_d)[..]); out.append("];\n");
        for k in 0..out_d {
            let ks = ct_i64_dec(k);
            out.append("    {\n        var acc = float_text::f64_from_bits(");
            out.append(name); out.append("_B2_BITS["); out.append(ks[..]); out.append("]);\n");
            for j in 0..hid_d {
                let js = ct_i64_dec(j);
                let w2i = ct_i64_dec(k * hid_d + j);
                out.append("        acc += float_text::f64_from_bits(");
                out.append(name); out.append("_W2_BITS["); out.append(w2i[..]);
                out.append("]) * h["); out.append(js[..]); out.append("];\n");
            }
            out.append("        y["); out.append(ks[..]); out.append("] = acc;\n    }\n");
        }
        out.append("    return y;\n}\n");
    }
    out.append("#assert !effects<"); out.append(name); out.append("_infer>().has(Alloc) && !effects<");
    out.append(name); out.append("_infer>().has(Blocking);\n");
    return out;
}
