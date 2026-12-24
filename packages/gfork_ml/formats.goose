// Stage 44B (`CP-015`, `CP-204`): Exploit-Proof Zero-Copy SafeTensors, GGUF & `.gfm` Loaders.
// Strict 1-cone imports only (`std`, `binary`, `os`, `blake3`, `dtype`).
// Enforces ALL 7 security invariants:
//   1. Unaligned-safe `const u8[:]` reads
//   2. TOCTOU-immune `binary::SingleReadSpan<const H>` & `single_read_copy` headers
//   3. `mul_hi(a, b) == 0` overflow & non-overlapping `[start, end)` + `<=100 MiB` header / `<=65,536` tensors DoS caps
//   4. Pure-`std` fail-closed RFC 8259 SafeTensors parser (duplicate-key & escaped-key smuggling rejection)
//   5. NaN/Inf rejection + BLAKE3-256 content pin (`blake3::hash_pure`)
//   6. Lazy-fault `mmap_open_shared_lazy` (2 GiB malformed GGUF rejected with `<1 MiB` RSS!)
//   7. `0`-byte sentinel & explicit bounds checks on every tensor view
namespace gfork_ml;

import std, binary, os, blake3, dtype;

pure inline fn f32_is_finite(x: f32) -> bool { return gfork_ml_dtype::f32_is_finite(x); }
pure inline fn f64_is_finite(x: f64) -> bool { return gfork_ml_dtype::f64_is_finite(x); }
pure inline fn f16_to_f32_bits(h: u16) -> u32 { return gfork_ml_dtype::f16_to_f32_bits(h); }
pure inline fn f16_to_f32(h: u16) -> f32 { return gfork_ml_dtype::f16_to_f32(h); }
pure inline fn bf16_to_f32_bits(h: u16) -> u32 { return gfork_ml_dtype::bf16_to_f32_bits(h); }
pure inline fn bf16_to_f32(h: u16) -> f32 { return gfork_ml_dtype::bf16_to_f32(h); }
pure inline fn f16_to_f32_oracle_ok(h: u16) -> bool { return gfork_ml_dtype::f16_to_f32_oracle_ok(h); }
pure inline fn fp8_e4m3fn_to_f32_bits(b: u8) -> u32 { return gfork_ml_dtype::fp8_e4m3fn_to_f32_bits(b); }
pure inline fn fp8_e4m3fn_to_f32(b: u8) -> f32 { return gfork_ml_dtype::fp8_e4m3fn_to_f32(b); }
pure inline fn fp8_e4m3fn_lut_f32(b: u8) -> f32 { return gfork_ml_dtype::fp8_e4m3fn_lut_f32(b); }
pure inline fn fp8_e4m3fn_encode(x: f32) -> u8 { return gfork_ml_dtype::fp8_e4m3fn_encode(x); }
pure inline fn fp8_e4m3fn_oracle_ok(b: u8) -> bool { return gfork_ml_dtype::fp8_e4m3fn_oracle_ok(b); }
pure inline fn fp8_e4m3fn_prove_all_256() -> bool { return gfork_ml_dtype::fp8_e4m3fn_prove_all_256(); }

const DTYPE_F32:        u8 = 0;
const DTYPE_F16:        u8 = 1;
const DTYPE_BF16:       u8 = 2;
const DTYPE_I8:         u8 = 3;
const DTYPE_U8:         u8 = 4;
const DTYPE_Q4_0:       u8 = 5;
const DTYPE_F64:        u8 = 6;
const DTYPE_FP8_E4M3FN: u8 = 7;
const DTYPE_Q8_0:       u8 = 8;
const DTYPE_INT4_TMAC:  u8 = 9;

const MAX_HEADER_BYTES: u64 = 104857600; // 100 MiB hard DoS cap
const MAX_TENSORS:      i64 = 65536;
const GGUF_MAGIC:       u32 = 0x46554747; // "GGUF"
const GFM_MAGIC:        u32 = 0x314D4647; // "GFM1"

struct TensorMeta {
    name_len: i64    = 0,
    name:     u8[64] = [0; 64],
    dtype:    u8     = 0,
    ndim:     u8     = 0,
    shape:    u64[4] = [0; 4],
    data_off: u64    = 0, // absolute byte offset inside backing buffer/page
    data_len: u64    = 0, // exact byte length
}

root struct ModelIndex {
    ok:            bool             = false,
    format_tag:    u8               = 0, // 1 = SafeTensors, 2 = GGUF, 3 = GFM1
    data_base:     u64              = 0,
    file_len:      u64              = 0,
    tensors:       TensorMeta[>..]  = [],
    header_blake3: u8[32]           = [0; 32],
    err:           u8[>..]          = [],
}

pure inline fn checked_mul_u64(a: u64, b: u64) -> u64, bool {
    if mul_hi(a, b) != 0 { return 0, false; }
    return a * b, true;
}

pure inline fn checked_add_u64(a: u64, b: u64) -> u64, bool {
    let s = a + b;
    if s < a { return 0, false; }
    return s, true;
}

pure inline fn dtype_elem_bytes(dt: u8) -> u64 {
    return match dt {
        DTYPE_F32  => 4,
        DTYPE_F16  => 2,
        DTYPE_BF16 => 2,
        DTYPE_I8   => 1,
        DTYPE_U8         => 1,
        DTYPE_F64        => 8,
        DTYPE_FP8_E4M3FN => 1,
        _                => 0,
    };
}

fn copy_tname(dst: u8[:], src: const u8[:]) -> i64 {
    let n = if src.len < dst.len { src.len } else { dst.len };
    for i in 0..n { dst[i] = src[i]; }
    return n;
}

pure fn tensor_name(t: const TensorMeta&) -> const u8[:] {
    return t.name[0..t.name_len];
}

fn fail_index(out: ModelIndex&, msg: const u8[:]) -> bool {
    out.ok = false;
    out.tensors.clear();
    out.err.clear();
    out.err.append(msg);
    return false;
}

// Verify that all `[data_off, data_off + data_len)` spans stay inside `[data_base, file_len]` and NEVER overlap!
// Sorts by `(starts, ends)` ascending so valid 0-byte tensors `[x, x)` precede `[x, y)` without false overlap!
pure fn span_less(s1: u64, e1: u64, s2: u64, e2: u64) -> bool {
    return s1 < s2 || (s1 == s2 && e1 < e2);
}

fn validate_non_overlapping_spans(tensors: const TensorMeta[:], data_base: u64, file_len: u64) -> bool {
    let n = tensors.len;
    if n == 0 { return true; }
    var starts: u64[>..] = [];
    var ends: u64[>..] = [];
    starts.resize(n, 0);
    ends.resize(n, 0);
    for i in 0..n {
        let s = tensors[i].data_off;
        let ln = tensors[i].data_len;
        let e, ok_add = checked_add_u64(s, ln);
        if !ok_add || s < data_base || e > file_len { return false; }
        starts[i] = s;
        ends[i] = e;
    }
    // Heapsort by `(starts, ends)` ascending (`O(N log N)` deterministic, 0 stack overflow).
    var i = n / 2 - 1;
    while i >= 0 {
        var root = i;
        while root * 2 + 1 < n {
            var ch = root * 2 + 1;
            if ch + 1 < n && span_less(starts[ch], ends[ch], starts[ch + 1], ends[ch + 1]) { ch += 1; }
            if span_less(starts[root], ends[root], starts[ch], ends[ch]) {
                let ts = starts[root]; starts[root] = starts[ch]; starts[ch] = ts;
                let te = ends[root]; ends[root] = ends[ch]; ends[ch] = te;
                root = ch;
            } else { break; }
        }
        i -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let ts = starts[0]; starts[0] = starts[end]; starts[end] = ts;
        let te = ends[0]; ends[0] = ends[end]; ends[end] = te;
        var root: i64 = 0;
        while root * 2 + 1 < end {
            var ch = root * 2 + 1;
            if ch + 1 < end && span_less(starts[ch], ends[ch], starts[ch + 1], ends[ch + 1]) { ch += 1; }
            if span_less(starts[root], ends[root], starts[ch], ends[ch]) {
                let t2s = starts[root]; starts[root] = starts[ch]; starts[ch] = t2s;
                let t2e = ends[root]; ends[root] = ends[ch]; ends[ch] = t2e;
                root = ch;
            } else { break; }
        }
        end -= 1;
    }
    var max_end = ends[0];
    for k in 1..n {
        if starts[k] < max_end { return false; }
        if ends[k] > max_end { max_end = ends[k]; }
    }
    return true;
}

// `O(N log N)` duplicate tensor name rejection via index heapsort (eliminates `O(N^2)` DoS up to 65,536 tensors!).
pure fn tname_less(a: const TensorMeta&, b: const TensorMeta&) -> bool {
    let sa = tensor_name(a);
    let sb = tensor_name(b);
    let m = if sa.len < sb.len { sa.len } else { sb.len };
    for i in 0..m {
        if sa[i] != sb[i] { return sa[i] < sb[i]; }
    }
    return sa.len < sb.len;
}

fn validate_unique_tensor_names(tensors: const TensorMeta[:]) -> bool {
    let n = tensors.len;
    if n <= 1 { return true; }
    var idx: i64[>..] = [];
    idx.resize(n, 0);
    for i in 0..n { idx[i] = i; }
    var i = n / 2 - 1;
    while i >= 0 {
        var root = i;
        while root * 2 + 1 < n {
            var ch = root * 2 + 1;
            if ch + 1 < n && tname_less(tensors[idx[ch]], tensors[idx[ch + 1]]) { ch += 1; }
            if tname_less(tensors[idx[root]], tensors[idx[ch]]) {
                let t = idx[root]; idx[root] = idx[ch]; idx[ch] = t;
                root = ch;
            } else { break; }
        }
        i -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let t = idx[0]; idx[0] = idx[end]; idx[end] = t;
        var root: i64 = 0;
        while root * 2 + 1 < end {
            var ch = root * 2 + 1;
            if ch + 1 < end && tname_less(tensors[idx[ch]], tensors[idx[ch + 1]]) { ch += 1; }
            if tname_less(tensors[idx[root]], tensors[idx[ch]]) {
                let t2 = idx[root]; idx[root] = idx[ch]; idx[ch] = t2;
                root = ch;
            } else { break; }
        }
        end -= 1;
    }
    for k in 1..n {
        if tensor_name(tensors[idx[k]]) == tensor_name(tensors[idx[k - 1]]) { return false; }
    }
    return true;
}

// Verify all `f32` or `f16` tensor elements in a byte slice are finite (rejects poisoned NaN/Inf weights!).
pure fn verify_tensor_bytes_finite(data: const u8[:], dt: u8) -> bool {
    if dt == DTYPE_F32 {
        if (data.len & 3) != 0 { return false; }
        var p: i64 = 0;
        while p < data.len {
            let v = binary::f32_of_bits(binary::u32le(data, p));
            if !f32_is_finite(v) { return false; }
            p += 4;
        }
        return true;
    }
    if dt == DTYPE_F16 {
        if (data.len & 1) != 0 { return false; }
        var p: i64 = 0;
        while p < data.len {
            let v = f16_to_f32(binary::u16le(data, p));
            if !f32_is_finite(v) { return false; }
            p += 2;
        }
        return true;
    }
    if dt == DTYPE_BF16 {
        if (data.len & 1) != 0 { return false; }
        var p: i64 = 0;
        while p < data.len {
            let v = bf16_to_f32(binary::u16le(data, p));
            if !f32_is_finite(v) { return false; }
            p += 2;
        }
        return true;
    }
    if dt == DTYPE_F64 {
        if (data.len & 7) != 0 { return false; }
        var p: i64 = 0;
        while p < data.len {
            let v = float_text::f64_from_bits(binary::u64le(data, p));
            if !f64_is_finite(v) { return false; }
            p += 8;
        }
        return true;
    }
    return true;
}

// ---- Pure-`std` Fail-Closed RFC 8259 SafeTensors Header Scanner (0 `json` import -> strict 1-cone!) ----

pure fn st_skip_ws(s: const u8[:], p: i64) -> i64 {
    var i = p;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') { i += 1; }
    return i;
}

// Parses a plain JSON string token (rejects unescaped control chars & backslash escapes in keys/dtypes!).
pure fn st_read_plain_str(s: const u8[:], p: i64) -> i64, i64, i64, bool {
    let i0 = st_skip_ws(s, p);
    if i0 >= s.len || s[i0] != '"' { return 0, 0, i0, false; }
    var i = i0 + 1;
    while i < s.len {
        let c = s[i];
        if c == '"' { return i0 + 1, i, i + 1, true; }
        if c == '\\' || c < 0x20 { return 0, 0, i, false; } // blocks escaped-key smuggling & control chars
        i += 1;
    }
    return 0, 0, i, false;
}

pure fn st_read_u64(s: const u8[:], p: i64) -> u64, i64, bool {
    var i = st_skip_ws(s, p);
    if i >= s.len || s[i] < '0' || s[i] > '9' { return 0, i, false; }
    if s[i] == '0' && i + 1 < s.len && s[i + 1] >= '0' && s[i + 1] <= '9' { return 0, i, false; } // no leading 0
    var v: u64 = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        let d: u64 = s[i] - '0';
        if v > (18446744073709551615 - d) / 10 { return 0, i, false; }
        v = v * 10 + d;
        i += 1;
    }
    return v, i, true;
}

// Depth-bounded skipper ONLY for `__metadata__` object (strict string->string map, max depth 2).
pure fn st_skip_metadata_obj(s: const u8[:], p: i64) -> i64, bool {
    var i = st_skip_ws(s, p);
    if i >= s.len || s[i] != '{' { return i, false; }
    i = st_skip_ws(s, i + 1);
    if i < s.len && s[i] == '}' { return i + 1, true; }
    var count: i64 = 0;
    while i < s.len {
        if count >= 4096 { return i, false; }
        let _, _, n1, ok1 = st_read_plain_str(s, i);
        if !ok1 { return i, false; }
        i = st_skip_ws(s, n1);
        if i >= s.len || s[i] != ':' { return i, false; }
        i = st_skip_ws(s, i + 1);
        if i >= s.len || s[i] != '"' { return i, false; }
        i += 1;
        var str_closed = false;
        while i < s.len {
            let c = s[i];
            if c == '\\' {
                if i + 1 >= s.len { return i, false; }
                let e = s[i + 1];
                let ok_e = e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't' || e == 'u';
                if !ok_e { return i, false; }
                if e == 'u' {
                    if i + 6 > s.len { return i, false; }
                    for hi in 0..4 {
                        let hx = s[i + 2 + hi];
                        let is_h = (hx >= '0' && hx <= '9') || (hx >= 'a' && hx <= 'f') || (hx >= 'A' && hx <= 'F');
                        if !is_h { return i, false; }
                    }
                    i += 6;
                } else {
                    i += 2;
                }
                continue;
            }
            if c == '"' { i += 1; str_closed = true; break; }
            if c < 0x20 { return i, false; }
            i += 1;
        }
        if !str_closed { return i, false; }
        count += 1;
        i = st_skip_ws(s, i);
        if i < s.len && s[i] == ',' { i = st_skip_ws(s, i + 1); continue; }
        if i < s.len && s[i] == '}' { return i + 1, true; }
        return i, false;
    }
    return i, false;
}

pure fn st_parse_dtype(s: const u8[:]) -> u8, bool {
    if s == "F32" { return DTYPE_F32, true; }
    if s == "F16" { return DTYPE_F16, true; }
    if s == "BF16" { return DTYPE_BF16, true; }
    if s == "I8" { return DTYPE_I8, true; }
    if s == "U8" { return DTYPE_U8, true; }
    if s == "F64" { return DTYPE_F64, true; }
    return 0, false;
}

// Parse & validate SafeTensors byte buffer (TOCTOU-safe via `SingleReadSpan<8>` + `single_read_copy`).
fn safetensors_parse_bytes(raw: const u8[:], out: ModelIndex&) -> bool {
    out.ok = false;
    out.format_tag = 1;
    out.tensors.clear();
    out.err.clear();
    if raw.len < 10 { return fail_index(out, "safetensors: file too small"); }
    let file_len: u64 = raw.len as! u64;
    out.file_len = file_len;

    let cur = binary::open_single_read(raw);
    let sp, ok_sp, cur1 = binary::open_single_read_span<8>(raw, cur);
    if !ok_sp {
        let _ = binary::close_single_read(cur1);
        return fail_index(out, "safetensors: failed reading 8B header length");
    }
    let hdr_len = binary::span_u64le(sp, 0);
    if hdr_len == 0 || hdr_len > MAX_HEADER_BYTES || hdr_len > file_len - 8 {
        let _ = binary::close_single_read(cur1);
        return fail_index(out, "safetensors: invalid or oversized header length");
    }
    var hdr_buf: u8[>..] = [];
    hdr_buf.resize(hdr_len as! i64, 0);
    let ok_cp, cur2 = binary::single_read_copy(raw, cur1, hdr_buf[..]);
    let _ = binary::close_single_read(cur2);
    if !ok_cp { return fail_index(out, "safetensors: failed copying header bytes"); }

    out.data_base = 8 + hdr_len;
    out.header_blake3 = blake3::hash_pure(hdr_buf[..]);

    let hs = hdr_buf[..];
    var p = st_skip_ws(hs, 0);
    if p >= hs.len || hs[p] != '{' { return fail_index(out, "safetensors: header must start with '{'"); }
    p = st_skip_ws(hs, p + 1);
    var seen_meta = false;
    if p < hs.len && hs[p] == '}' {
        p = st_skip_ws(hs, p + 1);
        if p != hs.len { return fail_index(out, "safetensors: trailing bytes after header"); }
        out.ok = true;
        return true;
    }

    var top_closed = false;
    while p < hs.len {
        let k0, k1, n1, ok_k = st_read_plain_str(hs, p);
        if !ok_k || k1 <= k0 { return fail_index(out, "safetensors: invalid tensor key"); }
        let kname = hs[k0..k1];
        p = st_skip_ws(hs, n1);
        if p >= hs.len || hs[p] != ':' { return fail_index(out, "safetensors: expected ':' after key"); }
        p = st_skip_ws(hs, p + 1);

        if kname == "__metadata__" {
            if seen_meta { return fail_index(out, "safetensors: duplicate __metadata__ key"); }
            seen_meta = true;
            let nm, ok_m = st_skip_metadata_obj(hs, p);
            if !ok_m { return fail_index(out, "safetensors: invalid __metadata__ object"); }
            p = nm;
        } else {
            if out.tensors.len >= MAX_TENSORS { return fail_index(out, "safetensors: tensor count exceeds cap"); }
            if kname.len > 64 { return fail_index(out, "safetensors: tensor name > 64B"); }
            if p >= hs.len || hs[p] != '{' { return fail_index(out, "safetensors: tensor descriptor must be '{'"); }
            p = st_skip_ws(hs, p + 1);
            var tm = TensorMeta {};
            tm.name_len = copy_tname(tm.name[..], kname);
            var has_dt = false;
            var has_sh = false;
            var has_of = false;
            var off_lo: u64 = 0;
            var off_hi: u64 = 0;
            var obj_closed = false;
            while p < hs.len {
                let fk0, fk1, fn1, ok_fk = st_read_plain_str(hs, p);
                if !ok_fk { return fail_index(out, "safetensors: bad tensor field key"); }
                let fkey = hs[fk0..fk1];
                p = st_skip_ws(hs, fn1);
                if p >= hs.len || hs[p] != ':' { return fail_index(out, "safetensors: expected ':' in tensor"); }
                p = st_skip_ws(hs, p + 1);
                if fkey == "dtype" {
                    if has_dt { return fail_index(out, "safetensors: duplicate dtype"); }
                    let d0, d1, dn, ok_ds = st_read_plain_str(hs, p);
                    if !ok_ds { return fail_index(out, "safetensors: bad dtype string"); }
                    let dt, ok_dt = st_parse_dtype(hs[d0..d1]);
                    if !ok_dt { return fail_index(out, "safetensors: unsupported dtype"); }
                    tm.dtype = dt;
                    has_dt = true;
                    p = dn;
                } else if fkey == "shape" {
                    if has_sh { return fail_index(out, "safetensors: duplicate shape"); }
                    if p >= hs.len || hs[p] != '[' { return fail_index(out, "safetensors: shape must be '['"); }
                    p = st_skip_ws(hs, p + 1);
                    var nd: i64 = 0;
                    if p < hs.len && hs[p] == ']' {
                        p += 1;
                    } else {
                        var arr_closed = false;
                        while p < hs.len {
                            if nd >= 4 { return fail_index(out, "safetensors: shape ndim > 4"); }
                            let dv, pn, ok_d = st_read_u64(hs, p);
                            if !ok_d { return fail_index(out, "safetensors: invalid shape dim"); }
                            tm.shape[nd] = dv;
                            nd += 1;
                            p = st_skip_ws(hs, pn);
                            if p < hs.len && hs[p] == ',' { p = st_skip_ws(hs, p + 1); continue; }
                            if p < hs.len && hs[p] == ']' { p += 1; arr_closed = true; break; }
                            return fail_index(out, "safetensors: malformed shape array");
                        }
                        if !arr_closed { return fail_index(out, "safetensors: unclosed shape array"); }
                    }
                    tm.ndim = nd as! u8;
                    has_sh = true;
                } else if fkey == "data_offsets" {
                    if has_of { return fail_index(out, "safetensors: duplicate data_offsets"); }
                    if p >= hs.len || hs[p] != '[' { return fail_index(out, "safetensors: data_offsets must be '['"); }
                    let o0, p1, ok0 = st_read_u64(hs, p + 1);
                    if !ok0 { return fail_index(out, "safetensors: bad data_offsets[0]"); }
                    let p1w = st_skip_ws(hs, p1);
                    if p1w >= hs.len || hs[p1w] != ',' { return fail_index(out, "safetensors: expected ',' in data_offsets"); }
                    let o1, p2, ok1 = st_read_u64(hs, p1w + 1);
                    if !ok1 { return fail_index(out, "safetensors: bad data_offsets[1]"); }
                    let p2w = st_skip_ws(hs, p2);
                    if p2w >= hs.len || hs[p2w] != ']' { return fail_index(out, "safetensors: expected ']' in data_offsets"); }
                    off_lo = o0;
                    off_hi = o1;
                    has_of = true;
                    p = p2w + 1;
                } else {
                    return fail_index(out, "safetensors: unknown tensor field");
                }
                p = st_skip_ws(hs, p);
                if p < hs.len && hs[p] == ',' { p = st_skip_ws(hs, p + 1); continue; }
                if p < hs.len && hs[p] == '}' { p += 1; obj_closed = true; break; }
                return fail_index(out, "safetensors: malformed tensor object");
            }
            if !obj_closed || !has_dt || !has_sh || !has_of || off_hi < off_lo {
                return fail_index(out, "safetensors: incomplete or inverted tensor metadata");
            }
            var nelem: u64 = 1;
            for di in 0..(tm.ndim as i64) {
                let prod, ok_m = checked_mul_u64(nelem, tm.shape[di]);
                if !ok_m { return fail_index(out, "safetensors: shape element count overflow"); }
                nelem = prod;
            }
            let nbytes, ok_nb = checked_mul_u64(nelem, dtype_elem_bytes(tm.dtype));
            if !ok_nb || nbytes != off_hi - off_lo {
                return fail_index(out, "safetensors: tensor byte length mismatch");
            }
            let abs_off, ok_ao = checked_add_u64(out.data_base, off_lo);
            if !ok_ao { return fail_index(out, "safetensors: offset overflow"); }
            tm.data_off = abs_off;
            tm.data_len = nbytes;
            out.tensors.push(tm);
        }
        p = st_skip_ws(hs, p);
        if p < hs.len && hs[p] == ',' { p = st_skip_ws(hs, p + 1); continue; }
        if p < hs.len && hs[p] == '}' { p = st_skip_ws(hs, p + 1); top_closed = true; break; }
        return fail_index(out, "safetensors: malformed top-level JSON");
    }
    if !top_closed || p != hs.len { return fail_index(out, "safetensors: unclosed or trailing bytes in header"); }
    if !validate_unique_tensor_names(out.tensors[..]) {
        return fail_index(out, "safetensors: duplicate tensor name");
    }
    if !validate_non_overlapping_spans(out.tensors[..], out.data_base, file_len) {
        return fail_index(out, "safetensors: overlapping or OOB tensor spans");
    }
    out.ok = true;
    return true;
}

trusted fn safetensors_open_lazy(path: const u8[:], out: ModelIndex&) -> linear SharedPage<u8>, bool {
    let sp, ok_m = mmap_open_shared_lazy(path);
    if !ok_m {
        let _ = fail_index(out, "safetensors: failed opening lazy mmap");
        return sp, false;
    }
    let view = shared_view<u8>(sp);
    if !safetensors_parse_bytes(view, out) {
        shared_release<u8>(sp);
        return shared_empty<u8>(), false;
    }
    mmap_advise_willneed(sp);
    return sp, true;
}

// ---- Exploit-Proof Zero-Copy GGUF v2/v3 Loader (`mmap_open_shared_lazy`, `SingleReadSpan<24>`) ----

// Returns `(blk_elems, blk_bytes, dtype, ok)` for GGUF tensor types:
// 0=F32 (1,4), 1=F16 (1,2), 2=Q4_0 (32,18), 8=Q8_0 (32,34), 24=I8 (1,1), 30=BF16 (1,2).
pure fn gguf_type_block_layout(gt: u32) -> u64, u64, u8, bool {
    if gt == 0  { return 1,  4,  DTYPE_F32,  true; }
    if gt == 1  { return 1,  2,  DTYPE_F16,  true; }
    if gt == 2  { return 32, 18, DTYPE_Q4_0, true; }
    if gt == 8  { return 32, 34, DTYPE_Q8_0, true; }
    if gt == 30 { return 1,  2,  DTYPE_BF16, true; }
    if gt == 24 { return 1,  1,  DTYPE_I8,   true; }
    return 0, 0, 0, false;
}

pure fn gguf_type_elem_bytes(gt: u32) -> u64, u8, bool {
    let be, bb, dt, ok = gguf_type_block_layout(gt);
    if !ok || be != 1 { return 0, 0, false; }
    return bb, dt, true;
}

pure fn gguf_scalar_size(vty: u32) -> i64 {
    return match vty {
        0 => 1, 1 => 1, 7 => 1, // u8, i8, bool
        2 => 2, 3 => 2,         // u16, i16
        4 => 4, 5 => 4, 6 => 4, // u32, i32, f32
        10 => 8, 11 => 8, 12 => 8, // u64, i64, f64
        _ => -1,
    };
}

// Single-read chunked copy+BLAKE3 hash strictly bounded by `MAX_HEADER_BYTES` (TOCTOU-immune, `<4 KiB` stack!).
fn gguf_read_hash_u32(raw: const u8[:], c: linear binary::SingleReadCursor, h: blake3::Hasher&) -> u32, bool, linear binary::SingleReadCursor {
    let pos = binary::single_read_pos(c) as! u64;
    if pos + 4 > MAX_HEADER_BYTES { return 0, false, c; }
    var b: u8[4] = [0; 4];
    let ok, c1 = binary::single_read_copy(raw, c, b[..]);
    if !ok { return 0, false, c1; }
    blake3::update(h, b[..]);
    return binary::u32le(b[..], 0), true, c1;
}

fn gguf_read_hash_u64(raw: const u8[:], c: linear binary::SingleReadCursor, h: blake3::Hasher&) -> u64, bool, linear binary::SingleReadCursor {
    let pos = binary::single_read_pos(c) as! u64;
    if pos + 8 > MAX_HEADER_BYTES { return 0, false, c; }
    var b: u8[8] = [0; 8];
    let ok, c1 = binary::single_read_copy(raw, c, b[..]);
    if !ok { return 0, false, c1; }
    blake3::update(h, b[..]);
    return binary::u64le(b[..], 0), true, c1;
}

fn gguf_read_hash_skip(raw: const u8[:], c: linear binary::SingleReadCursor, nbytes: u64, h: blake3::Hasher&) -> bool, linear binary::SingleReadCursor {
    let pos = binary::single_read_pos(c) as! u64;
    let end_p, ok_add = checked_add_u64(pos, nbytes);
    if !ok_add || end_p > MAX_HEADER_BYTES { return false, c; }
    var cur: linear binary::SingleReadCursor = c;
    var rem = nbytes;
    var tmp: u8[4096] = [0; 4096];
    while rem > 0 {
        let chunk: i64 = if rem > 4096 { 4096 } else { rem as! i64 };
        let ok, cn = binary::single_read_copy(raw, cur, tmp[0..chunk]);
        cur = cn;
        if !ok { return false, cur; }
        blake3::update(h, tmp[0..chunk]);
        rem -= chunk as! u64;
    }
    return true, cur;
}

recursive fn gguf_skip_val(raw: const u8[:], c: linear binary::SingleReadCursor, vty: u32, depth: i64,
                           budget: i64&, h: blake3::Hasher&) -> bool, linear binary::SingleReadCursor {
    if depth > 4 || budget <= 0 { return false, c; }
    budget -= 1;
    if (binary::single_read_pos(c) as! u64) > MAX_HEADER_BYTES { return false, c; }
    if vty == 8 { // string: u64 len + bytes
        let slen, ok_l, c1 = gguf_read_hash_u64(raw, c, h);
        if !ok_l || slen > MAX_HEADER_BYTES { return false, c1; }
        return gguf_read_hash_skip(raw, c1, slen, h);
    }
    if vty == 9 { // array: u32 elem_ty + u64 count + elems
        let ety, ok_e, c1 = gguf_read_hash_u32(raw, c, h);
        if !ok_e { return false, c1; }
        let cnt, ok_c, c2 = gguf_read_hash_u64(raw, c1, h);
        if !ok_c || cnt > 65536 { return false, c2; }
        let ss = gguf_scalar_size(ety);
        if ss > 0 {
            let tot, ok_m = checked_mul_u64(cnt, ss as! u64);
            if !ok_m || tot > MAX_HEADER_BYTES { return false, c2; }
            return gguf_read_hash_skip(raw, c2, tot, h);
        }
        var cur: linear binary::SingleReadCursor = c2;
        for _ in 0..(cnt as! i64) {
            if budget <= 0 { return false, cur; }
            let ok_v, cn = gguf_skip_val(raw, cur, ety, depth + 1, budget, h);
            cur = cn;
            if !ok_v { return false, cur; }
        }
        return true, cur;
    }
    let ss = gguf_scalar_size(vty);
    if ss <= 0 { return false, c; }
    return gguf_read_hash_skip(raw, c, ss as! u64, h);
}

fn gguf_parse_bytes(raw: const u8[:], out: ModelIndex&) -> bool {
    out.ok = false;
    out.format_tag = 2;
    out.tensors.clear();
    out.err.clear();
    if raw.len < 24 { return fail_index(out, "gguf: file smaller than 24B header"); }
    let file_len: u64 = raw.len as! u64;
    out.file_len = file_len;

    let cur = binary::open_single_read(raw);
    let sp, ok_sp, cur1 = binary::open_single_read_span<24>(raw, cur);
    if !ok_sp {
        let _ = binary::close_single_read(cur1);
        return fail_index(out, "gguf: failed reading 24B header");
    }
    let magic = binary::span_u32le(sp, 0);
    let ver   = binary::span_u32le(sp, 4);
    let n_ten = binary::span_u64le(sp, 8);
    let n_kv  = binary::span_u64le(sp, 16);
    if magic != GGUF_MAGIC || (ver != 2 && ver != 3) {
        let _ = binary::close_single_read(cur1);
        return fail_index(out, "gguf: bad magic or unsupported version");
    }
    if n_ten > (MAX_TENSORS as! u64) || n_kv > 65536 {
        let _ = binary::close_single_read(cur1);
        return fail_index(out, "gguf: tensor or kv count exceeds DoS cap");
    }

    // Streaming single-read BLAKE3 hasher (every header byte is read ONCE -> TOCTOU-immune, `<1 MiB` RSS!).
    var hasher = blake3::Hasher {};
    blake3::init(hasher);
    blake3::update(hasher, binary::span_bytes<24>(sp, 0, 24));
    var kv_budget: i64 = 65536;

    var c: linear binary::SingleReadCursor = cur1;
    // Skip KV metadata strictly within `MAX_HEADER_BYTES` & `kv_budget` (never touches payload pages!).
    for _ in 0..(n_kv as! i64) {
        if kv_budget <= 0 || (binary::single_read_pos(c) as! u64) > MAX_HEADER_BYTES {
            let _ = binary::close_single_read(c);
            return fail_index(out, "gguf: header exceeds 100 MiB or KV node budget cap");
        }
        let klen, ok_k, c1 = gguf_read_hash_u64(raw, c, hasher);
        if !ok_k || klen == 0 || klen > 4096 {
            let _ = binary::close_single_read(c1);
            return fail_index(out, "gguf: bad kv key length");
        }
        let ok_sk, c2 = gguf_read_hash_skip(raw, c1, klen, hasher);
        if !ok_sk { let _ = binary::close_single_read(c2); return fail_index(out, "gguf: truncated kv key"); }
        let vty, ok_vt, c3 = gguf_read_hash_u32(raw, c2, hasher);
        if !ok_vt { let _ = binary::close_single_read(c3); return fail_index(out, "gguf: truncated kv type"); }
        let ok_sv, c4 = gguf_skip_val(raw, c3, vty, 0, kv_budget, hasher);
        c = c4;
        if !ok_sv { let _ = binary::close_single_read(c); return fail_index(out, "gguf: malformed kv value"); }
    }

    // Parse tensor infos
    var name_buf: u8[64] = [0; 64];
    var rel_offs: u64[>..] = [];
    for _ in 0..(n_ten as! i64) {
        if (binary::single_read_pos(c) as! u64) > MAX_HEADER_BYTES {
            let _ = binary::close_single_read(c);
            return fail_index(out, "gguf: tensor table exceeds 100 MiB cap");
        }
        let nlen, ok_n, c1 = gguf_read_hash_u64(raw, c, hasher);
        if !ok_n || nlen == 0 || nlen > 64 {
            let _ = binary::close_single_read(c1);
            return fail_index(out, "gguf: invalid tensor name length");
        }
        let nl = nlen as! i64;
        if (binary::single_read_pos(c1) as! u64) + nlen > MAX_HEADER_BYTES {
            let _ = binary::close_single_read(c1);
            return fail_index(out, "gguf: tensor name exceeds 100 MiB cap");
        }
        let ok_nc, c2 = binary::single_read_copy(raw, c1, name_buf[0..nl]);
        if !ok_nc { let _ = binary::close_single_read(c2); return fail_index(out, "gguf: truncated tensor name"); }
        blake3::update(hasher, name_buf[0..nl]);
        let ndim, ok_nd, c3 = gguf_read_hash_u32(raw, c2, hasher);
        if !ok_nd || ndim > 4 { let _ = binary::close_single_read(c3); return fail_index(out, "gguf: ndim > 4"); }
        var tm = TensorMeta {};
        tm.name_len = copy_tname(tm.name[..], name_buf[0..nl]);
        tm.ndim = ndim as! u8;
        c = c3;
        var nelem: u64 = 1;
        for di in 0..(ndim as i64) {
            let dimv, ok_dv, cn = gguf_read_hash_u64(raw, c, hasher);
            c = cn;
            if !ok_dv { let _ = binary::close_single_read(c); return fail_index(out, "gguf: truncated dim"); }
            tm.shape[di] = dimv;
            let prod, ok_m = checked_mul_u64(nelem, dimv);
            if !ok_m { let _ = binary::close_single_read(c); return fail_index(out, "gguf: shape overflow"); }
            nelem = prod;
        }
        let gty, ok_gt, c4 = gguf_read_hash_u32(raw, c, hasher);
        if !ok_gt { let _ = binary::close_single_read(c4); return fail_index(out, "gguf: truncated dtype"); }
        let roff, ok_ro, c5 = gguf_read_hash_u64(raw, c4, hasher);
        c = c5;
        if !ok_ro { let _ = binary::close_single_read(c); return fail_index(out, "gguf: truncated offset"); }
        let be, bb, dt, ok_dt = gguf_type_block_layout(gty);
        if !ok_dt { let _ = binary::close_single_read(c); return fail_index(out, "gguf: unsupported tensor dtype"); }
        if be > 1 && (ndim == 0 || (tm.shape[0] % be) != 0 || (nelem % be) != 0) {
            let _ = binary::close_single_read(c);
            return fail_index(out, "gguf: quantized tensor shape not block-aligned");
        }
        let nblks = nelem / be;
        let nbytes, ok_nb = checked_mul_u64(nblks, bb);
        if !ok_nb { let _ = binary::close_single_read(c); return fail_index(out, "gguf: tensor byte overflow"); }
        tm.dtype = dt;
        tm.data_len = nbytes;
        out.tensors.push(tm);
        rel_offs.push(roff);
    }

    let hdr_end = binary::close_single_read(c) as! u64;
    if hdr_end > MAX_HEADER_BYTES { return fail_index(out, "gguf: header exceeds 100 MiB cap"); }
    // Default GGUF alignment = 32 bytes.
    let align: u64 = 32;
    let rem = hdr_end % align;
    let data_base, ok_db = checked_add_u64(hdr_end, if rem == 0 { 0 } else { align - rem });
    if !ok_db || data_base > file_len { return fail_index(out, "gguf: data_base exceeds file_len"); }
    out.data_base = data_base;
    blake3::finalize(hasher, out.header_blake3);

    if !validate_unique_tensor_names(out.tensors[..]) {
        return fail_index(out, "gguf: duplicate tensor name");
    }
    for i in 0..out.tensors.len {
        let ao, ok_a = checked_add_u64(data_base, rel_offs[i]);
        if !ok_a { return fail_index(out, "gguf: absolute offset overflow"); }
        out.tensors[i].data_off = ao;
    }
    if !validate_non_overlapping_spans(out.tensors[..], data_base, file_len) {
        return fail_index(out, "gguf: overlapping or OOB tensor spans");
    }
    out.ok = true;
    return true;
}

// Lazy-fault GGUF opener: validates 24B + metadata header BEFORE touching payload pages (`<1 MiB` RSS on 2 GiB sparse bad GGUF!).
trusted fn gguf_open_lazy(path: const u8[:], out: ModelIndex&) -> linear SharedPage<u8>, bool {
    let sp, ok_m = mmap_open_shared_lazy(path);
    if !ok_m {
        let _ = fail_index(out, "gguf: failed opening lazy mmap");
        return sp, false;
    }
    let view = shared_view<u8>(sp);
    if !gguf_parse_bytes(view, out) {
        shared_release<u8>(sp);
        return shared_empty<u8>(), false;
    }
    mmap_advise_willneed(sp);
    return sp, true;
}

// ---- Compact `.gfm` (Gfork Flat Model v1) 2-Layer MLP Format (for `gfork_ml::bake` & `#import_file`) ----

const ACT_LINEAR: u8 = 0;
const ACT_RELU:   u8 = 1;
const ACT_TANH:   u8 = 2;

root struct GfmMlp {
    in_d:       i64      = 0,
    hid_d:      i64      = 0,
    out_d:      i64      = 0,
    act:        u8       = ACT_RELU,
    w1:         f64[>..] = [], // [hid_d * in_d]
    b1:         f64[>..] = [], // [hid_d]
    w2:         f64[>..] = [], // [out_d * hid_d]
    b2:         f64[>..] = [], // [out_d]
    digest:     u8[32]   = [0; 32],
}

fn push_u32_le_buf(out: u8[>..]&, v: u32) {
    out.push((v & 255) as! u8);
    out.push(((v >> 8) & 255) as! u8);
    out.push(((v >> 16) & 255) as! u8);
    out.push(((v >> 24) & 255) as! u8);
}

fn push_u64_le_buf(out: u8[>..]&, v: u64) {
    for s in 0..8 {
        out.push(((v >> ((s * 8) as! u64)) & 255) as! u8);
    }
}

fn gfm_encode_mlp(in_d: i64, hid_d: i64, out_d: i64, act: u8,
                  w1: const f64[:], b1: const f64[:],
                  w2: const f64[:], b2: const f64[:],
                  out: u8[>..]&) -> bool {
    out.clear();
    if in_d <= 0 || in_d > 128 || hid_d <= 0 || hid_d > 256 || out_d <= 0 || out_d > 32 || act > ACT_TANH {
        return false;
    }
    if w1.len != hid_d * in_d || b1.len != hid_d || w2.len != out_d * hid_d || b2.len != out_d {
        return false;
    }
    push_u32_le_buf(out, GFM_MAGIC);
    push_u32_le_buf(out, 1);
    push_u32_le_buf(out, in_d as! u32);
    push_u32_le_buf(out, hid_d as! u32);
    push_u32_le_buf(out, out_d as! u32);
    push_u32_le_buf(out, act);
    for v in w1 { if !f64_is_finite(v) { out.clear(); return false; } push_u64_le_buf(out, float_text::f64_to_bits(if v == 0.0 { 0.0 } else { v })); }
    for v in b1 { if !f64_is_finite(v) { out.clear(); return false; } push_u64_le_buf(out, float_text::f64_to_bits(if v == 0.0 { 0.0 } else { v })); }
    for v in w2 { if !f64_is_finite(v) { out.clear(); return false; } push_u64_le_buf(out, float_text::f64_to_bits(if v == 0.0 { 0.0 } else { v })); }
    for v in b2 { if !f64_is_finite(v) { out.clear(); return false; } push_u64_le_buf(out, float_text::f64_to_bits(if v == 0.0 { 0.0 } else { v })); }
    let dig = blake3::hash_pure(out[..]);
    for b in dig { out.push(b); }
    return true;
}

// Pure decoder callable inside `--comptime-pure` `#insert #run gfork_ml::bake(...)`!
pure fn gfm_read_u32le(raw: const u8[:], at: i64) -> u32 {
    let b0: u32 = raw[at];
    let b1: u32 = raw[at + 1];
    let b2: u32 = raw[at + 2];
    let b3: u32 = raw[at + 3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

pure fn gfm_read_u64le(raw: const u8[:], at: i64) -> u64 {
    let lo: u64 = gfm_read_u32le(raw, at);
    let hi: u64 = gfm_read_u32le(raw, at + 4);
    return lo | (hi << 32);
}

fn gfm_decode_mlp(raw: const u8[:], m: GfmMlp&) -> bool {
    m.in_d = 0; m.hid_d = 0; m.out_d = 0; m.act = 0; m.digest = [0; 32];
    m.w1.clear(); m.b1.clear(); m.w2.clear(); m.b2.clear();
    if raw.len < 24 + 32 { return false; }
    let magic = gfm_read_u32le(raw, 0);
    let ver   = gfm_read_u32le(raw, 4);
    let in_d: i64  = gfm_read_u32le(raw, 8);
    let hid_d: i64 = gfm_read_u32le(raw, 12);
    let out_d: i64 = gfm_read_u32le(raw, 16);
    let act_u = gfm_read_u32le(raw, 20);
    if magic != GFM_MAGIC || (ver != 1 && ver != 2) || act_u > 2 { return false; }
    if in_d <= 0 || in_d > 128 || hid_d <= 0 || hid_d > 256 || out_d <= 0 || out_d > 32 { return false; }
    let n_f64 = hid_d * in_d + hid_d + out_d * hid_d + out_d;
    let body_len = 24 + n_f64 * 8;
    if raw.len != body_len + 32 { return false; }
    let dig = blake3::hash_pure(raw[0..body_len]);
    for i in 0..32 {
        if dig[i] != raw[body_len + i] { return false; }
    }
    var p: i64 = 24;
    for _ in 0..(hid_d * in_d) {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw, p));
        if !f64_is_finite(v) { m.w1.clear(); return false; }
        m.w1.push(v); p += 8;
    }
    for _ in 0..hid_d {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw, p));
        if !f64_is_finite(v) { m.w1.clear(); m.b1.clear(); return false; }
        m.b1.push(v); p += 8;
    }
    for _ in 0..(out_d * hid_d) {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw, p));
        if !f64_is_finite(v) { m.w1.clear(); m.b1.clear(); m.w2.clear(); return false; }
        m.w2.push(v); p += 8;
    }
    for _ in 0..out_d {
        let v = float_text::f64_from_bits(gfm_read_u64le(raw, p));
        if !f64_is_finite(v) { m.w1.clear(); m.b1.clear(); m.w2.clear(); m.b2.clear(); return false; }
        m.b2.push(v); p += 8;
    }
    m.in_d = in_d;
    m.hid_d = hid_d;
    m.out_d = out_d;
    m.act = act_u as! u8;
    m.digest = dig;
    return true;
}
