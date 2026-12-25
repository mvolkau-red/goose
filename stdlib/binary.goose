// Checked reads and appending writes of external binary formats, independent
// of from_bytes' image format. Slices and names borrow the input; no read
// allocates or copies bytes.
namespace binary;
import std;

// Lexicographic unsigned byte-slice comparison (8-byte SWAR `compare`; shared across `gfork_core`, `gfork_kv`, `json`, `merkle_log`).
pure inline fn bytes_cmp(a: const u8[:], b: const u8[:]) -> i64 {
    return compare(a, b);
}

// Negative offsets/sizes wrap above every valid slice length. Check the
// offset before subtracting, so even extreme inputs cannot wrap the range.
fn range_ok(data: const u8[:], at: i64, size: i64) -> bool {
    let start = at as! u64;
    start <= data.len as u64 && (size as! u64) <= data.len as u64 - start
}

// Offset reads return zero/an empty slice and false on an invalid range.
fn read_bytes(data: const u8[:], at: i64, size: i64) -> const u8[:], bool {
    if !range_ok(data, at, size) { return data[..0], false; }
    return data[at..at + size], true;
}
// Little- and big-endian values at an offset the caller has checked.
pure fn u16le(data: const u8[:], at: i64) -> u16 { data[at] | (data[at + 1] as u16 << 8) }
pure fn u32le(data: const u8[:], at: i64) -> u32 { load_le32(data, at) as! u32 }
pure fn u64le(data: const u8[:], at: i64) -> u64 { load_le64(data, at) }
pure fn u16be(data: const u8[:], at: i64) -> u16 { byte_swap(u16le(data, at)) }
pure fn u32be(data: const u8[:], at: i64) -> u32 { byte_swap(u32le(data, at)) }
pure fn u64be(data: const u8[:], at: i64) -> u64 { byte_swap(u64le(data, at)) }

// In-place little-endian stores at an offset the caller has checked.
inline fn put_u16le(dst: u8[:], off: i64, v: u16) {
    dst[off] = v as! u8;
    dst[off + 1] = (v >> 8) as! u8;
}
inline fn put_u32le(dst: u8[:], off: i64, v: u32) { store_le32(dst, off, v); }
inline fn put_u64le(dst: u8[:], off: i64, v: u64) { store_le64(dst, off, v); }
inline fn put_u64be(dst: u8[:], off: i64, v: u64) { store_le64(dst, off, byte_swap(v)); }

// Floats keep their bits exactly, NaN payloads included.
pure extern fn f32_of_bits(bits: u32) -> f32 = "gs_f32_from_bits";
pure extern fn f64_of_bits(bits: u64) -> f64 = "gs_f64_from_bits";
pure extern fn bits_of_f32(v: f32) -> u32 = "gs_f32_to_bits";
pure extern fn bits_of_f64(v: f64) -> u64 = "gs_f64_to_bits";

fn read_u8(data: const u8[:], at: i64) -> u8, bool {
    if !range_ok(data, at, 1) { return 0, false; }
    return data[at], true;
}
fn read_i8(data: const u8[:], at: i64) -> i8, bool {
    let value, ok = read_u8(data, at);
    return value as! i8, ok;
}
fn read_u16le(data: const u8[:], at: i64) -> u16, bool {
    if !range_ok(data, at, 2) { return 0, false; }
    return u16le(data, at), true;
}
fn read_i16le(data: const u8[:], at: i64) -> i16, bool {
    let value, ok = read_u16le(data, at);
    return value as! i16, ok;
}
fn read_u32le(data: const u8[:], at: i64) -> u32, bool {
    if !range_ok(data, at, 4) { return 0, false; }
    return u32le(data, at), true;
}
fn read_i32le(data: const u8[:], at: i64) -> i32, bool {
    let value, ok = read_u32le(data, at);
    return value as! i32, ok;
}
fn read_u64le(data: const u8[:], at: i64) -> u64, bool {
    if !range_ok(data, at, 8) { return 0, false; }
    return u64le(data, at), true;
}
fn read_i64le(data: const u8[:], at: i64) -> i64, bool {
    let value, ok = read_u64le(data, at);
    return value as! i64, ok;
}
fn read_f32le(data: const u8[:], at: i64) -> f32, bool {
    let bits, ok = read_u32le(data, at);
    return f32_of_bits(bits), ok;
}
fn read_f64le(data: const u8[:], at: i64) -> f64, bool {
    let bits, ok = read_u64le(data, at);
    return f64_of_bits(bits), ok;
}
fn read_u16be(data: const u8[:], at: i64) -> u16, bool {
    if !range_ok(data, at, 2) { return 0, false; }
    return u16be(data, at), true;
}
fn read_i16be(data: const u8[:], at: i64) -> i16, bool {
    let value, ok = read_u16be(data, at);
    return value as! i16, ok;
}
fn read_u32be(data: const u8[:], at: i64) -> u32, bool {
    if !range_ok(data, at, 4) { return 0, false; }
    return u32be(data, at), true;
}
fn read_i32be(data: const u8[:], at: i64) -> i32, bool {
    let value, ok = read_u32be(data, at);
    return value as! i32, ok;
}
fn read_u64be(data: const u8[:], at: i64) -> u64, bool {
    if !range_ok(data, at, 8) { return 0, false; }
    return u64be(data, at), true;
}
fn read_i64be(data: const u8[:], at: i64) -> i64, bool {
    let value, ok = read_u64be(data, at);
    return value as! i64, ok;
}
fn read_f32be(data: const u8[:], at: i64) -> f32, bool {
    let bits, ok = read_u32be(data, at);
    return f32_of_bits(bits), ok;
}
fn read_f64be(data: const u8[:], at: i64) -> f64, bool {
    let bits, ok = read_u64be(data, at);
    return f64_of_bits(bits), ok;
}

// Validate the entire field, then trim at its first NUL (or keep the full
// width if none). These are bytes: no encoding or padding validation is done.
fn read_name(data: const u8[:], at: i64, width: i64) -> const u8[:], bool {
    let field, ok = read_bytes(data, at, width);
    if !ok { return field, false; }
    let z = find_byte(field, 0);
    return if z < 0 { field } else { field[..z] }, true;
}

// A variable-width byte string must end in a NUL within this slice.
fn read_cstring(data: const u8[:], at: i64) -> const u8[:], bool {
    if !range_ok(data, at, 1) { return data[..0], false; }
    let tail = data[at..];
    let size = position(tail, 0);
    if size < 0 { return data[..0], false; }
    return tail[..size], true;
}

// Bounded 64-bit unsigned LEB128 (1..10 bytes); returns value, bytes consumed, ok.
// Accepts padded encodings up to 10 bytes; rejects truncation and values > u64.max.
fn read_uleb128(data: const u8[:], at: i64) -> u64, i64, bool {
    if at < 0 || at >= data.len { return 0, 0, false; }
    let b0 = data[at];
    if b0 < 0x80 { return b0, 1, true; }
    let tail = data[at..];
    var value: u64 = b0 & 0x7f;
    var shift = 7;
    var i = 1;
    while i < tail.len && i < 10 {
        let b = tail[i];
        if shift == 63 && b > 1 { return 0, 0, false; }
        value |= ((b & 0x7f) as u64) << shift;
        i++;
        if b < 0x80 { return value, i, true; }
        shift += 7;
    }
    return 0, 0, false;
}

// Bounded 64-bit signed LEB128 (1..10 bytes); returns value, bytes consumed, ok.
// Accepts padded encodings up to 10 bytes; rejects truncation and values outside i64.
fn read_sleb128(data: const u8[:], at: i64) -> i64, i64, bool {
    if at < 0 || at >= data.len { return 0, 0, false; }
    let b0 = data[at];
    if b0 < 0x80 {
        let v = if (b0 & 0x40) != 0 { (b0 as i64) - 128 } else { b0 as i64 };
        return v, 1, true;
    }
    let tail = data[at..];
    var value: u64 = b0 & 0x7f;
    var shift = 7;
    var i = 1;
    while i < tail.len && i < 10 {
        let b = tail[i];
        i++;
        if shift == 63 {
            if b == 0x00 { return value as! i64, i, true; }
            if b == 0x7f { return (value | ((1 as u64) << 63)) as! i64, i, true; }
            return 0, 0, false;
        }
        value |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b < 0x80 {
            if (b & 0x40) != 0 { value |= (~(0 as u64)) << shift; }
            return value as! i64, i, true;
        }
    }
    return 0, 0, false;
}

// Every read returns its own success flag. Failures leave pos unchanged, so
// callers may try another read. A name consumes its entire field width.
struct Reader { data: const u8[:], pos: i64 }
fn reader(data: const u8[:]) -> Reader { Reader { data, 0 } }

fn read_bytes(r: Reader&, size: i64) -> const u8[:], bool {
    let data, ok = read_bytes(r.data, r.pos, size);
    if ok { r.pos += size; }
    return data, ok;
}
// Advances pos past a successful read of size bytes.
fn advance(r: Reader&, ok: bool, size: i64) -> bool {
    if ok { r.pos += size; }
    return ok;
}
fn read_u8(r: Reader&) -> u8, bool {
    let value, ok = read_u8(r.data, r.pos);
    return value, advance(r, ok, 1);
}
fn read_i8(r: Reader&) -> i8, bool {
    let value, ok = read_i8(r.data, r.pos);
    return value, advance(r, ok, 1);
}
fn read_u16le(r: Reader&) -> u16, bool {
    let value, ok = read_u16le(r.data, r.pos);
    return value, advance(r, ok, 2);
}
fn read_i16le(r: Reader&) -> i16, bool {
    let value, ok = read_i16le(r.data, r.pos);
    return value, advance(r, ok, 2);
}
fn read_u32le(r: Reader&) -> u32, bool {
    let value, ok = read_u32le(r.data, r.pos);
    return value, advance(r, ok, 4);
}
fn read_i32le(r: Reader&) -> i32, bool {
    let value, ok = read_i32le(r.data, r.pos);
    return value, advance(r, ok, 4);
}
fn read_u64le(r: Reader&) -> u64, bool {
    let value, ok = read_u64le(r.data, r.pos);
    return value, advance(r, ok, 8);
}
fn read_i64le(r: Reader&) -> i64, bool {
    let value, ok = read_i64le(r.data, r.pos);
    return value, advance(r, ok, 8);
}
fn read_f32le(r: Reader&) -> f32, bool {
    let value, ok = read_f32le(r.data, r.pos);
    return value, advance(r, ok, 4);
}
fn read_f64le(r: Reader&) -> f64, bool {
    let value, ok = read_f64le(r.data, r.pos);
    return value, advance(r, ok, 8);
}
fn read_u16be(r: Reader&) -> u16, bool {
    let value, ok = read_u16be(r.data, r.pos);
    return value, advance(r, ok, 2);
}
fn read_i16be(r: Reader&) -> i16, bool {
    let value, ok = read_i16be(r.data, r.pos);
    return value, advance(r, ok, 2);
}
fn read_u32be(r: Reader&) -> u32, bool {
    let value, ok = read_u32be(r.data, r.pos);
    return value, advance(r, ok, 4);
}
fn read_i32be(r: Reader&) -> i32, bool {
    let value, ok = read_i32be(r.data, r.pos);
    return value, advance(r, ok, 4);
}
fn read_u64be(r: Reader&) -> u64, bool {
    let value, ok = read_u64be(r.data, r.pos);
    return value, advance(r, ok, 8);
}
fn read_i64be(r: Reader&) -> i64, bool {
    let value, ok = read_i64be(r.data, r.pos);
    return value, advance(r, ok, 8);
}
fn read_f32be(r: Reader&) -> f32, bool {
    let value, ok = read_f32be(r.data, r.pos);
    return value, advance(r, ok, 4);
}
fn read_f64be(r: Reader&) -> f64, bool {
    let value, ok = read_f64be(r.data, r.pos);
    return value, advance(r, ok, 8);
}
fn read_name(r: Reader&, width: i64) -> const u8[:], bool {
    let name, ok = read_name(r.data, r.pos, width);
    if ok { r.pos += width; }
    return name, ok;
}
fn read_cstring(r: Reader&) -> const u8[:], bool {
    let bytes, ok = read_cstring(r.data, r.pos);
    if ok { r.pos += bytes.len + 1; }
    return bytes, ok;
}
fn read_uleb128(r: Reader&) -> u64, bool {
    let value, count, ok = read_uleb128(r.data, r.pos);
    return value, advance(r, ok, count);
}
fn read_sleb128(r: Reader&) -> i64, bool {
    let value, count, ok = read_sleb128(r.data, r.pos);
    return value, advance(r, ok, count);
}
fn skip(r: Reader&, size: i64) -> bool {
    if !range_ok(r.data, r.pos, size) { return false; }
    r.pos += size;
    return true;
}

// Consumes size bytes from the parent; the child's position starts at zero.
// On failure, returns an empty reader and leaves the parent in place.
fn subreader(r: Reader&, size: i64) -> Reader, bool {
    let data, ok = read_bytes(r, size);
    return reader(data), ok;
}

// Writes append to out, the inverse of the reads: the le writes put the least
// significant byte first, the be writes the most significant.
fn write_u8(out: u8[>..]&, v: u8) { out.push(v); }
fn write_i8(out: u8[>..]&, v: i8) { out.push(v as! u8); }
fn write_u16le(out: u8[>..]&, v: u16) {
    var b: u8[2] = [v as! u8, (v >> 8) as! u8];
    out.append(b[..]);
}
fn write_i16le(out: u8[>..]&, v: i16) { write_u16le(out, v as! u16); }
fn write_u32le(out: u8[>..]&, v: u32) {
    var b: u8[4] = [v as! u8, (v >> 8) as! u8, (v >> 16) as! u8, (v >> 24) as! u8];
    out.append(b[..]);
}
fn write_i32le(out: u8[>..]&, v: i32) { write_u32le(out, v as! u32); }
fn write_u64le(out: u8[>..]&, v: u64) {
    var b: u8[8] = [
        v as! u8, (v >> 8) as! u8, (v >> 16) as! u8, (v >> 24) as! u8,
        (v >> 32) as! u8, (v >> 40) as! u8, (v >> 48) as! u8, (v >> 56) as! u8,
    ];
    out.append(b[..]);
}
fn write_i64le(out: u8[>..]&, v: i64) { write_u64le(out, v as! u64); }
fn write_f32le(out: u8[>..]&, v: f32) { write_u32le(out, bits_of_f32(v)); }
fn write_f64le(out: u8[>..]&, v: f64) { write_u64le(out, bits_of_f64(v)); }
fn write_u16be(out: u8[>..]&, v: u16) {
    var b: u8[2] = [(v >> 8) as! u8, v as! u8];
    out.append(b[..]);
}
fn write_i16be(out: u8[>..]&, v: i16) { write_u16be(out, v as! u16); }
fn write_u32be(out: u8[>..]&, v: u32) {
    var b: u8[4] = [(v >> 24) as! u8, (v >> 16) as! u8, (v >> 8) as! u8, v as! u8];
    out.append(b[..]);
}
fn write_i32be(out: u8[>..]&, v: i32) { write_u32be(out, v as! u32); }
fn write_u64be(out: u8[>..]&, v: u64) {
    var b: u8[8] = [
        (v >> 56) as! u8, (v >> 48) as! u8, (v >> 40) as! u8, (v >> 32) as! u8,
        (v >> 24) as! u8, (v >> 16) as! u8, (v >> 8) as! u8, v as! u8,
    ];
    out.append(b[..]);
}
fn write_i64be(out: u8[>..]&, v: i64) { write_u64be(out, v as! u64); }
fn write_f32be(out: u8[>..]&, v: f32) { write_u32be(out, bits_of_f32(v)); }
fn write_f64be(out: u8[>..]&, v: f64) { write_u64be(out, bits_of_f64(v)); }

// ---- Stage 36B: Zero-temp linear length-prefix PatchScope (Axiom A1) ----
// Reserves a fixed 4-byte or 8-byte length prefix directly in `out`, then patches
// the exact payload byte count in place on `seal_*_scope` (0 scratch `[>..]` buffers).
// Because `PatchScope` is returned as `linear PatchScope`, forgetting to seal a frame
// on any path is a compile-time error!
sealed struct PatchScope {
    off:   i64,
    start: i64,
}

fn put_u32be(dst: u8[:], off: i64, v: u32) {
    assert(off >= 0 && off <= dst.len - 4);
    dst[off] = (v >> 24) as! u8;
    dst[off + 1] = (v >> 16) as! u8;
    dst[off + 2] = (v >> 8) as! u8;
    dst[off + 3] = v as! u8;
}

trusted fn open_u32_scope(out: u8[>..]&) -> linear PatchScope {
    let off = out.len;
    write_u32le(out, 0);
    return PatchScope { off: off, start: out.len };
}

trusted fn seal_u32_scope(out: u8[>..]&, s: linear PatchScope) -> i64 {
    let n = out.len - s.start;
    assert(n >= 0 && n <= 0xFFFFFFFF && s.off >= 0 && s.off <= out.len - 4);
    put_u32le(out[..], s.off, n as! u32);
    return n;
}

trusted fn open_u32be_scope(out: u8[>..]&) -> linear PatchScope {
    let off = out.len;
    write_u32be(out, 0);
    return PatchScope { off: off, start: out.len };
}

trusted fn seal_u32be_scope(out: u8[>..]&, s: linear PatchScope) -> i64 {
    let n = out.len - s.start;
    assert(n >= 0 && n <= 0xFFFFFFFF && s.off >= 0 && s.off <= out.len - 4);
    put_u32be(out[..], s.off, n as! u32);
    return n;
}

trusted fn open_u64_scope(out: u8[>..]&) -> linear PatchScope {
    let off = out.len;
    write_u64le(out, 0);
    return PatchScope { off: off, start: out.len };
}

trusted fn seal_u64_scope(out: u8[>..]&, s: linear PatchScope) -> i64 {
    let n = out.len - s.start;
    assert(n >= 0 && s.off >= 0 && s.off <= out.len - 8);
    put_u64le(out[..], s.off, n as! u64);
    return n;
}

// ---- Track 39B-F*: EverParse Copy-Once SingleReadCursor (Linear TOCTOU Safety, 0 C++) ----
// Enforces strictly monotonic forward-only reads over untrusted `mmap` / shared memory buffers:
// every byte offset is copied into a local value at most once (never re-read after validation!),
// any out-of-bounds read poisons the cursor to `-1` (fail-closed), and `linear SingleReadCursor`
// prevents duplicating the cursor handle or abandoning it unclosed!
sealed struct SingleReadCursor {
    pos: i64 = 0,
    len: i64 = 0,
}

trusted fn open_single_read(src: const u8[:]) -> linear SingleReadCursor {
    return SingleReadCursor { pos: 0, len: src.len };
}

trusted fn close_single_read(c: linear SingleReadCursor) -> i64 {
    return c.pos;
}

// Enforces single-pass copy-once consumption within a cursor (poisoned to `pos = -1` on any OOB/mismatch).
pure fn single_read_pos(c: const SingleReadCursor&) -> i64 { return c.pos; }
pure fn single_read_rem(c: const SingleReadCursor&) -> i64 {
    return if c.pos < 0 || c.pos > c.len { 0 } else { c.len - c.pos };
}

trusted fn single_read_u8(src: const u8[:], c: linear SingleReadCursor) -> u8, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 1 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = src[c.pos];
    return v, true, SingleReadCursor { pos: c.pos + 1, len: c.len };
}

trusted fn single_read_u16le(src: const u8[:], c: linear SingleReadCursor) -> u16, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 2 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = u16le(src, c.pos);
    return v, true, SingleReadCursor { pos: c.pos + 2, len: c.len };
}

trusted fn single_read_u32le(src: const u8[:], c: linear SingleReadCursor) -> u32, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 4 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = u32le(src, c.pos);
    return v, true, SingleReadCursor { pos: c.pos + 4, len: c.len };
}

trusted fn single_read_u64le(src: const u8[:], c: linear SingleReadCursor) -> u64, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 8 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = u64le(src, c.pos);
    return v, true, SingleReadCursor { pos: c.pos + 8, len: c.len };
}

trusted fn single_read_u16be(src: const u8[:], c: linear SingleReadCursor) -> u16, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 2 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = u16be(src, c.pos);
    return v, true, SingleReadCursor { pos: c.pos + 2, len: c.len };
}

trusted fn single_read_u32be(src: const u8[:], c: linear SingleReadCursor) -> u32, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 4 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = u32be(src, c.pos);
    return v, true, SingleReadCursor { pos: c.pos + 4, len: c.len };
}

trusted fn single_read_u64be(src: const u8[:], c: linear SingleReadCursor) -> u64, bool, linear SingleReadCursor {
    if c.pos < 0 || c.len != src.len || c.len - c.pos < 8 {
        return 0, false, SingleReadCursor { pos: -1, len: c.len };
    }
    let v = u64be(src, c.pos);
    return v, true, SingleReadCursor { pos: c.pos + 8, len: c.len };
}

inline fn copy_bytes_at(dst: u8[:], src: const u8[:], src_off: i64, n: i64)
requires n >= 0 && src_off >= 0 && src_off <= src.len - n && n <= dst.len {
    var i: i64 = 0;
    while i + 32 <= n {
        store_le64(dst, i,      load_le64(src, src_off + i));
        store_le64(dst, i + 8,  load_le64(src, src_off + i + 8));
        store_le64(dst, i + 16, load_le64(src, src_off + i + 16));
        store_le64(dst, i + 24, load_le64(src, src_off + i + 24));
        i += 32;
    }
    while i + 8 <= n {
        store_le64(dst, i, load_le64(src, src_off + i));
        i += 8;
    }
    while i < n {
        dst[i] = src[src_off + i];
        i += 1;
    }
}

inline fn copy_bytes(dst: u8[:], src: const u8[:])
requires src.len <= dst.len {
    copy_bytes_at(dst, src, 0, src.len);
}

trusted fn single_read_copy(src: const u8[:], c: linear SingleReadCursor, dst: u8[:]) -> bool, linear SingleReadCursor {
    let n = dst.len;
    if n < 0 || c.pos < 0 || c.len != src.len || c.len - c.pos < n {
        return false, SingleReadCursor { pos: -1, len: c.len };
    }
    copy_bytes_at(dst, src, c.pos, n);
    return true, SingleReadCursor { pos: c.pos + n, len: c.len };
}

// Bulk-framed EverParse TOCTOU-safe header span (`<const H: i64>`):
// 1 bounds check + 1 fast copy in `open_single_read_span<H>`, then `checkfree` Z3-proved getters!
sealed struct SingleReadSpan<const H: i64> {
    buf: u8[H],
}

trusted fn open_single_read_span<const H: i64>(src: const u8[:], c: linear SingleReadCursor) -> SingleReadSpan<H>, bool, linear SingleReadCursor {
    const assert sizeof<SingleReadSpan<H>> > 0 && sizeof<SingleReadSpan<H>> <= 4096,
                 "SingleReadSpan width H must be in 1..=4096";
    var s = SingleReadSpan<H> { .. };
    if c.pos < 0 || c.len != src.len || c.len - c.pos < H {
        return s, false, SingleReadCursor { pos: -1, len: c.len };
    }
    copy_bytes_at(s.buf[..], src, c.pos, H);
    return s, true, SingleReadCursor { pos: c.pos + H, len: c.len };
}

checkfree inline fn span_u8<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u8
    requires off >= 0 && off < H
{
    return s.buf[off];
}

checkfree inline fn span_u16le<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u16
    requires off >= 0 && off <= H - 2
{
    return (s.buf[off] as u16) | ((s.buf[off + 1] as u16) << 8);
}

checkfree inline fn span_u32le<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u32
    requires off >= 0 && off <= H - 4
{
    return load_le32(s.buf[..], off) as! u32;
}

checkfree inline fn span_u64le<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u64
    requires off >= 0 && off <= H - 8
{
    return load_le64(s.buf[..], off);
}

checkfree inline fn span_u16be<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u16
    requires off >= 0 && off <= H - 2
{
    return ((s.buf[off] as u16) << 8) | (s.buf[off + 1] as u16);
}

checkfree inline fn span_u32be<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u32
    requires off >= 0 && off <= H - 4
{
    let v = load_le32(s.buf[..], off) as! u32;
    return ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | (v >> 24);
}

checkfree inline fn span_u64be<const H: i64>(s: const SingleReadSpan<H>&, off: i64) -> u64
    requires off >= 0 && off <= H - 8
{
    let lo = span_u32be(s, off) as u64;
    let hi = span_u32be(s, off + 4) as u64;
    return (lo << 32) | hi;
}

checkfree inline fn span_bytes<const H: i64>(s: const SingleReadSpan<H>&, off: i64, n: i64) -> const u8[:]
    requires off >= 0 && n >= 0 && off <= H - n
{
    return s.buf[off..off + n];
}

trusted fn single_read_skip(src: const u8[:], c: linear SingleReadCursor, n: i64) -> bool, linear SingleReadCursor {
    if n < 0 || c.pos < 0 || c.len != src.len || c.len - c.pos < n {
        return false, SingleReadCursor { pos: -1, len: c.len };
    }
    return true, SingleReadCursor { pos: c.pos + n, len: c.len };
}

fn write_uleb128(out: u8[>..]&, v: u64) {
    var x = v;
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}
fn write_sleb128(out: u8[>..]&, v: i64) {
    var x = v;
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if (x == 0 && (b & 0x40) == 0) || (x == -1 && (b & 0x40) != 0) {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

const HEX_LOWER: u8[16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

// Canonical lowercase hex encoder (reused across `blake3`, `gfork_core`, `log`, `oidc`, `trace_ir`, `synth`).
fn append_hex(out: u8[>..]&, bytes: const u8[:]) {
    let base = out.len;
    let n = bytes.len;
    if n == 0 { return; }
    out.resize(base + n * 2, 0);
    for i in 0..n {
        let b = bytes[i] as i64;
        out[base + i * 2] = HEX_LOWER[b >> 4];
        out[base + i * 2 + 1] = HEX_LOWER[b & 15];
    }
}

fn append_hex_u64(out: u8[>..]&, v: u64) {
    let base = out.len;
    out.resize(base + 16, 0);
    for i in 0..16 {
        let shift = ((15 - i) * 4) as! u64;
        out[base + i] = HEX_LOWER[((v >> shift) & 15) as i64];
    }
}

// Canonical hex decoder (accepts lower/upper ASCII hex; even length; appends decoded bytes to `out`).
fn decode_hex(hex: const u8[:], out: u8[>..]&) -> bool {
    if (hex.len & 1) != 0 { return false; }
    let base = out.len;
    let n = hex.len / 2;
    out.resize(base + n, 0);
    for i in 0..n {
        let hi = ascii::hex_value(hex[i * 2]);
        let lo = ascii::hex_value(hex[i * 2 + 1]);
        if hi < 0 || lo < 0 {
            out.resize(base, 0);
            return false;
        }
        out[base + i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

// Parses 1..16 hex digits (optional `0x`/`0X` prefix) into `u64`.
pure fn parse_hex_u64(hex: const u8[:]) -> u64, bool {
    let s = if hex.len >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X') { hex[2..] } else { hex };
    if s.len == 0 || s.len > 16 { return 0, false; }
    var acc: u64 = 0;
    for c in s {
        let v = ascii::hex_value(c);
        if v < 0 { return 0, false; }
        acc = (acc << 4) | (v as! u64);
    }
    return acc, true;
}
