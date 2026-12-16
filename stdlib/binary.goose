// Checked reads and appending writes of external binary formats, independent
// of from_bytes' image format. Slices and names borrow the input; no read
// allocates or copies bytes.
namespace binary;
import std;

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
