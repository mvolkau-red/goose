// Reading and writing a struct, an enum or an array in any notation, from
// the type alone: one walk over `fields<T>` and `variants<E>`
// (docs/design/const_for.md), shared by every format (json, dust).
//
// A format is a type, and everything it has to say is an overload of a global
// function on that type, the way std's `hash` is one overload per key type.
// The walks here call these by name, so a format that declares them is served
// by all of the walks, and a program's own types opt in once for every format:
//
//     fn ::read_value<F>(f: F&, v: S&) { derive::read_struct(f, v); }
//     fn ::write_value<F>(f: F&, v: S&) { derive::write_struct(f, v); }
//
// (`read_enum` and `write_enum` for an enum.) What a format provides, as the
// overloads on its reading type R and its writing type W:
//
//   read_value(f: R&, v: T&)                  one per primitive type
//   write_value(f: W&, v: T)                  likewise
//   visit_members<K>(f: R&)                   K(key) for each member of the object at the cursor
//   visit_elements<K>(f: R&)                  K() for each element of the array at the cursor
//   unknown_member(f: R&, key)                a member the type has no field for: skip it or fail
//   enter_member(f: R&, name), enter_element(f: R&, i), leave(f: R&)
//                                             where the reader is, for an error to name
//   read_error(f: R&, what)                   record the first error and stop reading
//   begin_variant(f: R&, scratch) -> name, unit   the cursor at an enum's variant; end_variant(f: R&, unit)
//   spell(f: R&, e: E&, name) -> text         the spelling of the variant name that e is, for
//                                             the format; and the same for W
//   begin_object(f: W&), begin_member(f: W&, name, first), end_object(f: W&)
//   begin_array(f: W&), begin_element(f: W&, first), end_array(f: W&)
//   write_unit(f: W&, tag), begin_tagged(f: W&, tag), end_tagged(f: W&)
//                                             a variant without fields, and one with
//
// A shape that has no overload is a compile error at the field, with the chain
// of calls that led to it.

namespace derive;

import std;

// A struct is an object, in any key order: a member that is not a field goes to
// `unknown_member`, and a field the text does not mention keeps the value it
// had in v. Uses compile-time `key.len` + first-byte pre-filtering so the C compiler
// lowers field dispatch into a length/byte jump table instead of O(F) `memcmp` scans.
fn read_struct<F, T>(f: F&, v: T&) {
    visit_members(f) { key =>
        match key {
            const for <N, A> in fields<T> {
                N => {
                    enter_member(f, N);
                    read_value(f, v.A);
                    leave(f);
                },
            },
            _ => { unknown_member(f, key); },
        };
    };
}

// An enum's variant, spelled as the format does: a name alone for a variant
// without fields, and the name over the fields for one with.
fn read_enum<F, E>(f: F&, v: E&) {
    var scratch: u8[>..] = [];
    let name, unit = begin_variant(f, scratch);
    var known = false;
    const for <N, V> in variants<E> {
        if !known {
            var p = default<V>();
            var probe = default<E>();
            probe = p;
            let tag = spell(f, probe, N);
            if name == tag {
                known = true;
                var has_fields = false;
                const for <M, A> in fields<V> { has_fields = true; }
                if unit && has_fields { read_error(f, "a variant with fields is an object"); return; }
                if !unit {
                    enter_member(f, tag);
                    read_struct(f, p);
                    leave(f);
                }
                v = p;
            }
        }
    }
    if !known { read_error(f, "unknown variant"); return; }
    if !unit { end_variant(f, unit); }
}

fn ::read_value<F, E>(f: F&, v: E[>..]&) {
    v.clear();
    var i = 0;
    visit_elements(f) {
        enter_element(f, i);
        var e = default<E>();
        read_value(f, e);
        leave(f);
        v.push(e);
        i++;
    };
}

fn write_struct<F, T>(f: F&, v: T&) {
    begin_object(f);
    var first = true;
    const for <N, A> in fields<T> {
        begin_member(f, N, first);
        first = false;
        write_value(f, v.A);
    }
    end_object(f);
}

fn write_enum<F, E>(f: F&, v: E&) {
    match v {
        const for <N, V> in variants<E> {
            V p => write_variant(f, spell(f, v, N), p),
        },
    }
}

fn write_variant<F, V>(f: F&, tag: u8[:], p: V&) {
    var has_fields = false;
    const for <M, A> in fields<V> { has_fields = true; }
    if !has_fields { write_unit(f, tag); return; }
    begin_tagged(f, tag);
    write_struct(f, p);
    end_tagged(f);
}

fn write_elements<F, E>(f: F&, v: E[:]) {
    begin_array(f);
    for e, i in v {
        begin_element(f, i == 0);
        write_value(f, e);
    }
    end_array(f);
}

fn ::write_value<F, E>(f: F&, v: E[>..]&) { derive::write_elements(f, v); }
fn ::write_value<F, E>(f: F&, v: E[:]) { derive::write_elements(f, v); }

// 53C-DST-LAW-SYNERGY: Zero-alloc boundary-biased arbitrary value generators (`derive::arb_struct<T>`,
// `derive::arb_enum<E>`, `derive::arb_any<T>`) walking `fields<T>` & `variants<E>` at compile time.
fn arb_next(rng: u64&) -> u64 {
    rng = rng + 0x9E3779B97F4A7C15;
    return mix64(rng);
}

fn ::arb_value(rng: u64&, v: bool&) { v = (derive::arb_next(rng) & 1) != 0; }

fn ::arb_value(rng: u64&, v: u8&) {
    let r = derive::arb_next(rng);
    let b: u8[6] = [0, 1, 0x7F, 0x80, 0xFE, 0xFF];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { (r >> 8) as! u8 };
}

fn ::arb_value(rng: u64&, v: u16&) {
    let r = derive::arb_next(rng);
    let b: u16[6] = [0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { (r >> 8) as! u16 };
}

fn ::arb_value(rng: u64&, v: u32&) {
    let r = derive::arb_next(rng);
    let b: u32[6] = [0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { (r >> 8) as! u32 };
}

fn ::arb_value(rng: u64&, v: u64&) {
    let r = derive::arb_next(rng);
    let b: u64[6] = [0, 1, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { r };
}

fn ::arb_value(rng: u64&, v: i8&) {
    let r = derive::arb_next(rng);
    let b: i8[6] = [0, 1, -1, 127, -128, -127];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { (r >> 8) as! i8 };
}

fn ::arb_value(rng: u64&, v: i16&) {
    let r = derive::arb_next(rng);
    let b: i16[6] = [0, 1, -1, 32767, -32768, -32767];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { (r >> 8) as! i16 };
}

fn ::arb_value(rng: u64&, v: i32&) {
    let r = derive::arb_next(rng);
    let b: i32[6] = [0, 1, -1, 2147483647, -2147483648, -2147483647];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { (r >> 8) as! i32 };
}

fn ::arb_value(rng: u64&, v: i64&) {
    let r = derive::arb_next(rng);
    let b: i64[6] = [0, 1, -1, 9223372036854775807, -9223372036854775807 - 1, -9223372036854775807];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] } else { r as! i64 };
}

fn ::arb_value(rng: u64&, v: f32&) {
    let r = derive::arb_next(rng);
    let b: f32[6] = [0.0, 1.0, -1.0, 0.5, -1e6, 1e6];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] }
        else { ((((r >> 8) & 0xFFFF) as f32) / 32768.0 - 1.0) * 1024.0 };
}

fn ::arb_value(rng: u64&, v: f64&) {
    let r = derive::arb_next(rng);
    let b: f64[6] = [0.0, 1.0, -1.0, 0.5, -1e6, 1e6];
    v = if (r & 3) == 0 { b[((r >> 2) % 6) as i64] }
        else { ((((r >> 8) & 0xFFFFFF) as f64) / 8388608.0 - 1.0) * 1024.0 };
}

fn ::arb_value(rng: u64&, v: U128&) {
    let r = derive::arb_next(rng);
    if (r & 3) == 0 {
        let b: U128[6] = [
            U128 { lo: 0, hi: 0 }, U128 { lo: 1, hi: 0 }, U128 { lo: 0xFFFFFFFFFFFFFFFF, hi: 0 },
            U128 { lo: 0, hi: 1 }, U128 { lo: 0xFFFFFFFFFFFFFFFE, hi: 0xFFFFFFFFFFFFFFFF },
            U128 { lo: 0xFFFFFFFFFFFFFFFF, hi: 0xFFFFFFFFFFFFFFFF },
        ];
        v = b[((r >> 2) % 6) as i64];
    } else {
        v = U128 { lo: r, hi: derive::arb_next(rng) };
    }
}

fn ::arb_value(rng: u64&, v: u8[>..]&) {
    v.clear();
    let r = derive::arb_next(rng);
    let n: i64 = if (r & 7) == 0 { 0 } else if (r & 7) == 1 { 1 } else { ((r >> 3) % 33) as i64 };
    for _ in 0..n {
        var b: u8 = 0;
        ::arb_value(rng, b);
        v.push(b);
    }
}

fn arb_struct<T>(rng: u64&, v: T&) {
    const for <_, A> in fields<T> {
        arb_any(rng, v.A);
    }
}

fn arb_enum<E>(rng: u64&, v: E&) {
    var n_vars: i64 = 0;
    const for <VN, VV> in variants<E> { n_vars += 1; }
    if n_vars <= 0 { return; }
    let pick = (arb_next(rng) % (n_vars as! u64)) as i64;
    var idx: i64 = 0;
    const for <VN, V> in variants<E> {
        if idx == pick {
            var p = default<V>();
            arb_struct(rng, p);
            v = p;
        }
        idx += 1;
    }
}

fn arb_any<T>(rng: u64&, v: T&) {
    const if same<T, bool> || same<T, i8> || same<T, i16> || same<T, i32> || same<T, i64> ||
             same<T, u8> || same<T, u16> || same<T, u32> || same<T, u64> ||
             same<T, f32> || same<T, f64> || same<T, U128> || same<T, u8[>..]> {
        ::arb_value(rng, v);
    } else const if is_struct<T> {
        arb_struct(rng, v);
    } else const if is_enum<T> {
        arb_enum(rng, v);
    } else const if is_array<T> {
        for i in 0..v.len { arb_any(rng, v[i]); }
    } else {
        ::arb_value(rng, v);
    }
}
