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

// A struct is an object, in any key order: a member that is not a field goes to
// `unknown_member`, and a field the text does not mention keeps the value it
// had in v. Uses compile-time `key.len` + first-byte pre-filtering so the C compiler
// lowers field dispatch into a length/byte jump table instead of O(F) `memcmp` scans.
fn read_struct<F, T>(f: F&, v: T&) {
    visit_members(f) { key =>
        var known = false;
        const for <N, A> in fields<T> {
            if !known && key.len == N.len && (N.len == 0 || key[0] == N[0]) && key == N {
                known = true;
                enter_member(f, N);
                read_value(f, v.A);
                leave(f);
            }
        }
        if !known { unknown_member(f, key); }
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
