// A struct with no bytes of its own takes none as a field (spec §3.4): the
// value of its own is the one byte C gives it, a field of that type has no C
// member, and every path through the field reads the value and stores
// nothing. Arrays of it keep the byte.
struct E {}
struct Pair { a: u64, e: E, b: u8 }
struct Twice { e: E, f: E }                     // no bytes, though two fields
struct Outer { x: i32, t: Twice, y: i32 }
struct Slot<K, V> { key: K, val: V }
enum Shape { Dot { e: E }, Line { e: E, len: i32 }, Empty }

fn bump(p: Pair&) { p.a += 1; p.e = E {}; p.b += 2; }
fn take(e: E&) -> E { return e; }

fn main() {
    // Sizes: the image of an array of structs is its element region.
    var ps: Pair[>..] = [];
    ps.push(Pair { 1, E {}, 2 });
    ps.push(Pair { a: 3, e: E {}, b: 4 });
    print(bytes_of(ps).len);                    // 2 elements of 9 bytes
    var ss: Slot<u64, E>[>..] = [];
    ss.push(Slot<u64, E> { 7, E {} });
    print(bytes_of(ss).len);                    // 8 bytes, as the key alone
    var os: Outer[>..] = [];
    os.push(Outer { 5, Twice { E {}, E {} }, 6 });
    print(bytes_of(os).len);                    // 8 bytes: Twice takes none
    var es: E[>..] = [];
    es.push(E {});
    print(bytes_of(es).len);                    // as an element it keeps its byte

    // Paths through the field.
    var p = Pair { 10, E {}, 20 };
    bump(p);
    print(p.a, " ", p.b, " ", p.e);
    let r = take(p.e);
    print(r == p.e, " ", p.e == E {});
    p.e = r;
    let q = p;                                  // copy of the whole struct
    print(q == p, " ", q);
    var o = Outer { 1, Twice { E {}, E {} }, 2 };
    o.t.f = E {};
    print(o.x + o.y, " ", o.t);
    print(copy(ps[1]), " ", ps[0] == ps[1], " ", ps[1] == Pair { 3, E {}, 4 });

    // A variant payload field.
    var shapes: Shape[>..] = [];
    shapes.push(Shape.Dot { E {} });
    shapes.push(Shape.Line { E {}, 3 });
    shapes.push(Shape.Empty);
    var n = 0;
    for s in shapes {
        match s {
            Dot d => { n += 1; print("dot ", d.e); },
            Line l => { n += l.len; print("line ", l.len); },
            Empty => { print("empty"); },
        }
    }
    print(n);
    var t: Shape[>..] = [];
    t.push(Shape.Line { E {}, 9 });
    print(bytes_of(t).len);

    // To bytes and back.
    let img = to_bytes(ps);
    let back, ok = from_bytes<Pair[>..]>(img);
    print(ok, " ", back.len, " ", back[1] == ps[1]);
}
