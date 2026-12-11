// `..base` struct update syntax: value base, reference base, single evaluation
// of rvalue base, generic inference from base, nested structs, and `own` moves.
struct Point { x: i64, y: i64, z: i64 }

struct Box<T> { a: T, b: T }

struct Node { p: Point, tag: u8 }

var calls = 0;
fn make_point() -> Point {
    calls += 1;
    return Point { x: 10, y: 20, z: 30 };
}

fn shift_x(p: Point&, dx: i64) -> Point {
    return Point { x: p.x + dx, ..p };
}

fn copy_const(p: const Point&) -> Point {
    return Point { z: 99, ..p };
}

struct LinearItem { handle: linear i64?, label: i64 }

trusted fn make_linear(x: i64&) -> linear i64? { return x; }
trusted fn drop_linear(h: linear i64?) -> i64 {
    if h { return h; }
    return -1;
}

fn main() {
    let p = Point { x: 1, y: 2, z: 3 };
    let q = Point { y: 20, ..p };
    print(q.x, " ", q.y, " ", q.z);

    // Single evaluation of side-effecting rvalue base.
    let r = Point { x: 100, ..make_point() };
    print(r.x, " ", r.y, " ", r.z, " ", calls);

    // Reference base (zero-copy borrow of p) and const reference base.
    let s = shift_x(p, 5);
    let t = copy_const(p);
    print(s.x, " ", s.y, " ", s.z, " ", t.x, " ", t.y, " ", t.z);

    // Full copy (`Point { ..p }`) and generic type inference from base.
    let c = Point { ..p };
    let b1 = Box<i64> { a: 7, b: 8 };
    let b2 = Box { a: 70, ..b1 };
    print(c.x, " ", c.y, " ", c.z, " ", b2.a, " ", b2.b);

    // Nested struct update.
    let n1 = Node { p: p, tag: 1 };
    let n2 = Node { p: Point { z: 42, ..n1.p }, ..n1 };
    print(n2.p.x, " ", n2.p.y, " ", n2.p.z, " ", n2.tag);

    // Move semantics with `linear` fields: explicit `take()` moves the handle while `..base` copies plain fields.
    var slot = 55;
    var o1 = LinearItem { handle: make_linear(slot), label: 1 };
    var o2 = LinearItem { handle: take(o1.handle), label: 2, ..o1 };
    print(drop_linear(take(o2.handle)), " ", o2.label);
}
