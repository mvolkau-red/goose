// An array of a `soa struct` keeps each field in a column of its own in
// the one region the array owns (docs/design/soa_structs.md). Every member
// on a local, through a reference, on a global, as the tail of a struct, as a
// result, and in a generic function.
import std;

soa struct Row { id: u32, name: u8[3], pos: f64 }
soa struct Pair<A, B> { a: A, b: B }
struct E {}

struct Table {
    count: i64       = 0,
    rows:  Row[>..<] = [],
}

var global_rows: Row[>..<] = [];

// `soa` is a keyword only before `struct`: elsewhere it is a name.
fn soa(n: i64) -> i64 { let soa = n * 2; soa }

fn row(i: i64) -> Row { Row { i as u32, [(i % 26 + 97) as u8, 120, 121], i * 0.5 } }

// Grows through a reference, and reads and writes single columns.
fn fill(xs: Row[>..<]&, n: i64) {
    for i in n { xs.push(row(i)); }
}

fn total(xs: Row[>..<]&) -> f64 {
    var s = 0.0;
    for p in xs.pos { s += p; }
    return s;
}

fn scale(xs: Row[>..<]&, k: f64) {
    for &p in xs.pos { p *= k; }
}

fn sum_ids(ids: u32[:]) -> u64 {
    var s: u64 = 0;
    for x in ids { s += x; }
    return s;
}

// A result: the callee's local is built where the caller wants it.
fn make(n: i64) -> Row[>..<] {
    var xs: Row[>..<] = [];
    fill(xs, n);
    return xs;
}

fn make_table(n: i64) -> Table {
    var t = Table {};
    fill(t.rows, n);
    t.count = n;
    return t;
}

// Generic over the types of the columns.
fn firsts<A, B>(xs: Pair<A, B>[>..<]&) -> Pair<A, B> { return xs[0]; }

fn main() {
    var xs: Row[>..<] = [];
    fill(xs, 5);
    print(xs.len, " ", xs.id.len, " ", xs.pos.len);          // 5 5 5
    print(xs[2], " ", xs[2].id, " ", xs.pos[2], " ", xs.name[3][0]);
    print(total(xs), " ", sum_ids(xs.id));                    // 5 and 10
    scale(xs, 2.0);
    print(total(xs));
    xs[1] = Row { 100, [65, 66, 67], 1.25 };                  // a whole row
    xs[3].id = 7;                                             // one field
    xs.name[4][2] = 33;
    print(xs[1], " ", xs[3].id, " ", xs[4].name);
    let last = xs.pop();                                      // a row by value
    print(last, " ", xs.len);
    xs.resize(8, Row { 1, [97, 98, 99], 2.5 });                  // grow: every column filled
    print(xs.len, " ", xs[7], " ", xs.id[5]);
    xs.resize(2);
    print(xs.len, " ", total(xs));
    xs.pop_n(1);
    var ys: Row[>..<] = [];
    fill(ys, 3);
    xs.append(ys);                                            // from another soa array
    print(xs.len, " ", xs[3].pos, " ", sum_ids(xs.id));
    xs.clear();
    print(xs.len);

    // A column is a slice: any slice function takes it.
    var zs = make(6);
    sort(zs.id) { a, b => a > b };                            // in place, by the column alone
    print(zs.id[0], " ", zs.id[5], " ", zs.pos[0]);
    let t = make_table(4);
    print(t.count, " ", t.rows.len, " ", t.rows[3].id, " ", sum_ids(t.rows.id));

    // Globals.
    fill(global_rows, 3);
    global_rows.push(row(9));
    print(global_rows.len, " ", global_rows[3].name, " ", total(global_rows));

    // Generic columns, one with no bytes: a set's slot is its key alone.
    var ps: Pair<u64, E>[>..<] = [];
    ps.push(Pair<u64, E> { 5, E {} });
    ps.push(Pair<u64, E> { 6, E {} });
    print(ps.len, " ", ps.a[1], " ", ps[0]);
    var qs: Pair<i16, f32>[>..<] = [];
    qs.push(Pair<i16, f32> { -4, 1.5 });
    print(firsts(qs), " ", qs.b[0]);
    print(soa(3));
}
