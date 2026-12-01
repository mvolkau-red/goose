// Rows of an array of a columns struct by value: a loop over the rows, array
// literals, copy, printing, and the array passed by value (spec 3.4).
import std;

columns struct Row { id: u32, tag: u8[2], w: f64 }

fn row(i: i64) -> Row { Row { i as u32, [97, 98], i * 0.5 } }

// By value: the parameter is a copy the callee owns and may grow.
fn doubled(xs: Row[>..<]) -> i64 {
    xs.push(Row { 99, [99, 99], 9.0 });
    var s: i64 = 0;
    for r in xs { s += r.id as i64 * 2; }
    return s;
}

fn total(xs: Row[>..<]&) -> f64 {
    var s = 0.0;
    for r, i in xs { s += r.w + i; }
    return s;
}

fn main() {
    var xs: Row[>..<] = [row(1), row(2), Row { 3, [120, 121], 7.5 }];
    print(xs.len, " ", xs[2]);
    print(xs);
    for r in xs { print(r.id, " ", r.tag, " ", r.w); }
    print(total(xs));

    var filled: Row[>..<] = [Row { 5, [65, 66], 1.5 }; 4];
    print(filled.len, " ", filled[3], " ", filled.id[0]);
    xs.append([row(7), row(8)]);                     // a literal of rows
    xs.append(filled);                               // another array
    print(xs.len, " ", xs[4], " ", xs[8]);

    var c = copy(xs);                                // a fresh array of the same rows
    c.push(row(40));
    c[0].id = 1000;
    print(xs.len, " ", c.len, " ", xs[0].id, " ", c[0].id, " ", c[c.len - 1]);
    var sum: u64 = 0;
    for r in c { sum += r.id; }
    print(sum);

    print(doubled(copy(xs)), " ", xs.len);             // the callee's copy grew, not xs
    print(doubled(make()), " ", xs.len);               // a result passed on

    var none: Row[>..<] = [];
    print(none, " ", none.len);
    for r in none { print("never"); }
}

fn make() -> Row[>..<] {
    var m: Row[>..<] = [row(5), row(6)];
    return m;
}
