// Bounds-check elimination on an array of a columns struct: its columns have
// one length, so one check against it covers every column and every row
// access (docs/design/multi_column.md). Each annotated line is verified by
// `goose --bce-test`, as in bce.goose.
columns struct P { a: u32, b: u32, c: f64 }

fn read(xs: P[>..<]&, i: i64) -> f64 {
    let a = xs.a[i];                          // bce:keep
    let b = xs.b[i];                          // bce:elide
    let c = xs.c[i];                          // bce:elide
    return a + b + c;
}

fn read_row(xs: P[>..<]&, i: i64) -> u32 {
    let r = xs[i];                            // bce:keep
    let s = xs.a[i] + xs[i].b;                // bce:elide
    return s + r.a;
}

fn row_first(xs: P[>..<]&, i: i64) -> f64 {
    let b = xs[i].b;                          // bce:keep
    return xs.c[i] + b;                       // bce:elide
}

fn guarded(xs: P[>..<]&, i: i64) -> f64 {
    if i < 0 || i >= xs.len { return 0.0; }
    xs.c[i] += 1.0;                           // bce:elide
    xs[i].b = 3;                              // bce:elide
    return xs.c[i] + xs.a[i];          // bce:elide
}

fn loop_columns(xs: P[>..<]&) -> f64 {
    var s = 0.0;
    for i in xs.len {
        s += xs.c[i] + xs.a[i];        // bce:elide
    }
    return s;
}

fn after_pop(xs: P[>..<]&, i: i64) -> u32 {
    if i < 0 || i >= xs.len { return 0; }
    xs.pop();
    return xs.a[i];                           // bce:keep
}

fn main() {
    var xs: P[>..<] = [];
    for i in 5 { xs.push(P { i as u32, 10 + i as u32, 0.5 }); }
    // Indices loaded from the array, which the analysis never follows.
    let i1: i64 = xs.a[1];
    let i2: i64 = xs.a[2];
    let i3: i64 = xs.a[3];
    let i4: i64 = xs.a[4];
    print(read(xs, i2), " ", read_row(xs, i3), " ", row_first(xs, i1), " ", guarded(xs, i4));
    print(guarded(xs, i4 + 5), " ", loop_columns(xs), " ", after_pop(xs, i3));
}
