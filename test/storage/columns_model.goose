// runtime-debug: an array of a columns struct against one plain array per
// column. Random pushes, row stores, field stores, pops, shrinks, grows with
// a fill row, clears and appends of a second columns array, with every
// column and every row compared with the model after each step, and the
// length checked as it goes.
import std;

columns struct Row { a: i64, b: u8, c: f64, d: u8[3], e: u16 }

fn rowof(k: i64) -> Row {
    Row { k * 7, (k % 251) as u8, k / 4.0, [(k % 5) as u8, 1, 2], (k % 1000) as u16 }
}

root struct Model {
    a: i64[>..<]   = [],
    b: u8[>..<]    = [],
    c: f64[>..<]   = [],
    d: u8[3][>..<] = [],
    e: u16[>..<]   = [],
}

fn same(xs: Row[>..<]&, m: Model&) -> bool {
    if xs.len != m.a.len || xs.a.len != xs.len || xs.e.len != xs.len { return false; }
    for i in xs.len {
        if xs.a[i] != m.a[i] || xs.b[i] != m.b[i] || xs.c[i] != m.c[i] || xs.e[i] != m.e[i] {
            return false;
        }
        if xs.d[i] != m.d[i] { return false; }
        let r = xs[i];
        if r.a != m.a[i] || r.b != m.b[i] || r.c != m.c[i] || r.d != m.d[i] || r.e != m.e[i] {
            return false;
        }
    }
    return true;
}

fn model_push(m: Model&, r: Row) {
    m.a.push(r.a);
    m.b.push(r.b);
    m.c.push(r.c);
    m.d.push(r.d);
    m.e.push(r.e);
}

fn model_set(m: Model&, i: i64, r: Row) {
    m.a[i] = r.a;
    m.b[i] = r.b;
    m.c[i] = r.c;
    m.d[i] = r.d;
    m.e[i] = r.e;
}

fn model_resize(m: Model&, n: i64) {
    m.a.resize(n);
    m.b.resize(n);
    m.c.resize(n);
    m.d.resize(n);
    m.e.resize(n);
}

fn model_clear(m: Model&) {
    m.a.clear();
    m.b.clear();
    m.c.clear();
    m.d.clear();
    m.e.clear();
}

fn run(rounds: i64, seed: u64) -> bool {
    var xs:    Row[>..<] = [];
    var other: Row[>..<] = [];
    var m = Model {};
    var r = rng { seed };
    for step in rounds {
        let op = r.rand_int(100);
        let k = r.rand_int(1000);
        if op < 30 {
            xs.push(rowof(k));
            model_push(m, rowof(k));
        } else if op < 38 && xs.len > 0 {
            let i = r.rand_int(xs.len);
            xs[i] = rowof(k);
            model_set(m, i, rowof(k));
        } else if op < 46 && xs.len > 0 {
            let i = r.rand_int(xs.len);
            xs[i].a = k;
            m.a[i] = k;
            xs.c[i] += 1.0;
            m.c[i] += 1.0;
            xs[i].d[1] = 9;
            m.d[i][1] = 9;
        } else if op < 56 && xs.len > 0 {
            let got = xs.pop();
            let want = Row { m.a.pop(), m.b.pop(), m.c.pop(), m.d.pop(), m.e.pop() };
            if got.a != want.a || got.b != want.b || got.c != want.c || got.d != want.d ||
               got.e != want.e {
                return false;
            }
        } else if op < 62 && xs.len > 0 {
            let n = r.rand_int(xs.len + 1);
            xs.resize(n);
            model_resize(m, n);
        } else if op < 72 {
            let n = xs.len + r.rand_int(40);
            let fill = rowof(k);
            xs.resize(n, fill);
            while m.a.len < n { model_push(m, fill); }
        } else if op < 76 && xs.len > 0 {
            let n = r.rand_int(xs.len + 1);
            xs.pop_n(n);
            model_resize(m, xs.len);
        } else if op < 80 {
            xs.clear();
            model_clear(m);
        } else if op < 90 {
            // The second array is built and appended whole.
            other.clear();
            for j in r.rand_int(20) { other.push(rowof(k + j)); }
            xs.append(other);
            for j in other.len { model_push(m, rowof(k + j)); }
        } else {
            // Writes through a column slice, and through a function.
            for &v in xs.a { v += 1; }
            for i in m.a.len { m.a[i] += 1; }
            for &v in xs.e { v = (v + 3) % 1000; }
            for i in m.e.len { m.e[i] = (m.e[i] + 3) % 1000; }
        }
        if !same(xs, m) { return false; }
    }
    return true;
}

fn main() {
    var ok = true;
    for seed in 1..9 {
        if !run(400, seed as u64 * 7919) { ok = false; print("differs, seed ", seed); }
    }
    print(ok);
}
