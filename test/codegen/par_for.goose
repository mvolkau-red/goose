// runtime-debug
// par for: the chunks run on the thread pool (GOOSE_THREADS threads, the machine's by default),
// and what the program computes is what the same loop written as `for` computes. Under
// TinyCC and at GOOSE_THREADS=1 the chunks run in turn on the calling thread.

struct P { x: f32, y: f32, n: i32 }

fn helper(i: i64) -> i64 { if i % 3 == 0 { i * 2 } else { i + 1 } }

fn saxpy(y: distinct f32[>..]&, x: f32[>..]&, a: f32) {
    par for &v, i in y { v = a * x[i] + v; }
}

fn saxpy_seq(y: f32[>..]&, x: f32[>..]&, a: f32) {
    for i in y.len { y[i] = a * x[i] + y[i]; }
}

fn table(out: distinct i64[>..]&, xs: i64[>..]&) {
    par for i in xs.len { out[i] = xs[i] * xs[i] + helper(i); }
}

fn stencil(dst: distinct i64[>..]&, src: i64[>..]&) {
    par for i in 1..src.len - 1 { dst[i] = (src[i - 1] + src[i] + src[i + 1]) / 3; }
}

fn bump(ps: P[>..]&, dx: f32) {
    par for i in ps.len {
        ps[i].x = ps[i].x + dx;
        ps[i].y = ps[i].x * 2.0;
        ps[i].n += 1;
    }
}

fn skip_odd(out: i64[>..]&) {
    par for i in out.len {
        if i % 2 == 1 { continue; }
        var t = 0;
        for k in 4 { t += k * i; }
        out[i] = t;
    }
}

fn slices(dst: distinct i64[:], src: const i64[:]) {
    par for i in dst.len { dst[i] = src[i] + 1; }
}

fn empty(out: i64[>..]&) {
    par for i in 0 { out[i] = 1; }
    par for i in 5..5 { out[i] = 1; }
    par for i in 1..2 { out[i] = 7; }
}

fn main() {
    let n = 100003;   // Not a multiple of any chunk edge.
    var xs: f32[>..] = [];
    var ys: f32[>..] = [];
    var want: f32[>..] = [];
    for i in n { xs.push(i); ys.push(1.0); want.push(1.0); }
    for pass in 3 { saxpy(ys, xs, 0.5); saxpy_seq(want, xs, 0.5); }
    for i in n { assert(ys[i] == want[i]); }

    var a: i64[>..] = [];
    var b: i64[>..] = [];
    for i in n { a.push(i - 50000); b.push(0); }
    table(b, a);
    for i in n { assert(b[i] == a[i] * a[i] + helper(i)); }

    var c: i64[>..] = [];
    for i in n { c.push(-1); }
    stencil(c, b);
    assert(c[0] == -1 && c[n - 1] == -1);
    for i in 1..n - 1 { assert(c[i] == (b[i - 1] + b[i] + b[i + 1]) / 3); }

    var ps: P[>..] = [];
    for i in 1000 { ps.push(P { x: i, y: 0.0, n: 0 }); }
    bump(ps, 0.5);
    bump(ps, 0.5);
    for i in 1000 {
        let fx: f32 = i;
        assert(ps[i].x == fx + 1.0 && ps[i].y == (fx + 1.0) * 2.0 && ps[i].n == 2);
    }

    var o: i64[>..] = [];
    for i in 5000 { o.push(-1); }
    skip_odd(o);
    for i in 5000 { assert(o[i] == (if i % 2 == 1 { -1 } else { 6 * i })); }

    var s: i64[>..] = [];
    var t: i64[>..] = [];
    for i in 1000 { s.push(i); t.push(0); }
    slices(t[..], s[..]);
    for i in 1000 { assert(t[i] == i + 1); }

    var e: i64[>..] = [0, 0, 0];
    empty(e);
    assert(e[0] == 0 && e[1] == 7 && e[2] == 0);
    print("par for: ok");
}
