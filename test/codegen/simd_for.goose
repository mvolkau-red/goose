// runtime-debug
// simd for: the iterations are independent, which the compiler checks (the rules of par for)
// and tells the C compiler, so that it need not prove it or guard the loop against aliasing.
// The program computes what the same loop written as `for` computes.

fn scale(out: f32[>..]&, xs: f32[>..]&, k: f32) {
    assert(out.len == xs.len);
    simd for i in xs.len { out[i] = xs[i] * k + 1.0; }
}

fn clamp(xs: i64[:]) {
    simd for &x in xs {
        if x < 0 { x = 0; }
        if x > 100 { x = 100; }
    }
}

fn offsets(dst: i64[>..]&, src: i64[>..]&) {
    simd for i in 1..src.len - 1 { dst[i] = src[i - 1] + src[i + 1]; }
}

struct V { a: i32, b: i32 }

fn swap(vs: V[>..]&) {
    simd for i in vs.len {
        let t = vs[i].a;
        vs[i].a = vs[i].b;
        vs[i].b = t;
    }
}

fn main() {
    var xs: f32[>..] = [];
    var out: f32[>..] = [];
    for i in 1000 { xs.push(i); out.push(0.0); }
    scale(out, xs, 2.0);
    assert(out[0] == 1.0 && out[10] == 21.0 && out[999] == 1999.0);

    var c: i64[>..] = [];
    for i in 300 { c.push(i - 100); }
    clamp(c[..]);
    assert(c[0] == 0 && c[100] == 0 && c[101] == 1 && c[200] == 100 && c[299] == 100);

    var a: i64[>..] = [];
    var b: i64[>..] = [];
    for i in 64 { a.push(i); b.push(0); }
    offsets(b, a);
    assert(b[0] == 0 && b[1] == 2 && b[2] == 4 && b[62] == 124 && b[63] == 0);

    var vs: V[>..] = [];
    for i: i32 in 0..100 { vs.push(V { a: i, b: 2 * i }); }
    swap(vs);
    assert(vs[7].a == 14 && vs[7].b == 7);
    print("simd for: ok");
}
