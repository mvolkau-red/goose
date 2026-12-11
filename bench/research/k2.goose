import std;
fn saxpy(y: f32[>..]&, x: f32[>..]&, a: f32) {
    for i in y.len { y[i] = a * x[i] + y[i]; }
}
fn fsum(xs: f32[>..]&) -> f32 {
    var t: f32 = 0.0;
    for v in xs { t += v; }
    return t;
}
fn clampneg(xs: i32[>..]&) {
    for &v in xs { if v < 0 { v = 0; } }
}
fn gather2(out: f32[>..]&, src: f32[>..]&, idx: i32[>..]&)
    requires idx.len == out.len
{
    for i in out.len { let j = idx[i]; if j >= 0 && j < src.len { out[i] = src[j]; } }
}
fn main() {
    var a: f32[>..] = [];
    var b: f32[>..] = [];
    var c: i32[>..] = [];
    for i in 100 { a.push(1.0); }
    for i in 50 { b.push(2.0); c.push(i as! i32 - 3); }
    saxpy(b, a, 2.0);
    saxpy(a, b, 2.0);
    clampneg(c);
    gather2(b, a, c);
    print(fsum(a), c[0], b[1]);
}
