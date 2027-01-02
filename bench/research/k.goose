import std;

// 1: saxpy, two parameters (possible alias)
fn saxpy(y: f32[>..]&, x: f32[>..]&, a: f32) {
    for i in y.len { y[i] = a * x[i] + y[i]; }
}
// 2: element loop by reference
fn scale(xs: f32[>..]&, s: f32) {
    for &v in xs { v = v * s; }
}
// 3: integer reduction
fn sum(xs: i32[>..]&) -> i32 {
    var t: i32 = 0;
    for v in xs { t += v; }
    return t;
}
// 4: stencil with offsets (bounds checks not trivially removable)
fn blur1(dst: u8[>..]&, src: u8[>..]&) {
    for i in 1..src.len - 1 {
        dst[i] = ((src[i - 1] as u16 + src[i] as u16 * 2 + src[i + 1] as u16) >> 2) as! u8;
    }
}
// 5: gather via index array
fn gather(out: f32[>..]&, src: f32[>..]&, idx: i32[>..]&) {
    for i in out.len { out[i] = src[idx[i]]; }
}

fn main() {
    let n = 1 << 20;
    var a: f32[>..] = [];
    var b: f32[>..] = [];
    var c: i32[>..] = [];
    var d: u8[>..] = [];
    var e: u8[>..] = [];
    for i in n { a.push(i as f32); b.push(1.0); c.push((i * 7 % n) as! i32); d.push(i as! u8); e.push(0); }
    saxpy(a, b, 2.0);
    scale(a, 0.5);
    blur1(e, d);
    var g: f32[>..] = [];
    for i in n { g.push(0.0); }
    gather(g, a, c);
    print(sum(c), a[5], e[3], g[9]);
}
