// runtime-debug
// A loop is told its iterations are independent (GS_IVDEP) and a slice parameter is
// `restrict` only where the call sites keep its storage apart from every other
// array the code touches. Every call below that does keep them apart gives the
// vectorized answer; every call that does not must give the sequential one,
// which a wrong hint would break (a vectorized prefix loop reads stale elements).

fn shift(dst: i64[>..]&, src: i64[>..]&) {
    for i in 1..dst.len { dst[i] = src[i - 1] + 1; }
}

fn blur(dst: i64[>..]&, src: i64[>..]&) {
    for i in 1..src.len - 1 { dst[i] = (src[i - 1] + src[i] * 2 + src[i + 1]) >> 2; }
}

fn add(dst: i64[:], a: const i64[:], b: const i64[:]) {
    for i in dst.len { dst[i] = a[i] + b[i]; }
}

fn scale(xs: f32[:], s: f32) {
    for &x in xs { x = x * s; }
}

var src: f32[>..] = [];
type Ix = u32 in src;
var idx: Ix[>..] = [];

fn gather(out: f32[>..]&) {
    for i in out.len { out[i] = src[idx[i]]; }
}

fn main() {
    // Two arrays: independent iterations.
    var a: i64[>..] = [];
    var b: i64[>..] = [];
    for i in 100 { a.push(0); b.push(i * 3); }
    shift(a, b);
    assert(a[0] == 0 && a[1] == 1 && a[2] == 4 && a[99] == 295);
    // The same array twice: each element reads the one the last iteration wrote.
    var c: i64[>..] = [];
    for i in 100 { c.push(0); }
    shift(c, c);
    for i in 100 { assert(c[i] == i); }

    // A stencil whose destination is its source.
    var p: i64[>..] = [];
    var q: i64[>..] = [];
    for i in 64 { p.push(i); q.push(0); }
    blur(q, p);
    assert(q[1] == 1 && q[2] == 2 && q[62] == 62);
    var w: i64[>..] = [];
    for i in 64 { w.push(if i == 0 { 200 } else { 0 }); }
    blur(w, w);
    // in place: w[1] = (200 + 0 + 0) >> 2 = 50, w[2] = (50 + 0 + 0) >> 2 = 12, w[3] = 3, w[4] = 0
    assert(w[1] == 50 && w[2] == 12 && w[3] == 3 && w[4] == 0);

    // Slices: apart, then overlapping ones of one array.
    var x: i64[>..] = [1, 2, 3, 4, 5, 6, 7, 8];
    var y: i64[>..] = [10, 20, 30, 40, 50, 60, 70, 80];
    var z: i64[>..] = [0, 0, 0, 0, 0, 0, 0, 0];
    add(z[..], x[..], y[..]);
    assert(z[0] == 11 && z[7] == 88);
    var v: i64[>..] = [1, 0, 0, 0, 0, 0, 0, 0, 0];
    add(v[1..], v[..8], v[..8]);
    // v[i + 1] = v[i] + v[i]
    assert(v[1] == 2 && v[4] == 16 && v[8] == 256);

    var f: f32[>..] = [1.0, 2.0, 3.0, 4.0];
    scale(f[..], 0.5);
    assert(f[0] == 0.5 && f[3] == 2.0);

    // An index type that keeps the gather's check away.
    for i in 1000 { src.push(i); }
    for i in 1000 { idx.push((i * 7 % 1000) as Ix); }
    var o: f32[>..] = [];
    for i in 1000 { o.push(0.0); }
    gather(o);
    assert(o[3] == 21.0 && o[143] == 1.0);
    print("loop independence: ok");
}
