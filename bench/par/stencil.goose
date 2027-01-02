// A three-point stencil over 16 M i64, 20 passes, ping-ponging two arrays: each element
// costs three loads, two adds, a division by 3 and a store. Prints the passes' wall time in
// ms and a checksum.
import os;

fn step(dst: distinct i64[>..]&, src: i64[>..]&) {
    par for i in 1..src.len - 1 { dst[i] = (src[i - 1] + src[i] + src[i + 1]) / 3; }
}

fn main() {
    let n = 16 * 1024 * 1024;
    var a: i64[>..] = [];
    var b: i64[>..] = [];
    for i in n { a.push(i * 2654435761 % 1000003); b.push(0); }
    let t0 = clock();
    for p in 10 { step(b, a); step(a, b); }
    let t1 = clock();
    var s = 0;
    for i in n { s += a[i]; }
    print((t1 - t0) * 1000.0, " ms, checksum ", s);
}
