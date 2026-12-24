// y = a * x + y over 32 M f32 (128 MB each), 20 passes: memory-bound, one load and one store
// per element. Prints the passes' wall time in ms and a checksum.
import os;

fn saxpy(y: distinct f32[>..]&, x: f32[>..]&, a: f32) {
    par for &v, i in y { v = a * x[i] + v; }
}

fn main() {
    let n = 32 * 1024 * 1024;
    var x: f32[>..] = [];
    var y: f32[>..] = [];
    for i in n { x.push(i % 1024); y.push(1.0); }
    let t0 = clock();
    for p in 20 { saxpy(y, x, 0.5); }
    let t1 = clock();
    var s: f64 = 0.0;
    for i in 1024 { s += y[i * 1000]; }
    print((t1 - t0) * 1000.0, " ms, checksum ", s);
}
