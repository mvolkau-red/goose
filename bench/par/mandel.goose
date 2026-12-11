// Mandelbrot iteration counts, one i32 per pixel of a 1536 x 1536 grid, rows as one array, on the
// compute-bound side of the pool: the cost per element varies by 1000x across the set. Prints the
// pass's wall time in ms and a checksum.
import os;

fn count(out: i32[>..]&, w: i64) {
    par for i in out.len {
        let cx = (i % w) * 3.0 / w - 2.0;
        let cy = (i / w) * 2.5 / w - 1.25;
        var x = 0.0;
        var y = 0.0;
        var k: i32 = 0;
        while k < 2000 && x * x + y * y <= 4.0 {
            let nx = x * x - y * y + cx;
            y = 2.0 * x * y + cy;
            x = nx;
            k++;
        }
        out[i] = k;
    }
}

fn main() {
    let w = 1536;
    var out: i32[>..] = [];
    for i in w * w { out.push(0); }
    let t0 = clock();
    count(out, w);
    let t1 = clock();
    var s = 0;
    for i in w * w { s += out[i]; }
    print((t1 - t0) * 1000.0, " ms, checksum ", s);
}
