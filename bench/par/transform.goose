// The 128 MB transform of docs/design/child_threads.md 1.1: an i64 array read through an
// 8 MB lookup table, 20 passes. `par for` here, `for` in the sequential build (bench/par/run.py
// makes that one by replacing the words). Prints the passes' wall time in ms and a checksum.
import os;

fn pass(out: distinct i64[>..]&, xs: i64[>..]&, table: i64[>..]&, mask: i64) {
    par for i in xs.len { out[i] = table[xs[i] & mask] + (xs[i] >> 3); }
}

fn main() {
    let n = 16 * 1024 * 1024;
    let tn = 1024 * 1024;
    var xs: i64[>..] = [];
    var out: i64[>..] = [];
    var table: i64[>..] = [];
    for i in n { xs.push(i * 2654435761 % 1000003); out.push(0); }
    for i in tn { table.push(i * 7 + 1); }
    let t0 = clock();
    for p in 20 { pass(out, xs, table, tn - 1); }
    let t1 = clock();
    var s = 0;
    for i in n { s += out[i]; }
    print((t1 - t0) * 1000.0, " ms, checksum ", s);
}
