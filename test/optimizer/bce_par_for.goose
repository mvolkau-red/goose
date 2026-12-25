// Chunk-sound BCE fact propagation into par for thunks.
// Every annotation is verified by `goose --bce-test`.

fn add_arrays(out: distinct i64[>..]&, a: const i64[:], b: const i64[:]) {
    assert(a.len == out.len && b.len == out.len);
    par simd for i in out.len {
        out[i] = a[i] + b[i];                 // bce:elide
    }
}

fn scaled_range(out: distinct i64[>..]&, a: const i64[:], n: i64) {
    assert(n >= 0 && n <= out.len && n <= a.len);
    par for i in 0..n {
        out[i] = a[i] * 3;                    // bce:elide
    }
}

fn shifted_window(out: distinct i64[>..]&, a: const i64[:]) {
    assert(a.len == out.len);
    par for i in 1..out.len {
        out[i] = a[i - 1] + a[i];             // bce:elide
    }
}

fn by_ref_iter(out: distinct i64[>..]&, a: const i64[:]) {
    assert(a.len == out.len);
    par for &x, i in out {
        x = a[i] + 1;                         // bce:elide
    }
}

fn par_reduce_dot(a: const i64[:], b: const i64[:]) -> i64 {
    assert(a.len == b.len);
    var acc: i64 = 0;
    par simd for i in a.len {
        acc += a[i] * b[i];                   // bce:elide
    }
    return acc;
}

// Soundness: an unrelated array whose length is NOT proven >= out.len must
// keep its bounds check inside the par thunk (called with two different lengths).
fn unproved_len(out: distinct i64[>..]&, other: const i64[:]) {
    par for i in out.len {
        let v = other[i];                     // bce:keep
        out[i] = v;                           // bce:elide
    }
}

// Soundness: upper bound on `from` (0) must NOT leak to `__lo`, so `i + 1`
// inside `par for i in 0..out.len - 1` is proven ONLY because `__hi <= out.len - 1`,
// whereas `a[i]` inside `par for i in 0..k` with unknown `k` stays checked.
fn tail_elide_and_keep(out: distinct i64[>..]&, a: const i64[:], n_box: const i64[:]) {
    assert(a.len == out.len);
    if out.len >= 2 {
        par for i in 0..out.len - 1 {
            out[i] = a[i + 1];                // bce:elide
        }
    }
    let k = n_box[0];
    par for i in 0..k {
        let v = a[i];                         // bce:keep
        out[i] = v;                           // bce:elide
    }
}

fn main() {
    let n = 4096;
    var a: i64[>..] = [];
    var b: i64[>..] = [];
    var out: i64[>..] = [];
    for i in n {
        a.push(i + 1);
        b.push(i * 2);
        out.push(0);
    }
    add_arrays(out, a, b);
    print(out[0], " ", out[n - 1]);

    scaled_range(out, a, 1000);
    print(out[0], " ", out[999]);

    shifted_window(out, a);
    print(out[1], " ", out[n - 1]);

    by_ref_iter(out, a);
    print(out[0], " ", out[n - 1]);

    print(par_reduce_dot(a, b));

    let n_box: i64[1] = [10];
    let other_len: i64[1] = [n];
    unproved_len(out, b[0..other_len[0]]);
    print(out[0], " ", out[n - 1]);

    tail_elide_and_keep(out, a, n_box);
    print(out[0], " ", out[9], " ", out[n - 2]);
}
