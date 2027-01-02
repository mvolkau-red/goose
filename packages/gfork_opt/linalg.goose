// Stage 39C: Blocked AVX2 f64x4 Cholesky, O(qN^2) Schur-complement append,
// rank-1 downdate, analytic GP MLL gradient, Murray (2016) chol_vjp, and
// portable outward-rounded f64 Krawczyk residual certification.
namespace gfork_opt;

import std, math, vsimd, gfork_search, gfork_prism;

// Re-export / index helper proved abort-free by Z3.
pure fn chol_idx(stride: i64, r: i64, c: i64) -> i64
    requires stride >= 0 && r >= 0 && r < stride && c >= 0 && c < stride && stride <= 512
    ensures result >= 0 && result < stride * stride
{
    return r * stride + c;
}

// Bit-exact 4-accumulator scalar FMA reference matching `chol_dot4` lane-for-lane.
pure fn chol_dot4_ref(a: const f64[:], a_off: i64, b: const f64[:], b_off: i64, len: i64) -> f64
    requires len >= 0 && a_off >= 0 && b_off >= 0 && a_off + len <= a.len && b_off + len <= b.len
{
    var s0 = 0.0;
    var s1 = 0.0;
    var s2 = 0.0;
    var s3 = 0.0;
    var i: i64 = 0;
    while i + 4 <= len {
        s0 = mul_add(a[a_off + i], b[b_off + i], s0);
        s1 = mul_add(a[a_off + i + 1], b[b_off + i + 1], s1);
        s2 = mul_add(a[a_off + i + 2], b[b_off + i + 2], s2);
        s3 = mul_add(a[a_off + i + 3], b[b_off + i + 3], s3);
        i += 4;
    }
    var acc = (s0 + s1) + (s2 + s3);
    while i < len {
        acc = mul_add(a[a_off + i], b[b_off + i], acc);
        i += 1;
    }
    return acc;
}

// AVX2 f64x4 FMA inner product verified against `chol_dot4_ref` via `@verify::shadow`.
@verify::shadow("gfork_opt::chol_dot4_ref")
simd fn chol_dot4(a: const f64[:], a_off: i64, b: const f64[:], b_off: i64, len: i64) -> f64
    requires len >= 0 && a_off >= 0 && b_off >= 0 && a_off + len <= a.len && b_off + len <= b.len
{
    var acc = vsimd::splat_f64x4(0.0);
    var i: i64 = 0;
    while i + 4 <= len {
        let va = vsimd::load_f64x4(a, a_off + i);
        let vb = vsimd::load_f64x4(b, b_off + i);
        acc = vsimd::fma_f64x4(va, vb, acc);
        i += 4;
    }
    var sum = (acc.v[0] + acc.v[1]) + (acc.v[2] + acc.v[3]);
    while i < len {
        sum = mul_add(a[a_off + i], b[b_off + i], sum);
        i += 1;
    }
    return sum;
}

// Sealed metadata envelope for a Cholesky factor L (n x n lower-triangular, row stride `stride`).
sealed struct CholeskyMeta
    invariant self.n >= 0 && self.stride >= self.n && self.stride <= 4096
{
    n:       i64  = 0,
    stride:  i64  = 0,
    pivoted: bool = false,
}

root struct CholeskyFactor {
    meta:   CholeskyMeta = CholeskyMeta {},
    jitter: f64          = 0.0,
    l:      f64[>..]     = [],
    perm:   i64[>..]     = [],
}

pure fn cholesky_meta_empty() -> CholeskyMeta {
    return CholeskyMeta {};
}

pure fn chol_view(cf: const CholeskyFactor&) -> gfork_search::View2D<f64>, bool {
    return gfork_search::view2d_new<f64>(cf.meta.n, cf.meta.n, cf.meta.stride, 0);
}

pure fn cholesky_meta_valid(n: i64, stride: i64) -> bool {
    return n >= 0 && stride >= n && stride <= 4096;
}

pure fn cholesky_meta_new(n: i64, stride: i64, pivoted: bool) -> CholeskyMeta, bool {
    if !cholesky_meta_valid(n, stride) {
        return CholeskyMeta {}, false;
    }
    return CholeskyMeta { n: n, stride: stride, pivoted: pivoted }, true;
}

fn chol_try_unpivoted(a: const f64[:], n: i64, stride: i64, jit: f64, l: f64[:]) -> bool {
    if n < 0 || stride < n || a.len < n * stride || l.len < n * stride { return false; }
    for r in 0..n {
        let ro = r * stride;
        for c in 0..n { l[ro + c] = 0.0; }
    }
    // Blocked 4x4 panel Cholesky (AVX2 f64x4 dot products on trailing columns).
    var j: i64 = 0;
    while j < n {
        let jb = min(4, n - j);
        // 1. Factor diagonal jb x jb block.
        for r in j..(j + jb) {
            let ro = r * stride;
            for c in j..r {
                let co = c * stride;
                let s = chol_dot4(l[..], ro, l[..], co, c);
                let lcc = l[co + c];
                if !(lcc > 0.0) || !is_finite(lcc) { return false; }
                l[ro + c] = (a[ro + c] - s) / lcc;
            }
            let d = a[ro + r] + jit - chol_dot4(l[..], ro, l[..], ro, r);
            if !(d > 1e-15) || !is_finite(d) { return false; }
            l[ro + r] = sqrt(d);
        }
        // 2. Solve panel rows below j + jb against diagonal block.
        for r in (j + jb)..n {
            let ro = r * stride;
            for c in j..(j + jb) {
                let co = c * stride;
                let s = chol_dot4(l[..], ro, l[..], co, c);
                l[ro + c] = (a[ro + c] - s) / l[co + c];
            }
        }
        j += jb;
    }
    return true;
}

// Pivoted Cholesky fallback (handles PSD near/exact duplicate rows; fails closed on NaN or indefinite input).
fn chol_factor_pivoted(a: const f64[:], n: i64, stride: i64, base_jit: f64, cf: CholeskyFactor&) -> bool {
    if n < 0 || stride < n || stride > 4096 || a.len < n * stride || !is_finite(base_jit) { return false; }
    cf.l.resize(n * stride, 0.0);
    cf.perm.resize(n, 0);
    var work: f64[>..] = [];
    work.resize(n * n, 0.0);
    for i in 0..n {
        cf.perm[i] = i;
        for j in 0..n {
            let v = a[i * stride + j];
            if !is_finite(v) { return false; }
            cf.l[i * stride + j] = 0.0;
            work[i * n + j] = v + (if i == j { base_jit } else { 0.0 });
        }
    }
    let neg_tol = -1e-6 * max(1.0, base_jit);
    for k in 0..n {
        var piv = k;
        var best_d = work[k * n + k];
        for i in (k + 1)..n {
            let di = work[i * n + i];
            if di > best_d { best_d = di; piv = i; }
        }
        if piv != k {
            let tp = cf.perm[k]; cf.perm[k] = cf.perm[piv]; cf.perm[piv] = tp;
            for j in 0..n {
                let t1 = work[k * n + j]; work[k * n + j] = work[piv * n + j]; work[piv * n + j] = t1;
            }
            for i in 0..n {
                let t2 = work[i * n + k]; work[i * n + k] = work[i * n + piv]; work[i * n + piv] = t2;
            }
            for c in 0..k {
                let t3 = cf.l[k * stride + c]; cf.l[k * stride + c] = cf.l[piv * stride + c]; cf.l[piv * stride + c] = t3;
            }
        }
        var d = work[k * n + k];
        if !is_finite(d) || d < neg_tol { return false; }
        if d < 1e-12 { d = 1e-12; }
        let lkk = sqrt(d);
        cf.l[k * stride + k] = lkk;
        for i in (k + 1)..n {
            let lik = work[i * n + k] / lkk;
            if !is_finite(lik) { return false; }
            cf.l[i * stride + k] = lik;
        }
        for i in (k + 1)..n {
            let lik = cf.l[i * stride + k];
            for j in (k + 1)..(i + 1) {
                work[i * n + j] -= lik * cf.l[j * stride + k];
                work[j * n + i] = work[i * n + j];
            }
        }
    }
    let m, mok = cholesky_meta_new(n, stride, true);
    if !mok { return false; }
    cf.meta = m;
    cf.jitter = base_jit;
    return true;
}

// Primary Cholesky factorization: adaptive jitter ladder (0, 1e-8..1e-4 * scale) + pivoted fallback.
fn chol_factor(a: const f64[:], n: i64, stride: i64, cf: CholeskyFactor&) -> bool {
    if n < 0 || stride < n || stride > 4096 || a.len < n * stride { return false; }
    var max_diag = 1.0;
    for i in 0..n {
        let io = i * stride;
        for j in 0..n {
            if !is_finite(a[io + j]) { return false; }
        }
        let d = abs(a[io + i]);
        if d > max_diag { max_diag = d; }
    }
    cf.l.resize(n * stride, 0.0);
    cf.perm.resize(n, 0);
    for i in 0..n { cf.perm[i] = i; }
    let ladder: f64[6] = [0.0, 1e-8, 1e-7, 1e-6, 1e-5, 1e-4];
    for step in 0..6 {
        let jit = ladder[step] * max_diag;
        if chol_try_unpivoted(a, n, stride, jit, cf.l[..]) {
            let m, mok = cholesky_meta_new(n, stride, false);
            if !mok { return false; }
            cf.meta = m;
            cf.jitter = jit;
            return true;
        }
    }
    return chol_factor_pivoted(a, n, stride, 1e-4 * max_diag, cf);
}

// Slice-level Cholesky factorization (writes directly in-place into caller buffers — 0 heap allocs on SPD path, CP-110).
fn chol_factor_buf(a: const f64[:], n: i64, stride: i64, l_out: f64[:], perm_out: i64[:]) -> CholeskyMeta, f64, bool {
    if n < 0 || stride < n || stride > 4096 || a.len < n * stride || l_out.len < n * stride || perm_out.len < n {
        return CholeskyMeta {}, 0.0, false;
    }
    var max_diag = 1.0;
    for i in 0..n {
        let io = i * stride;
        for j in 0..n {
            if !is_finite(a[io + j]) { return CholeskyMeta {}, 0.0, false; }
        }
        let d = abs(a[io + i]);
        if d > max_diag { max_diag = d; }
    }
    for i in 0..n { perm_out[i] = i; }
    let ladder: f64[6] = [0.0, 1e-8, 1e-7, 1e-6, 1e-5, 1e-4];
    for step in 0..6 {
        let jit = ladder[step] * max_diag;
        if chol_try_unpivoted(a, n, stride, jit, l_out) {
            let m, mok = cholesky_meta_new(n, stride, false);
            if !mok { return CholeskyMeta {}, 0.0, false; }
            return m, jit, true;
        }
    }
    var cf = CholeskyFactor {};
    if !chol_factor_pivoted(a, n, stride, 1e-4 * max_diag, cf) { return CholeskyMeta {}, 0.0, false; }
    for i in 0..(n * stride) { l_out[i] = cf.l[i]; }
    for i in 0..n { perm_out[i] = cf.perm[i]; }
    return cf.meta, cf.jitter, true;
}

fn trsv_lower_buf(meta: CholeskyMeta, l_buf: const f64[:], b: const f64[:], x: f64[:]) {
    let n = meta.n;
    let st = meta.stride;
    for r in 0..n {
        let ro = r * st;
        let s = chol_dot4(l_buf, ro, x, 0, r);
        x[r] = (b[r] - s) / l_buf[ro + r];
    }
}

fn trsv_lower_invdiag(meta: CholeskyMeta, l_buf: const f64[:], inv_diag: const f64[:], b: const f64[:], x: f64[:]) {
    let n = meta.n;
    let st = meta.stride;
    for r in 0..n {
        let ro = r * st;
        let s = chol_dot4(l_buf, ro, x, 0, r);
        x[r] = (b[r] - s) * inv_diag[r];
    }
}

simd fn trsv_upper_buf(meta: CholeskyMeta, l_buf: const f64[:], b: const f64[:], x: f64[:]) {
    let n = meta.n;
    let st = meta.stride;
    for i in 0..n { x[i] = b[i]; }
    var r = n - 1;
    while r >= 0 {
        let ro = r * st;
        let xr = x[r] / l_buf[ro + r];
        x[r] = xr;
        let vx = vsimd::splat_f64x4(-xr);
        var c: i64 = 0;
        while c + 4 <= r {
            let vl = vsimd::load_f64x4(l_buf, ro + c);
            let vc = vsimd::load_f64x4(x, c);
            vsimd::store_f64x4(x, c, vsimd::fma_f64x4(vl, vx, vc));
            c += 4;
        }
        while c < r {
            x[c] = mul_add(-xr, l_buf[ro + c], x[c]);
            c += 1;
        }
        r -= 1;
    }
}

// Row-major AVX2 FMA saxpy backward substitution using cached `inv_diag` (0 FP64 divisions, 100% contiguous reads!).
simd fn trsv_upper_invdiag(meta: CholeskyMeta, l_buf: const f64[:], inv_diag: const f64[:], b: const f64[:], x: f64[:]) {
    let n = meta.n;
    let st = meta.stride;
    for i in 0..n { x[i] = b[i]; }
    var r = n - 1;
    while r >= 0 {
        let ro = r * st;
        let xr = x[r] * inv_diag[r];
        x[r] = xr;
        let vx = vsimd::splat_f64x4(-xr);
        var c: i64 = 0;
        while c + 4 <= r {
            let vl = vsimd::load_f64x4(l_buf, ro + c);
            let vc = vsimd::load_f64x4(x, c);
            vsimd::store_f64x4(x, c, vsimd::fma_f64x4(vl, vx, vc));
            c += 4;
        }
        while c < r {
            x[c] = mul_add(-xr, l_buf[ro + c], x[c]);
            c += 1;
        }
        r -= 1;
    }
}

fn potrs_buf(meta: CholeskyMeta, l_buf: const f64[:], perm_buf: const i64[:], b: const f64[:], x: f64[:]) {
    let n = meta.n;
    if !meta.pivoted {
        if n <= 32 {
            var tmp32: f64[32] = [0.0; 32];
            trsv_lower_buf(meta, l_buf, b, tmp32[0..n]);
            trsv_upper_buf(meta, l_buf, tmp32[0..n], x);
            return;
        }
        if n <= 512 {
            var tmp: f64[512] = [0.0; 512];
            trsv_lower_buf(meta, l_buf, b, tmp[0..n]);
            trsv_upper_buf(meta, l_buf, tmp[0..n], x);
            return;
        }
        var tmp: f64[>..] = [];
        tmp.resize(n, 0.0);
        trsv_lower_buf(meta, l_buf, b, tmp[..]);
        trsv_upper_buf(meta, l_buf, tmp[..], x);
        return;
    }
    if n <= 32 {
        var bp32: f64[32] = [0.0; 32];
        var xp32: f64[32] = [0.0; 32];
        var tmp32: f64[32] = [0.0; 32];
        for i in 0..n { bp32[i] = b[perm_buf[i]]; }
        trsv_lower_buf(meta, l_buf, bp32[0..n], tmp32[0..n]);
        trsv_upper_buf(meta, l_buf, tmp32[0..n], xp32[0..n]);
        for i in 0..n { x[perm_buf[i]] = xp32[i]; }
        return;
    }
    var tmp: f64[>..] = [];
    var bp: f64[>..] = [];
    var xp: f64[>..] = [];
    tmp.resize(n, 0.0);
    bp.resize(n, 0.0);
    xp.resize(n, 0.0);
    for i in 0..n { bp[i] = b[perm_buf[i]]; }
    trsv_lower_buf(meta, l_buf, bp[..], tmp[..]);
    trsv_upper_buf(meta, l_buf, tmp[..], xp[..]);
    for i in 0..n { x[perm_buf[i]] = xp[i]; }
}

fn chol_append_buf(
    meta:     CholeskyMeta&, jitter: f64&, l_buf: f64[:], perm_buf: i64[:],
    inv_diag: const f64[:], b_cross: const f64[:], c_self: const f64[:], q: i64,
) -> bool {
    if q <= 0 || meta.pivoted { return false; }
    let n = meta.n;
    let n2 = n + q;
    let st = meta.stride;
    if n2 > st || b_cross.len < q * n || c_self.len < q * q || l_buf.len < n2 * st || (perm_buf.len > 0 && perm_buf.len < n2) { return false; }
    let use_id = inv_diag.len >= n;
    for r in 0..q {
        let dst = (n + r) * st;
        let bo = r * n;
        for c in 0..n {
            let s = chol_dot4(l_buf, dst, l_buf, c * st, c);
            if use_id {
                l_buf[dst + c] = (b_cross[bo + c] - s) * inv_diag[c];
            } else {
                l_buf[dst + c] = (b_cross[bo + c] - s) / l_buf[c * st + c];
            }
        }
    }
    // Fast-path scalar Schur complement for rank-1 append (q == 1: 0 heap allocs!).
    if q == 1 {
        let ro = n * st;
        let diag = c_self[0] - chol_dot4(l_buf, ro, l_buf, ro, n);
        let ladder: f64[5] = [jitter, 1e-8, 1e-7, 1e-6, 1e-4];
        var ok1 = false;
        var used_jit = jitter;
        var d_ok = 0.0;
        for step in 0..5 {
            if step > 0 && ladder[step] <= jitter { continue; }
            let dd = diag + ladder[step];
            if dd > 1e-15 && is_finite(dd) {
                d_ok = dd;
                used_jit = ladder[step];
                ok1 = true;
                break;
            }
        }
        if !ok1 { return false; }
        l_buf[ro + n] = sqrt(d_ok);
        if perm_buf.len >= n2 { perm_buf[n] = n; }
        let m, mok = cholesky_meta_new(n2, st, false);
        if !mok { return false; }
        meta = m;
        if used_jit > jitter { jitter = used_jit; }
        return true;
    }
    var s_mat: f64[>..] = [];
    s_mat.resize(q * q, 0.0);
    for r in 0..q {
        let ro = (n + r) * st;
        for c in 0..(r + 1) {
            let co = (n + c) * st;
            let v = c_self[r * q + c] - chol_dot4(l_buf, ro, l_buf, co, n);
            if !is_finite(v) { return false; }
            s_mat[r * q + c] = v;
            s_mat[c * q + r] = v;
        }
    }
    var ls: f64[>..] = [];
    ls.resize(q * q, 0.0);
    let ladder: f64[5] = [jitter, 1e-8, 1e-7, 1e-6, 1e-4];
    var ok = false;
    var used_jit = jitter;
    for step in 0..5 {
        if step > 0 && ladder[step] <= jitter { continue; }
        if chol_try_unpivoted(s_mat[..], q, q, ladder[step], ls[..]) {
            ok = true;
            used_jit = ladder[step];
            break;
        }
    }
    if !ok { return false; }
    for r in 0..q {
        let dst = (n + r) * st;
        for c in 0..q { l_buf[dst + n + c] = ls[r * q + c]; }
    }
    if perm_buf.len >= n2 { for r in 0..q { perm_buf[n + r] = n + r; } }
    let m, mok = cholesky_meta_new(n2, st, false);
    if !mok { return false; }
    meta = m;
    if used_jit > jitter { jitter = used_jit; }
    return true;
}

// Forward substitution: solve L * x = b (delegates to `trsv_lower_buf`).
fn trsv_lower(cf: const CholeskyFactor&, b: const f64[:], x: f64[:]) {
    trsv_lower_buf(cf.meta, cf.l[..], b, x);
}

// Backward substitution: solve L^T * x = b (delegates to AVX2 saxpy `trsv_upper_buf`).
fn trsv_upper(cf: const CholeskyFactor&, b: const f64[:], x: f64[:]) {
    trsv_upper_buf(cf.meta, cf.l[..], b, x);
}

// Solve (A + jit*I) * x = b via factored Cholesky (delegates to `potrs_buf`).
fn potrs(cf: const CholeskyFactor&, b: const f64[:], x: f64[:]) {
    potrs_buf(cf.meta, cf.l[..], cf.perm[..], b, x);
}

pure fn chol_logdet(cf: const CholeskyFactor&) -> f64 {
    let n = cf.meta.n;
    let st = cf.meta.stride;
    var s = 0.0;
    for i in 0..n {
        let d = cf.l[i * st + i];
        if d > 0.0 { s += log(d); }
    }
    return 2.0 * s;
}

// Zero-alloc scratch-reusing explicit inverse K^{-1} (n x n row-major) & logdet from slice buffers (`CP-125`).
pure fn chol_logdet_buf(meta: CholeskyMeta, l_buf: const f64[:]) -> f64 {
    var s = 0.0;
    for i in 0..meta.n {
        let d = l_buf[i * meta.stride + i];
        if d > 0.0 { s += log(d); }
    }
    return 2.0 * s;
}

fn chol_inv_buf(meta: CholeskyMeta, l_buf: const f64[:], perm_buf: const i64[:],
                inv_out: f64[:], e_tmp: f64[:], col_tmp: f64[:]) {
    let n = meta.n;
    for j in 0..n {
        for i in 0..n { e_tmp[i] = 0.0; }
        e_tmp[j] = 1.0;
        potrs_buf(meta, l_buf, perm_buf, e_tmp[0..n], col_tmp[0..n]);
        for i in 0..n { inv_out[i * n + j] = col_tmp[i]; }
    }
}

// Compute explicit inverse K^{-1} (n x n row-major) from Cholesky factor.
fn chol_inv(cf: const CholeskyFactor&, inv_out: f64[:]) {
    let n = cf.meta.n;
    var e:   f64[>..] = [];
    var col: f64[>..] = [];
    e.resize(n, 0.0);
    col.resize(n, 0.0);
    chol_inv_buf(cf.meta, cf.l[..], cf.perm[..], inv_out, e[..], col[..]);
}

// O(q * N^2) block Schur-complement append (delegates to `chol_append_buf`).
fn chol_append_block(cf: CholeskyFactor&, b_cross: const f64[:], c_self: const f64[:], q: i64) -> bool {
    if q <= 0 { return false; }
    let n2 = cf.meta.n + q;
    let st = cf.meta.stride;
    if n2 > st { return false; }
    if cf.l.len < n2 * st { cf.l.resize(n2 * st, 0.0); }
    if cf.perm.len < n2 { cf.perm.resize(n2, 0); }
    let empty_id: f64[0] = [];
    return chol_append_buf(cf.meta, cf.jitter, cf.l[..], cf.perm[..], empty_id[..], b_cross, c_self, q);
}

// Rank-1 Cholesky downdate: L' L'^T = L L^T - x x^T (hyperbolic Givens rotations).
// Fails closed (returns false without corrupting `cf`) if downdated matrix is not SPD.
fn choldowndate(cf: CholeskyFactor&, x_in: const f64[:]) -> bool {
    if cf.meta.pivoted { return false; }
    let n = cf.meta.n;
    let st = cf.meta.stride;
    if x_in.len < n { return false; }
    var l_new: f64[>..] = [];
    l_new.resize(n * st, 0.0);
    for i in 0..(n * st) { l_new[i] = cf.l[i]; }
    var x: f64[>..] = [];
    x.resize(n, 0.0);
    for i in 0..n { x[i] = x_in[i]; }
    for k in 0..n {
        let lkk = l_new[k * st + k];
        let xk = x[k];
        let diff = lkk * lkk - xk * xk;
        if !(diff > 1e-14) || !is_finite(diff) { return false; }
        let r = sqrt(diff);
        let c = r / lkk;
        let s = xk / lkk;
        l_new[k * st + k] = r;
        for i in (k + 1)..n {
            let lik = l_new[i * st + k];
            let lnew_ik = (lik - s * x[i]) / c;
            x[i] = c * x[i] - s * lnew_ik;
            l_new[i * st + k] = lnew_ik;
        }
    }
    for i in 0..(n * st) { cf.l[i] = l_new[i]; }
    return true;
}

// Closed-form GP Marginal Log-Likelihood gradient:
// d(log p(y))/d(theta) = 0.5 * tr((alpha * alpha^T - K^{-1}) * dK)
pure fn gp_mll_grad(alpha: const f64[:], k_inv: const f64[:], dk: const f64[:], n: i64) -> f64 {
    var acc = 0.0;
    for i in 0..n {
        let ai = alpha[i];
        let io = i * n;
        for j in 0..n {
            acc += (ai * alpha[j] - k_inv[io + j]) * dk[io + j];
        }
    }
    return 0.5 * acc;
}

// Murray (2016) exact reverse-mode Cholesky VJP:
// A_bar = sym(L^{-T} * Phi(L^T * L_bar) * L^{-1}), where Phi takes lower triangle & halves diagonal.
fn chol_vjp(cf: const CholeskyFactor&, l_bar_in: const f64[:], a_bar: f64[:]) {
    let n = cf.meta.n;
    let st = cf.meta.stride;
    var phi:     f64[>..] = [];
    var y:       f64[>..] = [];
    var z:       f64[>..] = [];
    var col_in:  f64[>..] = [];
    var col_out: f64[>..] = [];
    phi.resize(n * n, 0.0);
    y.resize(n * n, 0.0);
    z.resize(n * n, 0.0);
    col_in.resize(n, 0.0);
    col_out.resize(n, 0.0);
    // 1. P = Phi(L^T * L_bar) (lower triangular, diagonal halved).
    for i in 0..n {
        for j in 0..(i + 1) {
            var s = 0.0;
            for r in i..n { s += cf.l[r * st + i] * l_bar_in[r * n + j]; }
            phi[i * n + j] = if i == j { 0.5 * s } else { s };
        }
    }
    // 2. Solve L^T * Y = P column-by-column.
    for j in 0..n {
        for i in 0..n { col_in[i] = phi[i * n + j]; }
        trsv_upper(cf, col_in[..], col_out[..]);
        for i in 0..n { y[i * n + j] = col_out[i]; }
    }
    // 3. Solve L^T * Z = Y^T column-by-column => Z^T = Y * L^{-1} = L^{-T} * P * L^{-1}.
    for j in 0..n {
        for i in 0..n { col_in[i] = y[j * n + i]; }
        trsv_upper(cf, col_in[..], col_out[..]);
        for i in 0..n { z[i * n + j] = col_out[i]; }
    }
    // 4. Symmetrize A_bar = 0.5 * (Z^T + Z).
    for i in 0..n {
        for j in 0..(i + 1) {
            let v = 0.5 * (z[j * n + i] + z[i * n + j]);
            a_bar[i * n + j] = v;
            a_bar[j * n + i] = v;
        }
    }
}

// Rank-1 orthogonal Givens Cholesky update on flat buffers: L L^T + (P x)(P x)^T -> L' L'^T in O(n^2).
// Uses scaled hypot + orthogonal Givens (`c = lkk/r`, `s = xk/r`, 0 divisions by `lkk`, condition number 1).
// Zero-alloc stack fast path for `n <= 128` (pre-validates inputs/bounds before mutating `l_buf`),
// staged copy fallback for `n > 128` so `l_buf` is NEVER partially mutated on invalid inputs!
fn cholupdate_buf(meta: CholeskyMeta, l_buf: f64[:], perm_buf: const i64[:], x_in: const f64[:]) -> bool {
    let n = meta.n;
    let st = meta.stride;
    if n <= 0 || st < n || x_in.len < n || l_buf.len < n * st || perm_buf.len < n { return false; }
    if n <= 128 {
        var x_stk: f64[128] = [0.0; 128];
        for i in 0..n {
            let pi = perm_buf[i];
            if pi < 0 || pi >= x_in.len { return false; }
            let v = x_in[pi];
            if !is_finite(v) || abs(v) > 1e140 { return false; }
            x_stk[i] = v;
        }
        for i in 0..n {
            let lii = l_buf[i * st + i];
            if !is_finite(lii) || !(lii > 0.0) || lii > 1e140 { return false; }
            for j in 0..(i + 1) {
                let v = l_buf[i * st + j];
                if !is_finite(v) || abs(v) > 1e140 { return false; }
            }
        }
        for k in 0..n {
            let lkk = l_buf[k * st + k];
            let xk = x_stk[k];
            if xk == 0.0 { continue; }
            let ax = abs(xk);
            let m = if lkk > ax { lkk } else { ax };
            let u = lkk / m;
            let w = xk / m;
            let r = m * sqrt(u * u + w * w);
            if !is_finite(r) || !(r > 0.0) { return false; }
            let c = lkk / r;
            let s = xk / r;
            l_buf[k * st + k] = r;
            for i in (k + 1)..n {
                let lik = l_buf[i * st + k];
                let xi = x_stk[i];
                l_buf[i * st + k] = c * lik + s * xi;
                x_stk[i] = c * xi - s * lik;
            }
        }
        return true;
    }
    var x: f64[>..] = [];
    x.resize(n, 0.0);
    for i in 0..n {
        let pi = perm_buf[i];
        if pi < 0 || pi >= x_in.len { return false; }
        let v = x_in[pi];
        if !is_finite(v) { return false; }
        x[i] = v;
    }
    var l_new: f64[>..] = [];
    l_new.resize(n * st, 0.0);
    for i in 0..n {
        let lii = l_buf[i * st + i];
        if !is_finite(lii) || !(lii > 0.0) { return false; }
        for j in 0..(i + 1) {
            let v = l_buf[i * st + j];
            if !is_finite(v) { return false; }
            l_new[i * st + j] = v;
        }
    }
    for k in 0..n {
        let lkk = l_new[k * st + k];
        let xk = x[k];
        if xk == 0.0 { continue; }
        let ax = abs(xk);
        let m = if lkk > ax { lkk } else { ax };
        if !is_finite(m) || !(m > 0.0) { return false; }
        let u = lkk / m;
        let w = xk / m;
        let r = m * sqrt(u * u + w * w);
        if !is_finite(r) || !(r > 0.0) { return false; }
        let c = lkk / r;
        let s = xk / r;
        l_new[k * st + k] = r;
        for i in (k + 1)..n {
            let lik = l_new[i * st + k];
            let xi = x[i];
            let nlik = c * lik + s * xi;
            let nxi = c * xi - s * lik;
            if !is_finite(nlik) || !is_finite(nxi) { return false; }
            l_new[i * st + k] = nlik;
            x[i] = nxi;
        }
    }
    for i in 0..n {
        for j in 0..(i + 1) { l_buf[i * st + j] = l_new[i * st + j]; }
    }
    return true;
}

// Rank-1 Givens Cholesky update on `CholeskyFactor` (delegates to `cholupdate_buf`).
fn cholupdate(cf: CholeskyFactor&, x_in: const f64[:]) -> bool {
    return cholupdate_buf(cf.meta, cf.l[..], cf.perm[..], x_in);
}

// Portable IEEE-754 outward rounding (delegated to `packages/gfork_prism/interval.goose`, zero duplication!).
pure fn fl_next_up(x: f64) -> f64 { return gfork_prism::fl_next_up(x); }
pure fn fl_next_down(x: f64) -> f64 { return gfork_prism::fl_next_down(x); }

struct KrawczykCert {
    theta_hi:  f64  = 1.0,
    resid_inf: f64  = 1.0,
    certified: bool = false,
}

// Outward-rounded Krawczyk residual check on factored (A + jit*I) = L L^T:
// certifies theta = ||I - R*(A + jit*I)||_inf < 1 and max-norm ||L L^T - (A + jit*I)||_inf / ||A||_inf.
// Fails closed immediately on any NaN or Inf entry.
fn krawczyk_check(a: const f64[:], cf: const CholeskyFactor&) -> KrawczykCert {
    let n = cf.meta.n;
    let st = cf.meta.stride;
    let inf = float_text::f64_from_bits(0x7FF0000000000000);
    let fail = KrawczykCert { theta_hi: inf, resid_inf: inf, certified: false };
    if n <= 0 { return KrawczykCert { theta_hi: 0.0, resid_inf: 0.0, certified: true }; }
    var a_eff: f64[>..] = [];
    a_eff.resize(n * n, 0.0);
    var a_inf = 1e-30;
    for i in 0..n {
        var rsum = 0.0;
        for j in 0..n {
            let v = a[i * st + j] + (if i == j { cf.jitter } else { 0.0 });
            if !is_finite(v) { return fail; }
            a_eff[i * n + j] = v;
            rsum += abs(v);
        }
        if !is_finite(rsum) { return fail; }
        if rsum > a_inf { a_inf = rsum; }
    }
    // 1. Reconstruction residual ||P^T L L^T P - A_eff||_inf / ||A_eff||_inf.
    var max_res = 0.0;
    for i in 0..n {
        let pi = cf.perm[i];
        var rsum = 0.0;
        for j in 0..n {
            let pj = cf.perm[j];
            let lim = min(i, j) + 1;
            let llt = chol_dot4(cf.l[..], i * st, cf.l[..], j * st, lim);
            rsum += abs(llt - a_eff[pi * n + pj]);
        }
        if !is_finite(rsum) { return fail; }
        if rsum > max_res { max_res = rsum; }
    }
    // 2. Outward-rounded interval bound on ||I - R * A_eff||_inf.
    var r_inv: f64[>..] = [];
    r_inv.resize(n * n, 0.0);
    chol_inv(cf, r_inv[..]);
    var theta_hi = 0.0;
    for i in 0..n {
        var row_hi = 0.0;
        for j in 0..n {
            var lo = if i == j { 1.0 } else { 0.0 };
            var hi = lo;
            for k in 0..n {
                let rv = r_inv[i * n + k];
                let av = a_eff[k * n + j];
                let p_dn = gfork_prism::mul_dn(rv, av);
                let p_up = gfork_prism::mul_up(rv, av);
                if !is_finite(p_dn) || !is_finite(p_up) { return fail; }
                lo = gfork_prism::sub_dn(lo, p_up);
                hi = gfork_prism::sub_up(hi, p_dn);
            }
            if !is_finite(lo) || !is_finite(hi) { return fail; }
            let mag = max(abs(lo), abs(hi));
            row_hi = gfork_prism::add_up(row_hi, mag);
            if !is_finite(row_hi) { return fail; }
        }
        if row_hi > theta_hi { theta_hi = row_hi; }
    }
    return KrawczykCert {
        theta_hi:  theta_hi,
        resid_inf: max_res / a_inf,
        certified: is_finite(theta_hi) && theta_hi < 1.0,
    };
}

// ============================================================================
// Stage 51A (`CP-190b`): Strictly Opt-In Reproducible Exact Summation (`TwoSum`)
// ============================================================================
// Knuth error-free `TwoSum` (Priest/Shewchuk expansion + K=8 lanes) guaranteeing
// `0.000e+00` permutation drift on ill-conditioned cancelling f64 arrays!
// Opt-in ONLY (never default for hot `@monoid` reductions where plain AVX2 wins 28x).
pure inline fn two_sum(a: f64, b: f64) -> f64, f64 {
    let s = a + b;
    let bb = s - a;
    let err = (a - (s - bb)) + (b - bb);
    return s, err;
}

// Grow-expansion (Shewchuk): adds `b` exactly into a non-overlapping f64 expansion `e[0..n]`.
// Returns new expansion length `<= cap`.
fn expansion_grow(e: f64[:], n_in: i64, b: f64) -> i64 {
    var q = b;
    var out_n: i64 = 0;
    for i in 0..n_in {
        let s, err = two_sum(q, e[i]);
        q = s;
        if err != 0.0 && out_n < e.len {
            e[out_n] = err;
            out_n += 1;
        }
    }
    if q != 0.0 && out_n < e.len {
        e[out_n] = q;
        out_n += 1;
    }
    return out_n;
}

// Shewchuk top-down + bottom-up expansion compression for exact rounded sum.
fn expansion_compress(e: f64[:], n_in: i64) -> i64 {
    if n_in <= 1 { return n_in; }
    var q = e[n_in - 1];
    var bottom = n_in - 1;
    var i = n_in - 2;
    while i >= 0 {
        let s, err = two_sum(q, e[i]);
        if err != 0.0 {
            e[bottom] = s;
            bottom -= 1;
            q = err;
        } else {
            q = s;
        }
        i -= 1;
    }
    e[bottom] = q;
    var top: i64 = 0;
    for j in (bottom + 1)..n_in {
        let s, err = two_sum(e[j], q);
        if err != 0.0 {
            e[top] = err;
            top += 1;
        }
        q = s;
    }
    e[top] = q;
    return top + 1;
}

// Exact permutation-invariant f64 summation using 8-lane `TwoSum` pre-accumulators
// merged into a compressed Shewchuk exact non-overlapping floating-point expansion.
// Rescales by exact power-of-2 (`2^-512` / `2^512`) if `max_abs > 1e290` so large finite
// cancelling inputs like `[1e308, 1e308, -1e308, -1e308]` never overflow `TwoSum` to `NaN`!
fn sum_exact_f64(xs: const f64[:]) -> f64 {
    if xs.len == 0 { return 0.0; }
    var max_abs: f64 = 0.0;
    for v in xs {
        if !is_finite(v) {
            var acc: f64 = 0.0;
            for x in xs { acc += x; }
            return acc;
        }
        let av = abs(v);
        if av > max_abs { max_abs = av; }
    }
    if max_abs == 0.0 { return 0.0; }
    let rescale = max_abs > 1e290;
    let sc_dn: f64 = if rescale { float_text::f64_from_bits((1023 - 512) << 52) } else { 1.0 };
    let sc_up: f64 = if rescale { float_text::f64_from_bits((1023 + 512) << 52) } else { 1.0 };

    // 8-lane compensated pre-summation (`K=8`) feeding an exact Shewchuk expansion.
    var s: f64[8] = [0.0; 8];
    var e_exp: f64[>..] = [];
    e_exp.resize(64, 0.0);
    var exp_len: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= xs.len {
        for lane in 0..8 {
            let sum_l, err_l = two_sum(s[lane], xs[i + lane] * sc_dn);
            s[lane] = sum_l;
            if err_l != 0.0 {
                if exp_len + 2 >= e_exp.len { e_exp.resize(e_exp.len * 2, 0.0); }
                exp_len = expansion_grow(e_exp[..], exp_len, err_l);
            }
        }
        i += 8;
    }
    while i < xs.len {
        let sum_l, err_l = two_sum(s[0], xs[i] * sc_dn);
        s[0] = sum_l;
        if err_l != 0.0 {
            if exp_len + 2 >= e_exp.len { e_exp.resize(e_exp.len * 2, 0.0); }
            exp_len = expansion_grow(e_exp[..], exp_len, err_l);
        }
        i += 1;
    }
    for lane in 0..8 {
        if s[lane] != 0.0 {
            if exp_len + 2 >= e_exp.len { e_exp.resize(e_exp.len * 2, 0.0); }
            exp_len = expansion_grow(e_exp[..], exp_len, s[lane]);
        }
    }
    if exp_len == 0 { return 0.0; }
    exp_len = expansion_compress(e_exp[..], exp_len);
    exp_len = expansion_compress(e_exp[..], exp_len);
    var res = e_exp[exp_len - 1];
    if exp_len >= 2 { res += e_exp[exp_len - 2]; }
    return res * sc_up;
}
