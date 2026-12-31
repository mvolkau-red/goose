// Stage 36B: Zero-overhead Compressed Sparse Row (CSR) arenas (`CsrBytes` & `CsrSlice<T>`).
//
// Stores variable-length byte slices or typed rows in two flat contiguous buffers:
//   - `#mono offs: u32[>..] = [0]` (monotone non-decreasing prefix offsets; `offs.len == rows + 1`)
//   - `data: u8[>..]` / `T[>..]`   (packed flat payload, 0 per-row heap allocations)
//
// `CsrBytes` matches Apache Arrow Utf8/Binary IPC layout directly (`offs_bytes`/`data_bytes`).
namespace csr;

root struct CsrBytes {
    #mono sealed offs: u32[>..] = [0],
    data:              u8[>..]  = [],
}

fn csr_clear(c: CsrBytes&) {
    c.offs.clear();
    c.offs.push(0);
    c.data.clear();
}

fn csr_init(c: CsrBytes&) {
    csr_clear(c);
}

pure fn csr_len(c: const CsrBytes&) -> i64 {
    return if c.offs.len > 0 { c.offs.len - 1 } else { 0 };
}

fn csr_push(c: CsrBytes&, s: const u8[:]) -> i64 {
    if c.offs.len == 0 { c.offs.push(0); }
    let idx = c.offs.len - 1;
    c.data.append(s);
    assert(c.data.len <= 0xFFFFFFFF);
    c.offs.push(c.data.len as! u32);
    return idx;
}

pure fn csr_get(c: const CsrBytes&, i: i64) -> const u8[:] {
    assert(i >= 0 && i < c.offs.len - 1);
    let lo = c.offs[i] as i64;
    let hi = c.offs[i + 1] as i64;
    assert(hi <= c.data.len);
    return c.data[lo..hi];
}

// Linear scan returning the first row index matching `needle`, or -1 if absent.
pure fn csr_find(c: const CsrBytes&, needle: const u8[:]) -> i64 {
    let n = csr_len(c);
    for i in 0..n {
        if csr_get(c, i) == needle { return i; }
    }
    return -1;
}

pure fn csr_offs_bytes(c: const CsrBytes&) -> const u8[:] {
    return bytes_of(c.offs[..]);
}

pure fn csr_data_bytes(c: const CsrBytes&) -> const u8[:] {
    return c.data[..];
}

// Generic typed CSR container (e.g. CSR adjacency lists, ragged rows, multi-value maps).
root struct CsrSlice<T> {
    #mono sealed offs: u32[>..] = [0],
    data:              T[>..]   = [],
}

fn slice_clear<T>(c: CsrSlice<T>&) {
    c.offs.clear();
    c.offs.push(0);
    c.data.clear();
}

pure fn slice_len<T>(c: const CsrSlice<T>&) -> i64 {
    return if c.offs.len > 0 { c.offs.len - 1 } else { 0 };
}

fn slice_push<T>(c: CsrSlice<T>&, xs: const T[:]) -> i64 {
    if c.offs.len == 0 { c.offs.push(0); }
    let idx = c.offs.len - 1;
    c.data.append(xs);
    assert(c.data.len <= 0xFFFFFFFF);
    c.offs.push(c.data.len as! u32);
    return idx;
}

fn slice_push_elem<T>(c: CsrSlice<T>&, x: T) {
    c.data.push(x);
}

fn slice_end_row<T>(c: CsrSlice<T>&) -> i64 {
    if c.offs.len == 0 { c.offs.push(0); }
    let idx = c.offs.len - 1;
    assert(c.data.len <= 0xFFFFFFFF);
    c.offs.push(c.data.len as! u32);
    return idx;
}

pure fn slice_get<T>(c: const CsrSlice<T>&, i: i64) -> const T[:] {
    assert(i >= 0 && i < c.offs.len - 1);
    let lo = c.offs[i] as i64;
    let hi = c.offs[i + 1] as i64;
    assert(hi <= c.data.len);
    return c.data[lo..hi];
}

// Direct zero-copy scatter builder (`CP-117`): computes monotonic prefix sums from `counts[0..n_rows]`
// into sealed `c.offs`, resizes `c.data`, and initializes `write_pos[0..n_rows]` in place so callers
// scatter straight into `c.data` with 0 secondary data allocation or copy!
fn slice_init_scatter<T>(c: CsrSlice<T>&, counts: const u32[:], write_pos: u32[:], fill: T) {
    let nr = counts.len;
    assert(write_pos.len >= nr);
    c.offs.clear();
    c.offs.resize(nr + 1, 0);
    var acc: i64 = 0;
    for r in 0..nr {
        assert(acc <= 0xFFFFFFFF);
        c.offs[r] = acc as! u32;
        write_pos[r] = acc as! u32;
        acc += counts[r];
    }
    assert(acc <= 0xFFFFFFFF);
    c.offs[nr] = acc as! u32;
    c.data.clear();
    c.data.resize(acc, fill);
}

// ============================================================================
// Stage 53B (`53B-CSR-VERIFY-BLAME`): Canonical Zero-Alloc CSR Graph Kernel
// ============================================================================
// Reusable scratch buffers with generation-stamped `vis` (`O(1)` reset, 0 per-query alloc)
// powering 6 canonical graph algorithms over `CsrSlice<u32>`:
//   1. `csr_build_directed`  — O(V+E) scatter construction
//   2. `csr_transpose`       — O(V+E) reverse adjacency graph
//   3. `csr_bfs_shortest`    — O(V+E) shortest witness path to any target in `is_target`
//   4. `csr_bfs_cone`        — O(V+E) multi-source reachability cone w/ optional stop firewall + parents
//   5. `csr_tarjan_scc`      — O(V+E) iterative stack-safe Tarjan strongly connected components
//   6. `csr_shortest_cycle`  — SCC-pruned bounded BFS shortest elementary cycle
//   7. `csr_topo_sort`       — O(V+E) Kahn topological sort with cycle detection

root struct GraphScratch {
    gen:       u32      = 0,
    vis:       u32[>..] = [],
    parent:    i32[>..] = [],
    queue:     u32[>..] = [],
    counts:    u32[>..] = [],
    write_pos: u32[>..] = [],
    // Iterative Tarjan SCC scratch:
    disc:      i32[>..] = [],
    low:       i32[>..] = [],
    on_stk:    u8[>..]  = [],
    stk:       u32[>..] = [],
    call_u:    u32[>..] = [],
    call_ei:   u32[>..] = [],
    // Shortest-cycle scratch:
    cyc_comp:  u32[>..] = [],
    cyc_sizes: u32[>..] = [],
    cyc_dist:  i32[>..] = [],
}

// O(1) generation bump for `s.vis` (handles u32 wraparound cleanly).
fn scratch_next_gen(s: GraphScratch&, n: i64) {
    if n < 0 { return; }
    if s.vis.len < n { s.vis.resize(n, 0); }
    if s.parent.len < n { s.parent.resize(n, -1); }
    if s.gen == 0xFFFFFFFF {
        for i in 0..s.vis.len { s.vis[i] = 0; }
        s.gen = 1;
    } else {
        s.gen += 1;
    }
}

// Build directed CSR adjacency list over vertices `0..n-1` from parallel edge arrays `(src, dst)`.
// Returns false on invalid `n`, mismatched lengths, or any out-of-range vertex index.
fn csr_build_directed(g: CsrSlice<u32>&, s: GraphScratch&, n: i64,
                      src: const u32[:], dst: const u32[:]) -> bool {
    if n < 0 || n > 0x7FFFFFFF || src.len != dst.len { return false; }
    if s.counts.len < n { s.counts.resize(n, 0); }
    if s.write_pos.len < n { s.write_pos.resize(n, 0); }
    for i in 0..n { s.counts[i] = 0; }
    let nu = n as! u32;
    for e in 0..src.len {
        let u = src[e];
        let v = dst[e];
        if u >= nu || v >= nu { return false; }
        s.counts[u] += 1;
    }
    slice_init_scatter(g, s.counts[..n], s.write_pos[..n], 0);
    for e in 0..src.len {
        let u = src[e];
        let pos = s.write_pos[u];
        g.data[pos] = dst[e];
        s.write_pos[u] = pos + 1;
    }
    return true;
}

// Transpose directed CSR graph `g` (`u -> v`) into `rev` (`v -> u`) in O(V+E).
fn csr_transpose(g: const CsrSlice<u32>&, rev: CsrSlice<u32>&, s: GraphScratch&) {
    let n = slice_len(g);
    if n <= 0 { slice_clear(rev); return; }
    if s.counts.len < n { s.counts.resize(n, 0); }
    if s.write_pos.len < n { s.write_pos.resize(n, 0); }
    for i in 0..n { s.counts[i] = 0; }
    let nu = n as! u32;
    let m = g.offs[n] as i64;
    for ei in 0..m {
        let v = g.data[ei];
        if v < nu { s.counts[v] += 1; }
    }
    slice_init_scatter(rev, s.counts[..n], s.write_pos[..n], 0);
    for u in 0..n {
        let lo = g.offs[u];
        let hi = g.offs[u + 1];
        for ei in lo..hi {
            let v = g.data[ei];
            if v < nu {
                let pos = s.write_pos[v];
                rev.data[pos] = u as! u32;
                s.write_pos[v] = pos + 1;
            }
        }
    }
}

// Reconstruct forward path `[seed, ..., target]` from the most recent `csr_bfs_*` call on `s`.
fn csr_reconstruct_path(s: const GraphScratch&, target: u32, path_out: u32[>..]&) -> bool {
    path_out.clear();
    let t = target as i64;
    if t < 0 || t >= s.vis.len || s.vis[t] != s.gen { return false; }
    var cur: i32 = target as! i32;
    var steps: i64 = 0;
    let lim = s.vis.len + 1;
    while cur >= 0 && steps < lim {
        path_out.push(cur as! u32);
        cur = s.parent[cur];
        steps += 1;
    }
    // Reverse in place to seed -> ... -> target order.
    var l: i64 = 0;
    var r: i64 = path_out.len - 1;
    while l < r {
        let tmp = path_out[l];
        path_out[l] = path_out[r];
        path_out[r] = tmp;
        l += 1;
        r -= 1;
    }
    return path_out.len > 0;
}

// O(V+E) BFS shortest path from `start` to the nearest vertex `v` with `is_target[v] != 0`.
fn csr_bfs_shortest(g: const CsrSlice<u32>&, s: GraphScratch&, start: u32,
                    is_target: const u8[:], path_out: u32[>..]&,
                    allow_self: bool = false) -> bool {
    path_out.clear();
    let n = slice_len(g);
    if n <= 0 || start >= n { return false; }
    scratch_next_gen(s, n);
    let gen = s.gen;
    s.queue.clear();
    s.vis[start] = gen;
    s.parent[start] = -1;
    if allow_self && start < is_target.len && is_target[start] != 0 {
        path_out.push(start);
        return true;
    }
    s.queue.push(start);
    let nu = n as! u32;
    var qh: i64 = 0;
    while qh < s.queue.len {
        let u = s.queue[qh];
        qh += 1;
        let lo = g.offs[u];
        let hi = g.offs[u + 1];
        for ei in lo..hi {
            let v = g.data[ei];
            if v >= nu || s.vis[v] == gen { continue; }
            s.vis[v] = gen;
            s.parent[v] = u as! i32;
            if v < is_target.len && is_target[v] != 0 {
                return csr_reconstruct_path(s, v, path_out);
            }
            s.queue.push(v);
        }
    }
    return false;
}

// O(V+E) multi-source BFS reachability cone with optional stop firewall (`stop_mask[u] != 0`
// visits `u` without expanding `u`'s outgoing edges). Records `s.parent` & `s.vis == s.gen`
// so callers get O(1) membership checks and shortest-path witnesses via `csr_reconstruct_path`.
fn csr_bfs_cone(g: const CsrSlice<u32>&, s: GraphScratch&, seeds: const u32[:],
                stop_mask: const u8[:], visited_out: u32[>..]&) {
    visited_out.clear();
    let n = slice_len(g);
    if n <= 0 { return; }
    scratch_next_gen(s, n);
    let gen = s.gen;
    let nu = n as! u32;
    for sd in seeds {
        if sd < nu && s.vis[sd] != gen {
            s.vis[sd] = gen;
            s.parent[sd] = -1;
            visited_out.push(sd);
        }
    }
    var qh: i64 = 0;
    while qh < visited_out.len {
        let u = visited_out[qh];
        qh += 1;
        if u < stop_mask.len && stop_mask[u] != 0 { continue; }
        let lo = g.offs[u];
        let hi = g.offs[u + 1];
        for ei in lo..hi {
            let v = g.data[ei];
            if v >= nu || s.vis[v] == gen { continue; }
            s.vis[v] = gen;
            s.parent[v] = u as! i32;
            visited_out.push(v);
        }
    }
}

// O(V+E) iterative stack-safe Tarjan strongly connected components.
// Populates `comp_id[0..n]` (0..n_scc-1 in reverse topological order) and `comp_sizes[0..n_scc]`.
fn csr_tarjan_scc(g: const CsrSlice<u32>&, s: GraphScratch&,
                  comp_id: u32[>..]&, comp_sizes: u32[>..]&) -> i64 {
    comp_id.clear();
    comp_sizes.clear();
    let n = slice_len(g);
    if n <= 0 { return 0; }
    comp_id.resize(n, 0);
    if s.disc.len < n { s.disc.resize(n, -1); }
    if s.low.len < n { s.low.resize(n, 0); }
    if s.on_stk.len < n { s.on_stk.resize(n, 0); }
    for i in 0..n {
        s.disc[i] = -1;
        s.low[i] = 0;
        s.on_stk[i] = 0;
    }
    s.stk.clear();
    s.call_u.clear();
    s.call_ei.clear();
    let nu = n as! u32;
    var timer: i32 = 0;
    for root in 0..n {
        if s.disc[root] >= 0 { continue; }
        let ru = root as! u32;
        s.disc[ru] = timer;
        s.low[ru] = timer;
        timer += 1;
        s.stk.push(ru);
        s.on_stk[ru] = 1;
        s.call_u.push(ru);
        s.call_ei.push(g.offs[ru]);
        while s.call_u.len > 0 {
            let top = s.call_u.len - 1;
            let u = s.call_u[top];
            let ei = s.call_ei[top];
            let hi = g.offs[u + 1];
            if ei < hi {
                s.call_ei[top] = ei + 1;
                let v = g.data[ei];
                if v >= nu { continue; }
                if s.disc[v] < 0 {
                    s.disc[v] = timer;
                    s.low[v] = timer;
                    timer += 1;
                    s.stk.push(v);
                    s.on_stk[v] = 1;
                    s.call_u.push(v);
                    s.call_ei.push(g.offs[v]);
                } else if s.on_stk[v] != 0 {
                    if s.disc[v] < s.low[u] { s.low[u] = s.disc[v]; }
                }
            } else {
                let _ = s.call_u.pop();
                let _ = s.call_ei.pop();
                if s.call_u.len > 0 {
                    let pu = s.call_u[s.call_u.len - 1];
                    if s.low[u] < s.low[pu] { s.low[pu] = s.low[u]; }
                }
                if s.low[u] == s.disc[u] {
                    let cid = comp_sizes.len as! u32;
                    var csz: u32 = 0;
                    loop {
                        let w = s.stk.pop();
                        s.on_stk[w] = 0;
                        comp_id[w] = cid;
                        csz += 1;
                        if w == u { break; }
                    }
                    comp_sizes.push(csz);
                }
            }
        }
    }
    return comp_sizes.len;
}

// SCC-pruned bounded BFS returning the shortest elementary cycle `[u0, u1, ..., u0]`.
// Returns false iff `g` is a DAG (0 cycles, including 0 self-loops).
fn csr_shortest_cycle(g: const CsrSlice<u32>&, s: GraphScratch&, cycle_out: u32[>..]&) -> bool {
    cycle_out.clear();
    let n = slice_len(g);
    if n <= 0 { return false; }
    let nu = n as! u32;
    // Fast-path self-loop (length-1 cycle `[u, u]`).
    for u in 0..n {
        let lo = g.offs[u];
        let hi = g.offs[u + 1];
        for ei in lo..hi {
            if g.data[ei] == (u as! u32) {
                cycle_out.push(u as! u32);
                cycle_out.push(u as! u32);
                return true;
            }
        }
    }
    let _ = csr_tarjan_scc(g, s, s.cyc_comp, s.cyc_sizes);
    if s.cyc_dist.len < n { s.cyc_dist.resize(n, 0); }
    var best_len: i32 = 0x7FFFFFFF;
    for start in 0..n {
        let cid = s.cyc_comp[start];
        if s.cyc_sizes[cid] <= 1 { continue; }
        scratch_next_gen(s, n);
        let gen = s.gen;
        let su = start as! u32;
        s.queue.clear();
        s.vis[su] = gen;
        s.parent[su] = -1;
        s.cyc_dist[su] = 0;
        s.queue.push(su);
        var qh: i64 = 0;
        var found = false;
        var back_u: u32 = 0;
        while qh < s.queue.len && !found {
            let u = s.queue[qh];
            qh += 1;
            let du = s.cyc_dist[u];
            if du + 1 >= best_len { break; }
            let lo = g.offs[u];
            let hi = g.offs[u + 1];
            for ei in lo..hi {
                let v = g.data[ei];
                if v >= nu || s.cyc_comp[v] != cid { continue; }
                if v == su {
                    best_len = du + 1;
                    back_u = u;
                    found = true;
                    break;
                }
                if s.vis[v] != gen {
                    s.vis[v] = gen;
                    s.parent[v] = u as! i32;
                    s.cyc_dist[v] = du + 1;
                    s.queue.push(v);
                }
            }
        }
        if found {
            let _ = csr_reconstruct_path(s, back_u, cycle_out);
            cycle_out.push(su);
            if best_len <= 2 { return true; }
        }
    }
    return cycle_out.len > 0;
}

// O(V+E) Kahn topological sort over `CsrSlice<u32>`. Returns true iff DAG (`order_out.len == n`).
fn csr_topo_sort(g: const CsrSlice<u32>&, s: GraphScratch&, order_out: u32[>..]&) -> bool {
    order_out.clear();
    let n = slice_len(g);
    if n <= 0 { return true; }
    if s.counts.len < n { s.counts.resize(n, 0); }
    for i in 0..n { s.counts[i] = 0; }
    let nu = n as! u32;
    let m = g.offs[n] as i64;
    for ei in 0..m {
        let v = g.data[ei];
        if v < nu { s.counts[v] += 1; }
    }
    for i in 0..n {
        if s.counts[i] == 0 { order_out.push(i as! u32); }
    }
    var qh: i64 = 0;
    while qh < order_out.len {
        let u = order_out[qh];
        qh += 1;
        let lo = g.offs[u];
        let hi = g.offs[u + 1];
        for ei in lo..hi {
            let v = g.data[ei];
            if v >= nu { continue; }
            s.counts[v] -= 1;
            if s.counts[v] == 0 { order_out.push(v); }
        }
    }
    return order_out.len == n;
}

// ============================================================================
// 53C-CROSS-PILLAR-TRANSPLANTS (T3): Adaptive Successor-Budget Parallel Span
// Splitting (`#648`) + 4K L1-Resident Exact-Tag Recent-Key Filter (`32 KiB`).
// ============================================================================
struct WorkSpan {
    lo:       i64 = 0,
    hi:       i64 = 0,
    est_work: i64 = 0,
}

// Partitions `0..weights.len` into balanced contiguous `[lo, hi)` spans whose
// cumulative weight stays `<= target_budget` (always guaranteeing `hi >= lo + 1`
// on any single heavy item so skewed graphs/row-groups never starve workers).
fn csr_split_by_budget(weights: const i64[:], target_budget: i64, spans_out: WorkSpan[>..]&) {
    spans_out.clear();
    let n = weights.len;
    if n <= 0 { return; }
    let budget = if target_budget > 0 { target_budget } else { 1 };
    var lo: i64 = 0;
    while lo < n {
        var acc: i64 = 0;
        var hi = lo;
        while hi < n {
            let w = if weights[hi] > 0 { weights[hi] } else { 1 };
            if hi > lo && w > budget - acc { break; }
            acc += w;
            hi += 1;
        }
        spans_out.push(WorkSpan { lo: lo, hi: hi, est_work: acc });
        lo = hi;
    }
}

// Splits a `CsrSlice<u32>` vertex range by out-degree (`g.offs[u+1] - g.offs[u]`)
// targeting `max(min_budget, total_edges / max(1, n_workers * 4))`.
fn csr_split_graph_spans(g: const CsrSlice<u32>&, n_workers: i64, spans_out: WorkSpan[>..]&, min_budget: i64 = 64) {
    spans_out.clear();
    let n = slice_len(g);
    if n <= 0 { return; }
    let total_edges = g.offs[n] as i64;
    let nw = if n_workers <= 0 { 1 } else if n_workers > 1048576 { 1048576 } else { n_workers };
    let denom = nw * 4;
    let avg = (total_edges + denom - 1) / denom;
    let min_b = if min_budget > 0 { min_budget } else { 1 };
    let budget = if avg > min_b { avg } else { min_b };
    var lo: i64 = 0;
    while lo < n {
        var acc: i64 = 0;
        var hi = lo;
        while hi < n {
            let deg = (g.offs[hi + 1] - g.offs[hi]) as i64;
            let w = if deg > 0 { deg } else { 1 };
            if hi > lo && w > budget - acc { break; }
            acc += w;
            hi += 1;
        }
        spans_out.push(WorkSpan { lo: lo, hi: hi, est_work: acc });
        lo = hi;
    }
}

// Adaptive integer EWMA successor-budget controller (`#648`): tunes next worker
// batch size inversely to measured successor fanout (`ewma_fanout_x256`).
struct SpanBudgetState {
    budget:           i64 = 256,
    min_budget:       i64 = 16,
    max_budget:       i64 = 4096,
    target_succ:      i64 = 2048,
    ewma_fanout_x256: i64 = 256, // fixed-point 1.00x
}

fn span_budget_update(st: SpanBudgetState&, items_done: i64, emitted_succ: i64) -> i64 {
    if items_done <= 0 { return st.budget; }
    // Monotonic fixed-point fanout (x256): 0 emitted successors hits 0.25x floor (64),
    // and overflow-safe quotient caps at 256.0x (65536).
    let inst_x256 = if emitted_succ <= 0 {
        64
    } else if (emitted_succ / items_done) >= 256 {
        65536
    } else {
        (emitted_succ * 256) / items_done
    };
    let clamped_inst = if inst_x256 < 64 { 64 } else if inst_x256 > 65536 { 65536 } else { inst_x256 };
    // EWMA: 0.75 * old + 0.25 * new
    st.ewma_fanout_x256 = (st.ewma_fanout_x256 * 3 + clamped_inst) >> 2;
    if st.ewma_fanout_x256 < 64 { st.ewma_fanout_x256 = 64; }
    var next_b = (st.target_succ * 256) / st.ewma_fanout_x256;
    if next_b < st.min_budget { next_b = st.min_budget; }
    if next_b > st.max_budget { next_b = st.max_budget; }
    st.budget = next_b;
    return next_b;
}

// 4K-entry L1-resident (`32 KiB`) exact-tag direct-mapped recent-key dedup filter
// (0 false positives: stores exact 64-bit tag XOR'd with sentinel so key `0` is valid!).
struct RecentKeyFilter4K {
    slots:  u64[4096] = [0; 4096],
    hits:   i64       = 0,
    probes: i64       = 0,
}

const RKF4K_SENTINEL: u64 = 0x9e3779b97f4a7c15;

pure inline fn rkf4k_slot(key: u64) -> i64 {
    var h = key ^ (key >> 30);
    h *= 0xbf58476d1ce4e5b9;
    h ^= h >> 27;
    h *= 0x94d049bb133111eb;
    h ^= h >> 31;
    return (h & 4095) as! i64;
}

fn rkf4k_reset(f: RecentKeyFilter4K&) {
    for i in 0..4096 { f.slots[i] = 0; }
    f.hits = 0;
    f.probes = 0;
}

// Returns `true` iff `key` is already resident in the 4K L1 filter; otherwise inserts it and returns `false`.
// Key `RKF4K_SENTINEL` (encoded to `0`) is never cached (still 0 false positives, returns `false`).
fn rkf4k_seen_or_insert(f: RecentKeyFilter4K&, key: u64) -> bool {
    f.probes += 1;
    let enc = key ^ RKF4K_SENTINEL;
    if enc == 0 { return false; }
    let idx = rkf4k_slot(key);
    if f.slots[idx] == enc {
        f.hits += 1;
        return true;
    }
    f.slots[idx] = enc;
    return false;
}
