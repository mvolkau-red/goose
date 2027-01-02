// Stage 50C (`CP-195b`) + Stage 52A-0 (`CP-206`): `UniSync` Rateless Invertible Bloom Lookup Tables (`RIBLT`, SIGCOMM '24)
// Relocated from `packages/gfork_cluster/riblt.goose` -> `packages/gfork_pack/riblt.goose` (curing 1-cone violation!).
// Exact 1-RTT $O(d)$-wire set reconciliation for `s3_dr`, `gfork_vsr`, `gfork_crdt`, and `gfork_mem/sync`.
// Zero C++, zero heap churn in hot peel loop, deterministic bit-exact mapping across OSes.
namespace riblt;

import std, math, binary, deque;

// 24-byte XOR-linear coded symbol (`count` is signed integer; `key_sum` & `hash_sum` are XOR accumulators).
struct CodedSymbol {
    count:    i64 = 0,
    key_sum:  u64 = 0,
    hash_sum: u64 = 0,
}

// Deterministic 64-bit SplitMix hash for RIBLT cell purity verification & mapping PRNG.
pure inline fn riblt_hash64(x: u64) -> u64 { return mix64(x); }

// Per-source-symbol rateless mapping cursor (Yang, Gilad, Alizadeh — SIGCOMM '24 §3.2):
// yields an infinite strictly increasing sequence of coded-symbol indices `0 <= idx_0 < idx_1 < ...`
// with exact marginal probability `p(i) = 1 / (1 + i / 2)` so peeling succeeds at ~1.36x symmetric diff!
struct SymMapper {
    key:      u64 = 0,
    hash:     u64 = 0,
    prng:     u64 = 0,
    last_idx: i64 = 0,
}

pure inline fn mapper_init(key: u64) -> SymMapper {
    let h = riblt_hash64(key ^ 0x5249424C54323431);
    let p = riblt_hash64(h ^ 0xD6E8FEB86659FD93);
    return SymMapper { key: key, hash: h, prng: if p == 0 { 1 } else { p }, last_idx: 0 };
}

// Advances `m.last_idx` to the next mapped coded-symbol index using exact SIGCOMM '24 inverse-CDF jump:
// `next_i = last_i + ceil((last_i + 1.5) * (1 / sqrt(u) - 1))` where `u in (0, 1]`.
inline fn mapper_next_index(m: SymMapper&) -> i64 {
    let cur = m.last_idx;
    m.prng = m.prng * 0xDA942042E4DD58B5 + 1;
    let u_bits = (m.prng >> 11) | 1;
    let u = (u_bits as f64) / 9007199254740992.0; // 2^53
    let r = (1.0 / sqrt(u)) - 1.0;
    let step_f = (cur + 1.5) * r;
    var step = (step_f as! i64) + 1;
    if step < 1 { step = 1; }
    if step > 100000000 { step = 100000000; }
    m.last_idx = cur + step;
    return cur;
}

inline fn sym_add(dst: CodedSymbol&, key: u64, hash: u64, dir: i64) {
    dst.count += dir;
    dst.key_sum ^= key;
    dst.hash_sum ^= hash;
}

// Encodes the first `n_syms` rateless coded symbols for a set of unique `u64` keys in O(|keys| * log(n_syms))!
fn encode_prefix(keys: const u64[:], n_syms: i64, out: CodedSymbol[>..]&) {
    out.clear();
    if n_syms <= 0 { return; }
    out.resize(n_syms, CodedSymbol {});
    for k in keys {
        var m = mapper_init(k);
        var idx = mapper_next_index(m);
        while idx < n_syms {
            sym_add(out[idx], m.key, m.hash, 1);
            idx = mapper_next_index(m);
        }
    }
}

// Incremental rateless encoder: emits additional coded symbols on demand without restarting from index 0!
root struct Encoder {
    mappers: SymMapper[>..] = [],
    next_i:  i64            = 0,
}

fn encoder_init(enc: Encoder&, keys: const u64[:]) {
    enc.mappers.clear();
    enc.next_i = 0;
    for k in keys {
        enc.mappers.push(mapper_init(k));
    }
}

fn encoder_emit_batch(enc: Encoder&, n_more: i64, out: CodedSymbol[>..]&) {
    if n_more <= 0 { return; }
    let base = enc.next_i;
    let lim = base + n_more;
    let out_base = out.len;
    out.resize(out_base + n_more, CodedSymbol {});
    for mi in 0..enc.mappers.len {
        var m = enc.mappers[mi];
        while m.last_idx < lim {
            let idx = mapper_next_index(m);
            if idx >= base && idx < lim {
                sym_add(out[out_base + (idx - base)], m.key, m.hash, 1);
            }
        }
        enc.mappers[mi] = m;
    }
    enc.next_i = lim;
}

pure inline fn cell_is_pure(c: const CodedSymbol&) -> bool {
    if c.count != 1 && c.count != -1 { return false; }
    return riblt_hash64(c.key_sum ^ 0x5249424C54323431) == c.hash_sum;
}

// Subtracts `remote` coded symbols from `local` (`diff = local - remote`) and peels all symmetric differences!
// Returns `true` iff decoding converged completely (every cell peeled to `(0, 0, 0)`), writing exact
// `only_local` (`count == +1`) and `only_remote` (`count == -1`) keys!
fn decode_diff(local_syms: const CodedSymbol[:], remote_syms: const CodedSymbol[:],
               only_local: u64[>..]&, only_remote: u64[>..]&) -> bool {
    only_local.clear();
    only_remote.clear();
    let n = min(local_syms.len, remote_syms.len);
    if n <= 0 { return local_syms.len == 0 && remote_syms.len == 0; }
    var cells: CodedSymbol[>..] = [];
    cells.resize(n, CodedSymbol {});
    // Bounded circular `deque<i64>` + `in_queue` dedup bitmap: reuses popped slots and guarantees
    // `queue.count <= n` (`queue.slots.len <= next_pow2(n)`) even under re-enqueue oscillation!
    var queue = deque<i64> {};
    var in_queue: u8[>..] = [];
    in_queue.resize(n, 0);
    for i in 0..n {
        let c = CodedSymbol {
            count:    local_syms[i].count - remote_syms[i].count,
            key_sum:  local_syms[i].key_sum ^ remote_syms[i].key_sum,
            hash_sum: local_syms[i].hash_sum ^ remote_syms[i].hash_sum,
        };
        cells[i] = c;
        if cell_is_pure(c) {
            in_queue[i] = 1;
            queue.push_back(i);
        }
    }
    while queue.count > 0 {
        let ci = queue.pop_front();
        in_queue[ci] = 0;
        let c = cells[ci];
        if !cell_is_pure(c) { continue; }
        if only_local.len + only_remote.len >= n {
            only_local.clear();
            only_remote.clear();
            return false;
        }
        let key = c.key_sum;
        let hash = c.hash_sum;
        let dir = c.count;
        if dir == 1 { only_local.push(key); } else { only_remote.push(key); }
        var m = mapper_init(key);
        var idx = mapper_next_index(m);
        while idx < n {
            sym_add(cells[idx], key, hash, -dir);
            if cell_is_pure(cells[idx]) && in_queue[idx] == 0 {
                in_queue[idx] = 1;
                queue.push_back(idx);
            }
            idx = mapper_next_index(m);
        }
    }
    for i in 0..n {
        if cells[i].count != 0 || cells[i].key_sum != 0 || cells[i].hash_sum != 0 {
            only_local.clear();
            only_remote.clear();
            return false;
        }
    }
    return true;
}

// Adaptive rateless reconciliation helper: streams coded symbols in geometric steps until `decode_diff`
// converges in 100% exact reconciliation, returning `(syms_used, ok)`.
fn reconcile_adaptive(local_keys: const u64[:], remote_keys: const u64[:],
                      only_local: u64[>..]&, only_remote: u64[>..]&,
                      max_syms: i64 = 65536) -> i64, bool {
    var el = Encoder {};
    var er = Encoder {};
    encoder_init(el, local_keys);
    encoder_init(er, remote_keys);
    var sl: CodedSymbol[>..] = [];
    var sr: CodedSymbol[>..] = [];
    var step: i64 = 16;
    while sl.len < max_syms {
        let take = min(step, max_syms - sl.len);
        encoder_emit_batch(el, take, sl);
        encoder_emit_batch(er, take, sr);
        if decode_diff(sl[..], sr[..], only_local, only_remote) {
            return sl.len, true;
        }
        step = min(step * 2, 4096);
    }
    return sl.len, false;
}

// Compact wire serialization (`24 B/symbol` LE) for `s3_dr` / `gfork_vsr` / `gfork_mem/sync` transport.
fn encode_wire(syms: const CodedSymbol[:], out: u8[>..]&) {
    out.clear();
    assert(syms.len <= 0xFFFFFFFF);
    binary::write_u32le(out, syms.len as! u32);
    for s in syms {
        binary::write_u64le(out, s.count as! u64);
        binary::write_u64le(out, s.key_sum);
        binary::write_u64le(out, s.hash_sum);
    }
}

fn decode_wire(raw: const u8[:], out: CodedSymbol[>..]&) -> bool {
    out.clear();
    if raw.len < 4 { return false; }
    let n = binary::u32le(raw, 0) as i64;
    if n < 0 || 4 + n * 24 != raw.len { return false; }
    var pos: i64 = 4;
    for _ in 0..n {
        let cnt = binary::u64le(raw, pos) as! i64;
        let ks = binary::u64le(raw, pos + 8);
        let hs = binary::u64le(raw, pos + 16);
        out.push(CodedSymbol { count: cnt, key_sum: ks, hash_sum: hs });
        pos += 24;
    }
    return true;
}
