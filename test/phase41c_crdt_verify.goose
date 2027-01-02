// Phase 41 / Stage 41C Verification Suite (`packages/gfork_crdt/` + `stdlib/law.goose`):
//   1. Z3 QF_BV proofs of ALL 5 semilattice + δ-soundness laws (`@law::commutative`, `@law::associative`,
//      `@law::idempotent` [binary], `@law::inflationary`, `@law::delta_sound`) with `0 unknown` (15/15 laws!)
//   2. Clamped `Hlc64` (+5 s max future-drift clamp, past deltas allowed for partition-heal SEC) &
//      bounded-epoch `DotContext` / `DotKernel` (atomic overflow, mismatched `max_replicas`, malformed `src`)
//   3. All 6 everyday δ-CRDTs: `GCounter`/`PNCounter` (AVX2 `max_u64x4` + saturation), `LWWReg<T>`, `MVReg<T>`,
//      `AWSet<K>` (zero persistent tombstones), `EWFlag`/`DWFlag` (zero tombstones), recursive `AWMap<K, V>`
//      + atomic failure rollback on every mutator
//   4. Canonical non-malleable `binary::*leb128` + `#bits` delta-group framing + BLAKE3 + `SharedPage<u8>`
//      (`law::check_non_malleable_bytes` + overlong ULEB128 / unsorted / duplicate / uncompacted cloud rejection)
//   5. Multi-replica chaos SEC convergence (4 replicas, shuffled/duplicated/reordered δ-delivery)
//   6. Transitive compile-time `#check #run gfork_crdt::forbid_crdt_on_strong_invariants()` + `@law` injection rejection
import std, proc, fs, test, law, binary;
import gfork_crdt from "../packages/gfork_crdt";
#import law;

// ---- 1. Z3 QF_BV Semilattice & δ-Soundness Algebra (ALL 5 laws checked by `--contracts=prove`) ----

// 1A. GCounter single-lane semilattice (`max` join, `<=` partial order, δ-inc soundness)
pure fn g_leq(a: u64, b: u64) -> bool { return a <= b; }

@law::commutative
@law::associative
@law::idempotent
@law::inflationary("g_leq")
pure fn g_join(a: u64, b: u64) -> u64 { return if a >= b { a } else { b }; }

pure fn g_inc_full(a: u64, by: u64) -> u64
requires a <= 0xFFFFFFFFFFFFFFFF - by {
    return a + by;
}

@law::delta_sound("g_inc_full", "g_join")
pure fn g_inc_delta(a: u64, by: u64) -> u64
requires a <= 0xFFFFFFFFFFFFFFFF - by {
    return a + by;
}

// 1B. LWWReg total-order `(hlc:48 << 16 | replica:16)` semilattice
pure fn lww_key_leq(a: u64, b: u64) -> bool { return a <= b; }

@law::commutative
@law::associative
@law::idempotent
@law::inflationary("lww_key_leq")
pure fn lww_key_join(a: u64, b: u64) -> u64 { return if a >= b { a } else { b }; }

// 1C. Causal DotKernel / AWSet / EWFlag 32-dot total semilattice:
//     packed `u64` state = `(ctx: u32 << 32) | dead: u32` (where `live = ctx & ~dead`).
//     Total over all 2^64 bit patterns -> unconditional commutativity, associativity, idempotence & inflation!
pure fn dot_ctx(s: u64) -> u32 { return (s >> 32) as! u32; }
pure fn dot_dead(s: u64) -> u32 { return (s & 0xFFFFFFFF) as! u32; }
pure fn dot_pack(ctx: u32, dead: u32) -> u64 { return ((ctx as u64) << 32) | dead; }

pure fn dot_leq(a: u64, b: u64) -> bool {
    let ca = dot_ctx(a);
    let da = dot_dead(a);
    let cb = dot_ctx(b);
    let db = dot_dead(b);
    return (ca & cb) == ca && (da & db) == da;
}

@law::commutative
@law::associative
@law::idempotent
@law::inflationary("dot_leq")
pure fn dot_join(a: u64, b: u64) -> u64 {
    return dot_pack(dot_ctx(a) | dot_ctx(b), dot_dead(a) | dot_dead(b));
}

pure fn dot_add_full(s: u64, bit: u32) -> u64
requires (bit & (bit - 1)) == 0 && bit != 0 && (dot_ctx(s) & bit) == 0 && (dot_dead(s) & bit) == 0 {
    return dot_pack(dot_ctx(s) | bit, dot_dead(s));
}

@law::delta_sound("dot_add_full", "dot_join")
pure fn dot_add_delta(s: u64, bit: u32) -> u64
requires (bit & (bit - 1)) == 0 && bit != 0 && (dot_ctx(s) & bit) == 0 && (dot_dead(s) & bit) == 0 {
    let _ = s;
    return dot_pack(bit, 0);
}

pure fn dot_rmv_full(s: u64) -> u64
requires (dot_dead(s) & ~dot_ctx(s)) == 0 {
    let c = dot_ctx(s);
    return dot_pack(c, c);
}

@law::delta_sound("dot_rmv_full", "dot_join")
pure fn dot_rmv_delta(s: u64) -> u64
requires (dot_dead(s) & ~dot_ctx(s)) == 0 {
    let live = dot_ctx(s) & ~dot_dead(s);
    return dot_pack(live, live);
}

#insert #run law::emit_proofs();

// Positive struct (not strong-invariant) allowed to embed CRDT fields:
struct PresenceDoc {
    views: gfork_crdt::GCounter,
    title: gfork_crdt::LWWReg<i64>,
}

#check #run gfork_crdt::forbid_crdt_on_strong_invariants();

fn test_1_z3_laws_runtime_sanity(r: test::Suite&) {
    let a = dot_pack(0x3, 0x1);
    let b = dot_pack(0x6, 0x2);
    let c = dot_pack(0xC, 0x4);
    let ok = LAW_Z3_PROOFS == 15 &&
             law_z3_0_g_join(10, 42) &&
             law_z3_1_g_join(10, 42, 7) &&
             law_z3_2_g_join(99) &&
             law_z3_3_g_join(10, 42) &&
             law_z3_4_g_inc_delta(100, 5) &&
             law_z3_5_lww_key_join(10, 20) &&
             law_z3_6_lww_key_join(10, 20, 30) &&
             law_z3_7_lww_key_join(77) &&
             law_z3_8_lww_key_join(10, 20) &&
             law_z3_9_dot_join(a, b) &&
             law_z3_10_dot_join(a, b, c) &&
             law_z3_11_dot_join(a) &&
             law_z3_11_dot_join(1) && // Even unnormalized u64 bit pattern satisfies total idempotence!
             law_z3_12_dot_join(a, b) &&
             law_z3_13_dot_add_delta(a, 0x4) &&
             law_z3_14_dot_rmv_delta(a);
    test::check(r, "z3_5_semilattice_and_delta_soundness_laws_15_of_15", ok);
}

fn test_2_hlc_clamp_and_bounded_dot_context(r: test::Suite&) {
    let h0 = gfork_crdt::hlc_pack(10000, 0);
    let h1, ok1 = gfork_crdt::hlc_tick(h0, 10000);
    let h2, ok2 = gfork_crdt::hlc_tick(h1, 10005);
    // Remote within +5 s drift succeeds; remote +5001 ms ahead & phys_ms > MAX_HLC_MS are REJECTED fail-closed!
    let rem_ok = gfork_crdt::hlc_pack(15005, 3);
    let rem_poison = gfork_crdt::hlc_pack(15006, 0);
    let h3, ok3 = gfork_crdt::hlc_recv(h2, rem_ok, 10005);
    let _, ok_poison = gfork_crdt::hlc_recv(h2, rem_poison, 10005);
    let bad_phys_rej = !gfork_crdt::hlc_within_drift(rem_ok, gfork_crdt::MAX_HLC_MS + 1);
    let sat = gfork_crdt::hlc_pack(10000, 0xFFFF);
    let _, ok_sat = gfork_crdt::hlc_tick(sat, 10000);
    let hlc_ok = ok1 && gfork_crdt::hlc_logical(h1) == 1 &&
                 ok2 && gfork_crdt::hlc_ms(h2) == 10005 && gfork_crdt::hlc_logical(h2) == 0 &&
                 ok3 && gfork_crdt::hlc_ms(h3) == 15005 && gfork_crdt::hlc_logical(h3) == 4 &&
                 !ok_poison && bad_phys_rej && !ok_sat;

    // Bounded-epoch `DotContext`: out-of-order cloud compaction + epoch isolation + mismatched `max_replicas`!
    var c1 = gfork_crdt::DotContext { epoch: 7, max_replicas: 16 };
    var c2 = gfork_crdt::DotContext { epoch: 7, max_replicas: 32 };
    var c_bad_ep = gfork_crdt::DotContext { epoch: 8, max_replicas: 16 };
    assert(gfork_crdt::ctx_add_dot(c1, 0, 3)); // out-of-order -> cloud
    assert(gfork_crdt::ctx_add_dot(c1, 0, 1)); // vv[0] = 1
    assert(c1.cloud_len == 1 && c1.vv[0] == 1);
    assert(gfork_crdt::ctx_add_dot(c2, 0, 2)); // bridges gap!
    assert(gfork_crdt::ctx_add_dot(c2, 20, 1)); // replica 20 > c1.max_replicas(16) -> widens atomically!
    assert(gfork_crdt::ctx_join(c1, c2));
    let compact_ok = c1.vv[0] == 3 && c1.vv[20] == 1 && c1.max_replicas == 32 &&
                     c1.cloud_len == 0 && !gfork_crdt::ctx_join(c1, c_bad_ep);

    // Atomic overflow check: `ctx_join` cloud overflow MUST leave `dst.epoch`, `dst.vv`, and `dst.cloud` UNTOUCHED!
    var cov = gfork_crdt::DotContext { epoch: 0, max_replicas: 64 };
    var all_64 = true;
    for k in 0..64 {
        if !gfork_crdt::ctx_add_dot(cov, 0, (k * 2 + 2) as! u64) { all_64 = false; }
    }
    var src_ov = gfork_crdt::DotContext { epoch: 99, max_replicas: 64 };
    assert(gfork_crdt::ctx_add_dot(src_ov, 1, 1));
    assert(gfork_crdt::ctx_add_dot(src_ov, 1, 5)); // +1 cloud dot -> 65 > 64 -> MUST fail atomically!
    let ov_rej = all_64 && !gfork_crdt::ctx_add_dot(cov, 0, 200) &&
                 !gfork_crdt::ctx_join(cov, src_ov) &&
                 cov.epoch == 0 && cov.vv[1] == 0 && cov.cloud_len == 64;

    // Untrusted `DotKernel` join rejects entry outside `src.ctx` & duplicate dots!
    var dk_dst = gfork_crdt::DotKernel<i64> {};
    var dk_bad = gfork_crdt::DotKernel<i64> {};
    dk_bad.entries.push(gfork_crdt::DotEntry<i64> { replica: 0, seq: 9, val: 1 }); // not in dk_bad.ctx!
    var dk_dup = gfork_crdt::DotKernel<i64> {};
    assert(gfork_crdt::ctx_add_dot(dk_dup.ctx, 0, 1));
    dk_dup.entries.push(gfork_crdt::DotEntry<i64> { replica: 0, seq: 1, val: 1 });
    dk_dup.entries.push(gfork_crdt::DotEntry<i64> { replica: 0, seq: 1, val: 2 }); // duplicate dot!
    let bad_src_rej = !gfork_crdt::dk_join(dk_dst, dk_bad) && !gfork_crdt::dk_join(dk_dst, dk_dup);

    test::check(r, "clamped_hlc64_and_atomic_bounded_dot_context", hlc_ok && compact_ok && ov_rej && bad_src_rej);
}

fn test_3_six_everyday_delta_crdts(r: test::Suite&) {
    // 3.1 GCounter & PNCounter (AVX2 `max_u64x4` + bulk parity + saturation)
    var g1 = gfork_crdt::GCounter {};
    var g2 = gfork_crdt::GCounter {};
    var gd = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(g1, 0, 10, gd));
    gfork_crdt::gcounter_join(g2, gd);
    assert(gfork_crdt::gcounter_inc(g2, 5, 25, gd));
    gfork_crdt::gcounter_join(g1, gd);
    var b_dst: u64[19] = [0; 19];
    var b_src: u64[19] = [0; 19];
    for i in 0..19 { b_dst[i] = (i * 3) as! u64; b_src[i] = ((18 - i) * 4) as! u64; }
    gfork_crdt::gcounter_merge_bulk_avx2(b_dst[..], b_src[..]);
    var bulk_ok = true;
    for i in 0..19 {
        let a = (i * 3) as! u64; let b = ((18 - i) * 4) as! u64;
        if b_dst[i] != (if a >= b { a } else { b }) { bulk_ok = false; }
    }
    var pn1 = gfork_crdt::PNCounter {};
    var pn2 = gfork_crdt::PNCounter {};
    var pnd = gfork_crdt::PNCounter {};
    assert(gfork_crdt::pncounter_inc(pn1, 0, 50, pnd));
    gfork_crdt::pncounter_join(pn2, pnd);
    assert(gfork_crdt::pncounter_dec(pn2, 1, 65, pnd));
    gfork_crdt::pncounter_join(pn1, pnd);
    var pn_sat = gfork_crdt::PNCounter {};
    pn_sat.p.slots[0] = gfork_crdt::U64_MAX;
    var pn_neg_sat = gfork_crdt::PNCounter {};
    pn_neg_sat.n.slots[0] = gfork_crdt::U64_MAX;
    let cnt_ok = gfork_crdt::gcounter_value(g1) == 35 && gfork_crdt::gcounter_value(g2) == 35 &&
                 bulk_ok && gfork_crdt::pncounter_value(pn1) == -15 &&
                 gfork_crdt::pncounter_value(pn_sat) == 9223372036854775807 &&
                 gfork_crdt::pncounter_value(pn_neg_sat) == -9223372036854775807 - 1;

    // 3.2 Clamped-HLC LWWReg<i64> (tie-break + future drift + invalid phys_ms rejection)
    var l1 = gfork_crdt::LWWReg<i64> { val: 0 };
    var l2 = gfork_crdt::LWWReg<i64> { val: 0 };
    var ld1 = gfork_crdt::LWWReg<i64> { val: 0 };
    var ld2 = gfork_crdt::LWWReg<i64> { val: 0 };
    assert(gfork_crdt::lww_set(l1, 1, 20000, 111, ld1));
    assert(gfork_crdt::lww_set(l2, 2, 20000, 222, ld2)); // Same HLC -> replica 2 wins!
    let poison_reg = gfork_crdt::LWWReg<i64> { val: 999, hlc: gfork_crdt::hlc_pack(30000, 0), replica: 9 };
    let poison_rej = !gfork_crdt::lww_recv_join(l1, poison_reg, 20000) &&
                     !gfork_crdt::lww_recv_join(l1, poison_reg, gfork_crdt::MAX_HLC_MS + 1);
    assert(gfork_crdt::lww_recv_join(l1, ld2, 20000));
    assert(gfork_crdt::lww_recv_join(l2, ld1, 20000));
    let lww_ok = poison_rej && l1.val == 222 && l2.val == 222;

    // 3.3 MVReg<i64> (concurrent siblings + atomic invalid-replica guard!)
    var mv1 = gfork_crdt::MVReg<i64> {};
    var mv2 = gfork_crdt::MVReg<i64> {};
    var mvd = gfork_crdt::MVReg<i64> {};
    assert(gfork_crdt::mvreg_write(mv1, 0, 10, mvd));
    // Invalid replica MUST NOT wipe live value!
    let mv_atom = !gfork_crdt::mvreg_write(mv1, 999, 777, mvd) && gfork_crdt::mvreg_len(mv1) == 1;
    var mvd2 = gfork_crdt::MVReg<i64> {};
    assert(gfork_crdt::mvreg_write(mv2, 1, 20, mvd2));
    assert(gfork_crdt::mvreg_join(mv1, mvd2));
    let sib_ok = gfork_crdt::mvreg_len(mv1) == 2;
    assert(gfork_crdt::mvreg_write(mv1, 0, 30, mvd));
    assert(gfork_crdt::mvreg_join(mv2, mvd));
    let mv_ok = mv_atom && sib_ok && gfork_crdt::mvreg_len(mv1) == 1 && gfork_crdt::mvreg_len(mv2) == 1 && mv2.dk.entries[0].val == 30;

    // 3.4 AWSet<i64> (add-wins, ZERO persistent tombstones, AND atomic failure!)
    var s1 = gfork_crdt::AWSet<i64> {};
    var s2 = gfork_crdt::AWSet<i64> {};
    var sd = gfork_crdt::AWSet<i64> {};
    assert(gfork_crdt::awset_add(s1, 0, 42, sd));
    // Invalid replica MUST NOT delete existing key 42!
    let aw_atom = !gfork_crdt::awset_add(s1, 999, 42, sd) && gfork_crdt::awset_contains(s1, 42);
    assert(gfork_crdt::awset_join(s2, sd));
    var sd_rm = gfork_crdt::AWSet<i64> {};
    var sd_re = gfork_crdt::AWSet<i64> {};
    assert(gfork_crdt::awset_remove(s1, 42, sd_rm));
    assert(gfork_crdt::awset_add(s2, 1, 42, sd_re));
    assert(gfork_crdt::awset_join(s1, sd_re) && gfork_crdt::awset_join(s2, sd_rm));
    let aw_win = gfork_crdt::awset_contains(s1, 42) && gfork_crdt::awset_contains(s2, 42);
    assert(gfork_crdt::awset_remove(s1, 42, sd_rm));
    assert(gfork_crdt::awset_join(s2, sd_rm));
    let aw_ok = aw_atom && aw_win && !gfork_crdt::awset_contains(s1, 42) && !gfork_crdt::awset_contains(s2, 42) &&
                s1.dk.entries.len == 0 && s2.dk.entries.len == 0;

    // 3.5 EWFlag & DWFlag (conflict semantics, ZERO tombstones, AND atomic failure!)
    var ef1 = gfork_crdt::EWFlag {}; var ef2 = gfork_crdt::EWFlag {};
    var efd1 = gfork_crdt::EWFlag {}; var efd2 = gfork_crdt::EWFlag {};
    assert(gfork_crdt::ewflag_enable(ef1, 0, efd1));
    let ef_atom = !gfork_crdt::ewflag_enable(ef1, 999, efd1) && gfork_crdt::ewflag_read(ef1);
    assert(gfork_crdt::ewflag_join(ef2, efd1));
    assert(gfork_crdt::ewflag_disable(ef1, efd1));
    assert(gfork_crdt::ewflag_enable(ef2, 1, efd2));
    assert(gfork_crdt::ewflag_join(ef1, efd2) && gfork_crdt::ewflag_join(ef2, efd1));
    let ew_win = ef_atom && gfork_crdt::ewflag_read(ef1) && gfork_crdt::ewflag_read(ef2);

    var df1 = gfork_crdt::DWFlag {}; var df2 = gfork_crdt::DWFlag {};
    var dfd1 = gfork_crdt::DWFlag {}; var dfd2 = gfork_crdt::DWFlag {};
    assert(gfork_crdt::dwflag_disable(df1, 0, dfd1));
    let df_atom = !gfork_crdt::dwflag_disable(df1, 999, dfd1) && !gfork_crdt::dwflag_read(df1);
    assert(gfork_crdt::dwflag_join(df2, dfd1));
    assert(gfork_crdt::dwflag_enable(df1, dfd1));
    assert(gfork_crdt::dwflag_disable(df2, 1, dfd2));
    assert(gfork_crdt::dwflag_join(df1, dfd2) && gfork_crdt::dwflag_join(df2, dfd1));
    let dw_win = df_atom && !gfork_crdt::dwflag_read(df1) && !gfork_crdt::dwflag_read(df2);
    let fl_ok = ew_win && dw_win;

    // 3.6 Recursive AWMap<i64, GCounter> (concurrent nested merge + atomic failure!)
    var m1 = gfork_crdt::AWMap<i64, gfork_crdt::GCounter> {};
    var m2 = gfork_crdt::AWMap<i64, gfork_crdt::GCounter> {};
    var md1 = gfork_crdt::AWMap<i64, gfork_crdt::GCounter> {};
    var md2 = gfork_crdt::AWMap<i64, gfork_crdt::GCounter> {};
    var gc_a = gfork_crdt::GCounter {}; var _t1 = gfork_crdt::GCounter {};
    var gc_b = gfork_crdt::GCounter {}; var _t2 = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(gc_a, 0, 12, _t1));
    assert(gfork_crdt::gcounter_inc(gc_b, 1, 30, _t2));
    assert(gfork_crdt::awmap_put(m1, 0, 7, gc_a, md1));
    // Invalid replica MUST NOT delete existing key 7!
    let map_atom = !gfork_crdt::awmap_put(m1, 999, 7, gc_b, md2) && m1.dk.entries.len == 1;
    assert(gfork_crdt::awmap_put(m2, 1, 7, gc_b, md2));
    assert(gfork_crdt::awmap_join(m1, md2) && gfork_crdt::awmap_join(m2, md1));
    var out1 = gfork_crdt::GCounter {};
    var out2 = gfork_crdt::GCounter {};
    let f1 = gfork_crdt::awmap_get_merged(m1, 7, out1) { acc, v => gfork_crdt::gcounter_join(acc, v); };
    let f2 = gfork_crdt::awmap_get_merged(m2, 7, out2) { acc, v => gfork_crdt::gcounter_join(acc, v); };
    let map_ok = map_atom && f1 && f2 && gfork_crdt::gcounter_value(out1) == 42 && gfork_crdt::gcounter_value(out2) == 42;

    test::check(r, "six_everyday_delta_crdts_zero_tombstones_atomic_and_recursive_awmap",
                cnt_ok && lww_ok && mv_ok && aw_ok && fl_ok && map_ok);
}

fn rt_gcounter_wire(inp: const u8[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0;
    var g = gfork_crdt::GCounter {};
    if !gfork_crdt::decode_gcounter_delta(inp, pos, g) || pos != inp.len { return false; }
    gfork_crdt::encode_gcounter_delta(g, out);
    return true;
}

fn rt_dotctx_wire(inp: const u8[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0;
    var c = gfork_crdt::DotContext {};
    if !gfork_crdt::decode_dot_context(inp, pos, c) || pos != inp.len { return false; }
    gfork_crdt::encode_dot_context(c, out);
    return true;
}

fn rt_delta_group_wire(inp: const u8[:], out: u8[>..]&) -> bool {
    let h = gfork_crdt::decode_delta_group(inp);
    if !h.ok { return false; }
    return gfork_crdt::encode_delta_group(h.kind, h.flags, h.epoch, inp[h.off..h.off + h.len], out);
}

fn test_4_leb128_bits_wire_and_shared_page(r: test::Suite&) {
    var g = gfork_crdt::GCounter {};
    var gd = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(g, 3, 123456, gd));
    assert(gfork_crdt::gcounter_inc(g, 19, 99, gd));
    var pay: u8[>..] = [];
    gfork_crdt::encode_gcounter_delta(g, pay);
    let sp, fok = gfork_crdt::freeze_delta_shared(gfork_crdt::KIND_GCOUNTER, 0, 42, pay[..]);
    defer shared_release(sp);
    var raw: u8[>..] = [];
    let hdr = gfork_crdt::read_delta_shared(sp, raw);
    var pos: i64 = 0;
    var g_rt = gfork_crdt::GCounter {};
    let dec_ok = fok && hdr.ok && hdr.kind == gfork_crdt::KIND_GCOUNTER && hdr.epoch == 42 &&
                 gfork_crdt::decode_gcounter_delta(raw[hdr.off..hdr.off + hdr.len], pos, g_rt) &&
                 pos == hdr.len && gfork_crdt::gcounter_value(g_rt) == 123555;
    let dig = gfork_crdt::delta_digest32(raw[..]);
    var dig_nz = false;
    for b in dig { if b != 0 { dig_nz = true; break; } }

    // Canonical DotContext ULEB128 roundtrip + deterministic cloud sort order!
    var ctx_a = gfork_crdt::DotContext { epoch: 9, max_replicas: 32 };
    assert(gfork_crdt::ctx_add_dot(ctx_a, 2, 1) && gfork_crdt::ctx_add_dot(ctx_a, 2, 5) && gfork_crdt::ctx_add_dot(ctx_a, 1, 3));
    var ctx_b = gfork_crdt::DotContext { epoch: 9, max_replicas: 32 };
    assert(gfork_crdt::ctx_add_dot(ctx_b, 1, 3) && gfork_crdt::ctx_add_dot(ctx_b, 2, 1) && gfork_crdt::ctx_add_dot(ctx_b, 2, 5));
    var cb_a: u8[>..] = [];
    var cb_b: u8[>..] = [];
    gfork_crdt::encode_dot_context(ctx_a, cb_a);
    gfork_crdt::encode_dot_context(ctx_b, cb_b);
    let canon_det = cb_a[..] == cb_b[..];

    // EverParse non-malleability fuzzer across ALL 3 wire codecs!
    let nm_ok = law::check_non_malleable_bytes(pay[..]) { inp, out => rt_gcounter_wire(inp, out) } &&
                law::check_non_malleable_bytes(cb_a[..]) { inp, out => rt_dotctx_wire(inp, out) } &&
                law::check_non_malleable_bytes(raw[..]) { inp, out => rt_delta_group_wire(inp, out) };

    // Explicit rejections: overlong ULEB128 (`0x80 0x00`), unsorted cloud, uncompacted cloud (`vv[r]+1`), & atomic `pos`!
    let overlong_gc: u8[2] = [0x80, 0x00];
    var bad_pos: i64 = 0;
    var tmp_gc = gfork_crdt::GCounter {};
    let overlong_rej = !gfork_crdt::decode_gcounter_delta(overlong_gc[..], bad_pos, tmp_gc) && bad_pos == 0;
    // Unsorted cloud dots: epoch=0, mr=4, nz=0, cl=2, (2,5), (1,3)
    let unsorted_ctx: u8[8] = [0, 4, 0, 2, 2, 5, 1, 3];
    var bad_cpos: i64 = 0;
    var tmp_ctx = gfork_crdt::DotContext {};
    let unsorted_rej = !gfork_crdt::decode_dot_context(unsorted_ctx[..], bad_cpos, tmp_ctx) && bad_cpos == 0;
    // Uncompacted cloud dot: epoch=0, mr=4, nz=0, cl=1, (0, 1) when vv[0]==0
    let uncomp_ctx: u8[6] = [0, 4, 0, 1, 0, 1];
    let uncomp_rej = !gfork_crdt::decode_dot_context(uncomp_ctx[..], bad_cpos, tmp_ctx) && bad_cpos == 0;

    // Caller-constructed uncompacted/duplicate `DotContext` normalizes cleanly on encode -> valid canonical roundtrip!
    var raw_uncomp = gfork_crdt::DotContext { epoch: 1, max_replicas: 8 };
    raw_uncomp.cloud[0] = gfork_crdt::Dot { replica: 0, seq: 1 };
    raw_uncomp.cloud[1] = gfork_crdt::Dot { replica: 0, seq: 5 };
    raw_uncomp.cloud[2] = gfork_crdt::Dot { replica: 0, seq: 5 };
    raw_uncomp.cloud_len = 3;
    var norm_b: u8[>..] = [];
    gfork_crdt::encode_dot_context(raw_uncomp, norm_b);
    var npos: i64 = 0;
    var norm_rt = gfork_crdt::DotContext {};
    let norm_ok = gfork_crdt::decode_dot_context(norm_b[..], npos, norm_rt) && npos == norm_b.len &&
                  norm_rt.vv[0] == 1 && norm_rt.cloud_len == 1 && norm_rt.cloud[0].seq == 5;

    test::check(r, "canonical_non_malleable_leb128_bits_blake3_and_shared_page",
                dec_ok && dig_nz && canon_det && nm_ok && overlong_rej && unsorted_rej && uncomp_rej && norm_ok);
}

fn test_5_chaos_sec_convergence(r: test::Suite&) {
    var gcs: gfork_crdt::GCounter[4] = [gfork_crdt::GCounter {}; 4];
    var lwws: gfork_crdt::LWWReg<i64>[4] = [gfork_crdt::LWWReg<i64> { val: 0 }; 4];
    var set0 = gfork_crdt::AWSet<i64> {};
    var set1 = gfork_crdt::AWSet<i64> {};
    var set2 = gfork_crdt::AWSet<i64> {};
    var set3 = gfork_crdt::AWSet<i64> {};
    var ef0 = gfork_crdt::EWFlag {};
    var ef1 = gfork_crdt::EWFlag {};
    var ef2 = gfork_crdt::EWFlag {};
    var ef3 = gfork_crdt::EWFlag {};

    var gc_d: gfork_crdt::GCounter[>..] = [];
    var lw_d: gfork_crdt::LWWReg<i64>[>..] = [];
    var sw_ctx: gfork_crdt::DotContext[>..] = [];
    var sw_off: i64[>..] = [];
    var sw_len: i64[>..] = [];
    var sw_pool: gfork_crdt::DotEntry<i64>[>..] = [];
    var ef_ctx: gfork_crdt::DotContext[>..] = [];
    var ef_off: i64[>..] = [];
    var ef_len: i64[>..] = [];
    var ef_pool: gfork_crdt::DotEntry<u8>[>..] = [];

    var rng: u64 = 0x41C00001DEADBEEF;
    for step in 0..120 {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        let rep = (rng & 3) as! i64;
        let key = ((rng >> 4) & 7) as! i64;
        let by = ((rng >> 8) & 15) + 1;
        var gd = gfork_crdt::GCounter {};
        assert(gfork_crdt::gcounter_inc(gcs[rep], rep as! u16, by, gd));
        gc_d.push(gd);

        var ld = gfork_crdt::LWWReg<i64> { val: 0 };
        assert(gfork_crdt::lww_set(lwws[rep], rep as! u16, (50000 + step * 3) as! u64, (step * 10 + rep), ld));
        lw_d.push(ld);

        var sd = gfork_crdt::AWSet<i64> {};
        let do_add = ((rng >> 12) & 1) == 0;
        if rep == 0 {
            assert(if do_add { gfork_crdt::awset_add(set0, 0, key, sd) } else { gfork_crdt::awset_remove(set0, key, sd) });
        } else if rep == 1 {
            assert(if do_add { gfork_crdt::awset_add(set1, 1, key, sd) } else { gfork_crdt::awset_remove(set1, key, sd) });
        } else if rep == 2 {
            assert(if do_add { gfork_crdt::awset_add(set2, 2, key, sd) } else { gfork_crdt::awset_remove(set2, key, sd) });
        } else {
            assert(if do_add { gfork_crdt::awset_add(set3, 3, key, sd) } else { gfork_crdt::awset_remove(set3, key, sd) });
        }
        sw_ctx.push(sd.dk.ctx);
        sw_off.push(sw_pool.len);
        sw_len.push(sd.dk.entries.len);
        for e in sd.dk.entries { sw_pool.push(e); }

        var ed = gfork_crdt::EWFlag {};
        let do_en = ((rng >> 13) & 1) == 0;
        if rep == 0 {
            assert(if do_en { gfork_crdt::ewflag_enable(ef0, 0, ed) } else { gfork_crdt::ewflag_disable(ef0, ed) });
        } else if rep == 1 {
            assert(if do_en { gfork_crdt::ewflag_enable(ef1, 1, ed) } else { gfork_crdt::ewflag_disable(ef1, ed) });
        } else if rep == 2 {
            assert(if do_en { gfork_crdt::ewflag_enable(ef2, 2, ed) } else { gfork_crdt::ewflag_disable(ef2, ed) });
        } else {
            assert(if do_en { gfork_crdt::ewflag_enable(ef3, 3, ed) } else { gfork_crdt::ewflag_disable(ef3, ed) });
        }
        ef_ctx.push(ed.dk.ctx);
        ef_off.push(ef_pool.len);
        ef_len.push(ed.dk.entries.len);
        for e in ed.dk.entries { ef_pool.push(e); }
    }

    let strides: i64[4] = [1, 7, 13, 19];
    var tmp_s = gfork_crdt::AWSet<i64> {};
    var tmp_e = gfork_crdt::EWFlag {};
    for rep in 0..4 {
        let st = strides[rep];
        for pass in 0..2 {
            var idx: i64 = (rep * 11 + pass * 5) % 120;
            for _ in 0..120 {
                gfork_crdt::gcounter_join(gcs[rep], gc_d[idx]);
                gfork_crdt::lww_join(lwws[rep], lw_d[idx]);
                tmp_s.dk.ctx = sw_ctx[idx];
                tmp_s.dk.entries.clear();
                for j in sw_off[idx]..sw_off[idx] + sw_len[idx] { tmp_s.dk.entries.push(sw_pool[j]); }
                tmp_e.dk.ctx = ef_ctx[idx];
                tmp_e.dk.entries.clear();
                for j in ef_off[idx]..ef_off[idx] + ef_len[idx] { tmp_e.dk.entries.push(ef_pool[j]); }
                if rep == 0 {
                    assert(gfork_crdt::awset_join(set0, tmp_s));
                    assert(gfork_crdt::ewflag_join(ef0, tmp_e));
                } else if rep == 1 {
                    assert(gfork_crdt::awset_join(set1, tmp_s));
                    assert(gfork_crdt::ewflag_join(ef1, tmp_e));
                } else if rep == 2 {
                    assert(gfork_crdt::awset_join(set2, tmp_s));
                    assert(gfork_crdt::ewflag_join(ef2, tmp_e));
                } else {
                    assert(gfork_crdt::awset_join(set3, tmp_s));
                    assert(gfork_crdt::ewflag_join(ef3, tmp_e));
                }
                idx = (idx + st) % 120;
            }
        }
    }

    var conv = true;
    let v0 = gfork_crdt::gcounter_value(gcs[0]);
    let f0 = gfork_crdt::ewflag_read(ef0);
    if gfork_crdt::ewflag_read(ef1) != f0 || gfork_crdt::ewflag_read(ef2) != f0 || gfork_crdt::ewflag_read(ef3) != f0 {
        conv = false;
    }
    for rep in 1..4 {
        if gfork_crdt::gcounter_value(gcs[rep]) != v0 { conv = false; }
        if lwws[rep].val != lwws[0].val || lwws[rep].hlc != lwws[0].hlc { conv = false; }
    }
    for k in 0..8 {
        let c0 = gfork_crdt::awset_contains(set0, k);
        if gfork_crdt::awset_contains(set1, k) != c0 ||
           gfork_crdt::awset_contains(set2, k) != c0 ||
           gfork_crdt::awset_contains(set3, k) != c0 {
            conv = false;
        }
    }
    test::check(r, "chaos_sec_4replica_reordered_duplicated_delta_convergence", conv && v0 > 0);
}

fn resolve_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if env("GOOSE_EXE", out) && out.len > 0 { return; }
    if TARGET_OS == "windows" {
        out.append("build_win\\goose.exe");
    } else if file_exists("/home/dadhi/goose_wsl_mod/goose") {
        out.append("/home/dadhi/goose_wsl_mod/goose");
    } else if file_exists("build/goose") {
        out.append("build/goose");
    } else {
        out.append("goose");
    }
}

fn run_compile_fail_diag(tmp_path: const u8[:], src: const u8[:], want_diag: const u8[:]) -> bool {
    let _ = fs::make_dirs(".work");
    if !write_file(tmp_path, src) { return false; }
    var exe: u8[>..] = [];
    resolve_goose_exe(exe);
    let exe_s: const u8[:] = exe[..];
    let res = proc::run([exe_s, "check", tmp_path]);
    let _ = delete_file(tmp_path);
    return res.code != 0 && (find(res.err[..], want_diag) >= 0 || find(res.out[..], want_diag) >= 0);
}

fn test_6_compile_time_strong_invariant_ban_and_law_injection(r: test::Suite&) {
    let ban = "is forbidden on strong-invariant struct";
    // Direct sealed/financial/auth/inventory bans
    let c1 = run_compile_fail_diag(".work/neg_crdt_sealed.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\nsealed struct BadLedger invariant self.cap > 0 { bal: gfork_crdt::GCounter, cap: u64 = 1 }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c2 = run_compile_fail_diag(".work/neg_crdt_fin.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\n@financial struct BadInvoice { amt: gfork_crdt::PNCounter }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c3 = run_compile_fail_diag(".work/neg_crdt_auth.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\n@auth_revocation struct BadRevoke { ids: gfork_crdt::AWSet<u64> }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c4 = run_compile_fail_diag(".work/neg_crdt_inv.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\n@inventory struct BadStock { qty: gfork_crdt::LWWReg<i64> }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    // Transitive bypass resistance: fixed array, wrapper struct, type alias, enum variant, field-level note!
    let c5 = run_compile_fail_diag(".work/neg_crdt_arr.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\n@financial struct BadArr { bals: gfork_crdt::GCounter[4] }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c6 = run_compile_fail_diag(".work/neg_crdt_wrap.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\nstruct Wrap { inner: gfork_crdt::GCounter }\n@financial struct BadWrap { w: Wrap }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c7 = run_compile_fail_diag(".work/neg_crdt_alias.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\ntype MyCnt = gfork_crdt::PNCounter;\n@inventory struct BadAlias { c: MyCnt }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c8 = run_compile_fail_diag(".work/neg_crdt_enum.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\nenum BadVal { Cnt { c: gfork_crdt::GCounter }, None }\n@auth_revocation struct BadEnum { v: BadVal }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    let c9 = run_compile_fail_diag(".work/neg_crdt_fld.goose",
        "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\nstruct Mixed { @financial bal: gfork_crdt::GCounter }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n", ban);
    // `@law` code-injection attempt MUST be rejected at compile time!
    let c10 = run_compile_fail_diag(".work/neg_law_inj.goose",
        "import std, law;\n#import law;\n@law::inflationary(\"true || g\")\npure fn bad_op(a: u64, b: u64) -> u64 { return a; }\n#insert #run law::emit_proofs();\nfn main() {}\n",
        "requires valid `leq` identifier");
    // Positive non-collision check: a clean struct in another module sharing a short name with a CRDT wrapper MUST pass!
    let ns_ok = write_file(".work/pos_crdt_ns_a.goose",
                           "namespace ns_a;\nimport gfork_crdt from \"../packages/gfork_crdt\";\nstruct SharedName { v: gfork_crdt::GCounter }\n") &&
                write_file(".work/pos_crdt_ns_b.goose",
                           "import std;\nimport gfork_crdt from \"../packages/gfork_crdt\";\nimport pos_crdt_ns_a;\nstruct SharedName { cents: i64 = 0 }\n@financial struct CleanAccount { s: SharedName }\n#check #run gfork_crdt::forbid_crdt_on_strong_invariants();\nfn main() {}\n");
    var ns_pass = false;
    if ns_ok {
        var exe: u8[>..] = [];
        resolve_goose_exe(exe);
        let exe_s: const u8[:] = exe[..];
        let res = proc::run([exe_s, "check", ".work/pos_crdt_ns_b.goose"]);
        ns_pass = res.code == 0;
    }
    let _ = delete_file(".work/pos_crdt_ns_a.goose");
    let _ = delete_file(".work/pos_crdt_ns_b.goose");
    test::check(r, "transitive_crdt_invariant_ban_9_vectors_and_law_injection_reject",
                c1 && c2 && c3 && c4 && c5 && c6 && c7 && c8 && c9 && c10 && ns_pass);
}

fn main() {
    var r = test::Suite {};
    print("=== Phase 41 / Stage 41C Everyday δ-CRDT Verification Suite ===\n");
    test_1_z3_laws_runtime_sanity(r);
    test_2_hlc_clamp_and_bounded_dot_context(r);
    test_3_six_everyday_delta_crdts(r);
    test_4_leb128_bits_wire_and_shared_page(r);
    test_5_chaos_sec_convergence(r);
    test_6_compile_time_strong_invariant_ban_and_law_injection(r);
    if test::finish(r, "phase41c_crdt_verify") != 0 {
        abort("phase41c_crdt_verify failed");
    }
}
