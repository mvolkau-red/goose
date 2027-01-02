// Phase 54A (`54A-UPSTREAM-SYNC-76077934`): Comprehensive Verification of Upstream 17-Commit Wave
// (`56c7baa2..76077934`) + All 6 Silent P0 Gfork Integration Guards + R1 Audit Fixes:
//   T1: Packed recursive struct trees (`9413d74d`) + `ContainsExplicitAlign` `seen` set (anti-2^32 freeze)
//   T2: Direct recursive variant trees (`f9a6c8c6`/`8a413fb7`) + `PayloadAt(ei, vi)` on by-ref & by-val N-ary
//       multi-dispatch (`codegen_calls.h:1086,1152`) & guarded/by-val `match` (`codegen_nodes.h:1119`) +
//       `TypeByteSize`/`TypeAlignOf`/`TypeHoldsNote` `seen` sets & `TY_VARIANT` (`ExprHolder`, `VarRec.Node`)
//   T3: Statement-ordered checks (`13b0ef9f`) + `checkfree` Z3 `nochk` + unsigned `FixedDivX` (`arm=true`) +
//       `soa struct` `ColRowLoc` + dead operands (`2d8ab58e`) + cyclic zero-sized `return from` (`EraseZeroSpec`)
//   T4: `stdlib/deque.goose`, `dictionary::add<K>`, SIMD-SwissTable `string_interner`, `hash_mix` top-bit spread,
//       & `json::jsonb_apply_patch_op` pre-filled `out` + all 3 fail-closed error paths
//   T5: Negative & positive compiler checks: `B_MPOLL` `ZeroEnds` reject + `mpoll<Expr..>` accept, `#align` inside
//       recursive tree reject, `sizeof<Expr..>`/`offsetof<ExprHolder, n>` fail-closed reject, standalone stdlib
//       uncalled-fn check (`76077934`) vs imported skip (`36b2bfd3`), & 4 fixed stdlib modules standalone check
//   T6: Recursive types through `copy`, `pure`, Z3 `IsOwnedLocal`/`ContainsRefOrSlice`, & `#secret` walkers
import std, dictionary, deque, json, os, fs, proc;
#import comptime;

fn pass(name: const u8[:]) { print("PASS: ", name, "\n"); }

// ---- T1: Packed Recursive Struct Tree (would freeze 2^32 without `seen` set in `ContainsExplicitAlign`!) ----
struct RecTree {
    tag:   u32             = 0,
    left:  RecTree[varint] = [],
    right: RecTree[u16]    = [],
}

recursive fn build_rec_tree(depth: i64, id: u32) -> RecTree {
    if depth <= 0 { return RecTree { tag: id, left: [], right: [] }; }
    return RecTree {
        tag: id,
        left: [build_rec_tree(depth - 1, id * 2 + 1)],
        right: [build_rec_tree(depth - 1, id * 2 + 2)],
    };
}

pure recursive fn sum_rec_tree(t: const RecTree&) -> u64 {
    var s: u64 = t.tag;
    for l in t.left { s += sum_rec_tree(l); }
    for r in t.right { s += sum_rec_tree(r); }
    return s;
}

// ---- T2: Direct Recursive Variant (`SizeWord` after tag!) + N-ary Multi-Dispatch + Guarded/By-Val `match` ----
enum Expr {
    Num { v: i64 },
    Neg { e: Expr.. },
    Add { l: Expr.., r: Expr.. },
}

// Exercises `DT_LAYOUT` (`FieldByteOffsets`/`TypeByteSize`/`TypeAlignOf`) directly on cyclic `TY_ENUM` & `TY_VARIANT`!
struct ExprHolder {
    e: Expr..  = Expr.Num { v: 0 },
    n: Expr.Neg = Expr.Neg { e: Expr.Num { v: 0 } },
}

// Direct variant self-recursion exercises `TY_VARIANT` `seen` guard in `TypeHoldsNote`, `TypeByteSize`, `TypeAlignOf`!
enum VarRec {
    Node { v: i64, kids: VarRec.Node[] },
}

#assert !holds_note<VarRec.Node, "secret">;

recursive fn mk_expr(d: i64, base: i64) -> Expr.. {
    if d <= 0 { return Expr.Num { v: base }; }
    if (d % 2) == 1 { return Expr.Neg { e: mk_expr(d - 1, base + 1) }; }
    return Expr.Add { l: mk_expr(d - 1, base + 2), r: mk_expr(d - 1, base + 3) };
}

// Guarded `match` on direct recursive `Expr..` exercises `MatchExpr::CgAny` `bind_enum` (`codegen_nodes.h:1119`)!
recursive fn eval_guarded(e: const Expr..&) -> i64 {
    return match e {
        .Num(&n) if n.v < 0 => -n.v,
        .Num(&n) => n.v,
        .Neg(&g) if eval_guarded(g.e) == 0 => 999,
        .Neg(&g) => -eval_guarded(g.e),
        .Add(&a) if eval_guarded(a.l) > 100000 => 100000,
        .Add(&a) => eval_guarded(a.l) + eval_guarded(a.r),
    };
}

// By-value match binding on a variable-size recursive variant (`codegen_nodes.h:1128-1137`)!
fn eval_byval_neg(e: const Expr..&) -> i64 {
    return match e {
        .Neg(g) => -eval_guarded(g.e),
        .Add(a) => eval_guarded(a.l) + eval_guarded(a.r),
        .Num(n) => n.v,
    };
}

// Guarded by-value match on variable-size recursive variant including non-wildcard `.Add(a)` last arm
// (verifies `PushSc`/`PopSc` stay inside `if (c)`/`if (gx)` and last arm does not hit `GS_UNREACHABLE`!)
fn eval_guarded_byval(e: const Expr..&) -> i64 {
    return match e {
        .Num(n) if n.v < 0 => -n.v,
        .Num(n) => n.v,
        .Neg(g) if eval_guarded(g.e) == 0 => 777,
        .Neg(g) => -eval_guarded(g.e),
        .Add(a) => eval_guarded(a.l) + eval_guarded(a.r),
    };
}

// By-ref N-ary multi-dispatch over TWO direct recursive `Expr..` values (`codegen_calls.h:1086,1152` `PayloadAt`)!
fn pair_score(a: const Expr.Num&, b: const Expr.Num&) -> i64 { return a.v * 100 + b.v; }
fn pair_score(a: const Expr.Num&, b: const Expr.Neg&) -> i64 { return a.v * 10 + eval_guarded(b.e); }
fn pair_score(a: const Expr.Num&, b: const Expr.Add&) -> i64 { return a.v + eval_guarded(b.l) + eval_guarded(b.r); }
fn pair_score(a: const Expr.Neg&, b: const Expr.Num&) -> i64 { return eval_guarded(a.e) * 10 + b.v; }
fn pair_score(a: const Expr.Neg&, b: const Expr.Neg&) -> i64 { return eval_guarded(a.e) + eval_guarded(b.e); }
fn pair_score(a: const Expr.Neg&, b: const Expr.Add&) -> i64 { return eval_guarded(a.e) + eval_guarded(b.l) - eval_guarded(b.r); }
fn pair_score(a: const Expr.Add&, b: const Expr.Num&) -> i64 { return eval_guarded(a.l) * 2 + eval_guarded(a.r) + b.v; }
fn pair_score(a: const Expr.Add&, b: const Expr.Neg&) -> i64 { return eval_guarded(a.l) + eval_guarded(a.r) - eval_guarded(b.e); }
fn pair_score(a: const Expr.Add&, b: const Expr.Add&) -> i64 {
    return eval_guarded(a.l) + eval_guarded(a.r) + eval_guarded(b.l) + eval_guarded(b.r);
}

// By-value multi-dispatch over direct recursive `Expr..` (`wholecopy` -> `dcopied[k] + PayloadAt(ei, vi)`!)
fn pair_byval(a: Expr.Num, b: Expr.Num) -> i64 { return a.v + b.v; }
fn pair_byval(a: Expr.Num, b: Expr.Neg) -> i64 { return a.v - eval_guarded(b.e); }
fn pair_byval(a: Expr.Num, b: Expr.Add) -> i64 { return a.v + eval_guarded(b.l) + eval_guarded(b.r); }
fn pair_byval(a: Expr.Neg, b: Expr.Num) -> i64 { return -eval_guarded(a.e) + b.v; }
fn pair_byval(a: Expr.Neg, b: Expr.Neg) -> i64 { return -eval_guarded(a.e) - eval_guarded(b.e); }
fn pair_byval(a: Expr.Neg, b: Expr.Add) -> i64 { return -eval_guarded(a.e) + eval_guarded(b.l) + eval_guarded(b.r); }
fn pair_byval(a: Expr.Add, b: Expr.Num) -> i64 { return eval_guarded(a.l) + eval_guarded(a.r) + b.v; }
fn pair_byval(a: Expr.Add, b: Expr.Neg) -> i64 { return eval_guarded(a.l) + eval_guarded(a.r) - eval_guarded(b.e); }
fn pair_byval(a: Expr.Add, b: Expr.Add) -> i64 {
    return eval_guarded(a.l) + eval_guarded(a.r) + eval_guarded(b.l) + eval_guarded(b.r);
}

// Exercise `DT_LAYOUT` (`FieldByteOffsets`/`TypeByteSize`/`TypeAlignOf`) at compile time including `ExprHolder`!
#check #run {
    let pool = decl_pool();
    let lays = decl_layouts();
    let flays = decl_field_layouts();
    assert(lays.len > 0 && flays.len > 0);
    var saw_holder = false;
    for l in lays {
        if decl_str(pool, l.owner) == "ExprHolder" {
            saw_holder = true;
            assert(l.size == 0); // variable/cyclic struct reports 0 (clamped from fail-closed -1!)
        }
    }
    assert(saw_holder);
};

// ---- T3: `soa struct` `ColRowLoc`, `checkfree` Z3 `nochk`, unsigned `FixedDivX` (`arm=true`), & cyclic zero return ----
soa struct MetricRow {
    id:  u32,
    val: i64,
}

pure checkfree fn div_mod_nochk_loop(xs: const i64[:], d: i64) -> i64
requires d > 0 && xs.len <= 256 {
    var acc: i64 = 0;
    for x in xs {
        // Z3 `nochk` MUST discharge `/` and `%` for `checkfree` to verify!
        let q = x / d;
        let r = x % d;
        acc = acc + (q & 0xFFFF) + r;
    }
    return acc;
}

// Unsigned loop-invariant divisor (`LoopDivisible == true`) exercises `FixedDivX` (`plain(true)`, `arm=true`)!
pure fn div_unsigned_hoist_loop(xs: const u64[:], d: u64) -> u64 {
    var acc: u64 = 0;
    for x in xs {
        acc += (x / d) + (x % d);
    }
    return acc;
}

fn diverge_now() -> i64 {
    abort("diverged");
}

fn dead_operand_after_diverge(flag: bool, xs: const i64[:]) -> i64 {
    if flag {
        // Dead second operand after diverging call (`2d8ab58e` #682)!
        return diverge_now() + xs[0];
    }
    return if xs.len > 0 { xs[0] } else { 42 };
}

// Cyclic `return from` returning a zero-sized struct (exercises `GenFromReturn` `EraseZeroSpec` fix!)
struct UnitMark {}

fn run_with_cb<F>() { F(); }

recursive fn cyclic_zero_from_ret(n: i64) -> UnitMark, i64 {
    if n <= 0 {
        run_with_cb() { return UnitMark {}, 77 from cyclic_zero_from_ret; };
    }
    let u, v = cyclic_zero_from_ret(n - 1);
    return u, v + 1;
}

// ---- T6: Z3 `IsOwnedLocal`/`ContainsRefOrSlice` + `#secret` walker on recursive type ----
struct SecretWrap {
    #secret key: u64 = 0,
    tree: RecTree = RecTree {},
}

fn t1_recursive_struct_trees() {
    let t = build_rec_tree(4, 1);
    let t_cp = copy(t);
    assert(t == t_cp);
    let s1 = sum_rec_tree(t);
    assert(s1 == sum_rec_tree(t_cp) && s1 > 100);

    // `std::build<RecTree>()` + `to_bytes` / `from_bytes` round-trip!
    let forest = build<RecTree>() { out =>
        for i in 0..4 { out.push(build_rec_tree(3, (i + 1) as! u32)); }
    };
    assert(forest.len == 4);
    var buf: u8[>..] = [];
    to_bytes(forest, buf);
    assert(buf.len > 16);
    let back, ok = from_bytes<RecTree[]>(buf[..]);
    assert(ok && back.len == 4 && back == forest);
    // Truncated bytes MUST fail closed!
    let _, bad_ok = from_bytes<RecTree[]>(buf[0..(buf.len / 2)]);
    assert(!bad_ok);

    pass("t1_recursive_struct_trees");
}

fn t2_direct_recursive_variants_and_payload_at() {
    let eh = ExprHolder { e: mk_expr(1, 3), n: Expr.Neg { e: Expr.Num { v: 4 } } };
    assert(eval_guarded(eh.e) == -4);

    let e0 = mk_expr(0, 7);                                            // Num(7) -> 7
    let e1 = mk_expr(1, 5);                                            // Neg(Num(6)) -> -6
    let e2 = mk_expr(2, 10);                                           // Add(Neg(Num(13)), Neg(Num(14))) -> -27
    let e3: Expr.. = Expr.Add { l: Expr.Num { v: 11 }, r: Expr.Num { v: 29 } }; // 40
    assert(eval_guarded(e0) == 7);
    assert(eval_guarded(e1) == -6);
    assert(eval_guarded(e2) == -27);
    assert(eval_guarded(e3) == 40);

    // Non-vacuous TRUE guard hits on all 3 guarded arms + by-value `.Neg(g)`/`.Add(a)` match!
    let g_neg: Expr.. = Expr.Num { v: -5 };
    let g_zero: Expr.. = Expr.Neg { e: Expr.Num { v: 0 } };
    let g_big: Expr.. = Expr.Add { l: Expr.Num { v: 200000 }, r: Expr.Num { v: 1 } };
    assert(eval_guarded(g_neg) == 5 && eval_guarded(g_zero) == 999 && eval_guarded(g_big) == 100000);
    assert(eval_byval_neg(e1) == -6 && eval_byval_neg(e2) == -27 && eval_byval_neg(e0) == 7);
    assert(eval_guarded_byval(g_neg) == 5 && eval_guarded_byval(g_zero) == 777 &&
           eval_guarded_byval(e1) == -6 && eval_guarded_byval(e2) == -27 && eval_guarded_byval(e3) == 40);

    // By-ref N-ary multi-dispatch across direct recursive `Expr..` (SizeWord-bearing variants!)
    assert(pair_score(e0, e0) == 707);
    assert(pair_score(e0, e1) == 76);
    assert(pair_score(e0, e3) == 47);
    assert(pair_score(e1, e0) == 67);
    assert(pair_score(e1, e1) == 12);
    assert(pair_score(e1, e3) == -12);
    assert(pair_score(e3, e0) == 58);
    assert(pair_score(e3, e1) == 34);
    assert(pair_score(e3, e2) == 13);

    // By-value multi-dispatch (`dcopied[k] + PayloadAt(ei, vi)`!)
    assert(pair_byval(copy(e1), copy(e2)) == -33);
    assert(pair_byval(copy(e2), copy(e3)) == 13);
    assert(pair_byval(copy(e0), copy(e1)) == 1);

    // `to_bytes` / `from_bytes` round-trip + corruption rejection on direct recursive `Expr..[]`!
    let ea: Expr..[] = [copy(e2)];
    let raw = to_bytes(ea);
    let ea_back, ok = from_bytes<Expr..[]>(raw[..]);
    assert(ok && ea_back == ea);
    var sum_back: i64 = 0;
    for eb in ea_back { sum_back += eval_guarded(eb); }
    assert(sum_back == -27);
    let _, bad = from_bytes<Expr..[]>(raw[0..(raw.len - 2)]);
    assert(!bad);

    pass("t2_direct_recursive_variants_and_payload_at");
}

fn t3_stmt_checks_arithx_and_soa_colrow() {
    var rows: MetricRow[>..] = [];
    for i in 0..32 { rows.push(MetricRow { id: i as! u32, val: (i * 7) - 50 }); }
    assert(rows[5].id == 5 && rows[5].val == -15);
    rows[5] = MetricRow { id: 99, val: 1234 };
    assert(rows.id[5] == 99 && rows.val[5] == 1234);

    let vals: i64[8] = [-17, -7, -1, 0, 1, 7, 17, 100];
    let vs = vals[..];
    assert(vs.len == 8);
    let dm = div_mod_nochk_loop(vs, 7);
    var ref_acc: i64 = 0;
    for x in vals {
        let q = x / 7;
        let r = x % 7;
        assert(r >= 0 && r < 7);
        ref_acc = ref_acc + (q & 0xFFFF) + r;
    }
    assert(dm == ref_acc);

    let uvals: u64[4] = [10, 25, 100, 1000];
    assert(div_unsigned_hoist_loop(uvals[..], 7) == (1 + 3) + (3 + 4) + (14 + 2) + (142 + 6));
    assert(dead_operand_after_diverge(false, vals[..]) == -17);

    // Cyclic zero-sized `return from`!
    let _, rv = cyclic_zero_from_ret(3);
    assert(rv == 80);

    pass("t3_stmt_checks_arithx_and_soa_colrow");
}

fn t4_deque_interner_jsonb_and_hash_spread() {
    // 1. `stdlib/deque.goose` wrap-around + grow + front/back pops + `as_slices`!
    var dq = deque<i64> {};
    for i in 0..40 {
        if (i % 2) == 0 { dq.push_back(i); } else { dq.push_front(-i); }
    }
    assert(dq.count == 40);
    assert(dq.at(0) == -39 && dq.at(dq.count - 1) == 38);
    assert(dq.pop_front() == -39 && dq.pop_back() == 38);
    assert(dq.count == 38 && dq.at(0) == -37 && dq.at(dq.count - 1) == 36);
    let s1, s2 = dq.as_slices();
    assert(s1.len + s2.len == 38 && s1[0] == -37);

    // 2. `dictionary::add<K>` set helper + `string_interner` atop Gfork's 16-wide SIMD SwissTable!
    var set = dictionary<i64, empty> {};
    assert(set.add(42) && !set.add(42) && set.contains(42));

    var intern = string_interner {};
    let id_empty = intern.intern("");
    let id_empty2 = intern.intern("");
    let id_a = intern.intern("alpha");
    let id_b = intern.intern("beta");
    let id_a2 = intern.intern("alpha");
    assert(id_empty == 0 && id_empty2 == 0 && id_a == 1 && id_b == 2 && id_a2 == 1 && intern.count() == 3);
    assert(intern.lookup("gamma") == -1 && intern.lookup("beta") == 2);
    assert(intern.resolve(0) == "" && intern.resolve(1) == "alpha" && intern.resolve(2) == "beta");
    for k in 0..300 {
        let s = str("sym_", k);
        let id = intern.intern(s[..]);
        assert(id == 3 + k && intern.resolve(id) == s[..]);
    }
    assert(intern.count() == 303);

    // 3. `86898809` high-bit hash spread (`(tenant << 32) | 1` must spread across low bits!)
    var seen_low: u64[4] = [0; 4];
    for t in 0..64 {
        let key: u64 = ((t as! u64) << 32) | 1;
        let b = (hash(key) & 255) as! i64;
        seen_low[b >> 6] |= (1 as u64) << ((b & 63) as! u64);
    }
    var distinct: i64 = 0;
    for w in 0..4 {
        var v = seen_low[w];
        while v != 0 { distinct += 1; v &= v - 1; }
    }
    assert(distinct >= 48);

    // 4. `stdlib/json.goose:2780` `jsonb_apply_patch_op` with pre-filled `out` across valid + all 3 fail-closed error paths!
    var base_jb: u8[>..] = [];
    var val_jb: u8[>..] = [];
    assert(json::jsonb_encode("{\"a\":1,\"b\":2}", base_jb));
    assert(json::jsonb_encode("99", val_jb));
    var out_jb: u8[>..] = [];
    out_jb.append("stale");
    assert(json::jsonb_apply_patch_op(base_jb[..], json::JSONB_PATCH_REPLACE, "/a", val_jb[..], out_jb));
    let av, aok = json::jsonb_get_path(out_jb[..], "a");
    let ai, iok = json::jsonb_val_i64(av);
    assert(aok && iok && ai == 99 && find_bytes(out_jb[..], "stale") < 0);

    // Error path 1: invalid `base_doc` -> `!ok && out.len == 0`
    out_jb.clear(); out_jb.append("stale");
    assert(!json::jsonb_apply_patch_op("BAD", json::JSONB_PATCH_REPLACE, "/a", val_jb[..], out_jb) && out_jb.len == 0);
    // Error path 2: invalid `val_doc` -> `!ok && out.len == 0`
    out_jb.clear(); out_jb.append("stale");
    assert(!json::jsonb_apply_patch_op(base_jb[..], json::JSONB_PATCH_REPLACE, "/a", "BAD", out_jb) && out_jb.len == 0);
    // Error path 3: missing key `JSONB_PATCH_REPLACE` -> `!ok && out.len == 0`
    out_jb.clear(); out_jb.append("stale");
    assert(!json::jsonb_apply_patch_op(base_jb[..], json::JSONB_PATCH_REPLACE, "/missing", val_jb[..], out_jb) && out_jb.len == 0);

    pass("t4_deque_interner_jsonb_and_hash_spread");
}

fn find_test_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    if file_exists("build_win_fast/goose.exe") { out.append("build_win_fast/goose.exe"); return; }
    if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

fn t5_negative_compiler_guards(tmp: const u8[:]) {
    var gbin: u8[>..] = [];
    find_test_goose_bin(gbin);
    let gb: const u8[:] = gbin[..];

    // 5a. `B_MPOLL` `ZeroEnds` guard: variant 0 holds recursive `BadQ..` (non-zero-ending!) -> REJECT;
    //     positive `mpoll<Expr..>()` (variant 0 `Num` ends in all zeros!) -> ACCEPT!
    var f_mpoll: u8[>..] = []; fs::join(f_mpoll, tmp, "neg_mpoll.goose");
    assert(write_file(f_mpoll[..],
        "import std;\nenum BadQ { Rec { x: BadQ.. }, Leaf }\nfn main() { let _, ok = mpoll<BadQ..>(); let _ = ok; }\n"));
    let fp_mp: const u8[:] = f_mpoll[..];
    let r_mp = proc::run([gb, "check", fp_mp], "", "", 30000);
    assert(r_mp.code != 0 && (find_bytes(r_mp.err[..], "all zero") >= 0 || find_bytes(r_mp.out[..], "all zero") >= 0));
    var f_mp_ok: u8[>..] = []; fs::join(f_mp_ok, tmp, "pos_mpoll.goose");
    assert(write_file(f_mp_ok[..],
        "import std;\nenum OkQ { Num { v: i64 }, Rec { x: OkQ.. } }\nfn main() { let _, ok = mpoll<OkQ..>(); let _ = ok; }\n"));
    let fp_mp_ok: const u8[:] = f_mp_ok[..];
    let r_mp_ok = proc::run([gb, "check", fp_mp_ok], "", "", 30000);
    assert(r_mp_ok.code == 0);

    // 5b. Explicit `#align(16)` nested inside a recursive tree struct MUST reject cleanly without freezing!
    var f_al: u8[>..] = []; fs::join(f_al, tmp, "neg_align_rec.goose");
    assert(write_file(f_al[..],
        "#align(16)\nstruct Al { x: u64 = 0, y: u64 = 0 }\nstruct BadTree { a: Al = Al {}, kids: BadTree[varint] = [] }\nfn main() { let t = BadTree {}; let _ = t; }\n"));
    let fp_al: const u8[:] = f_al[..];
    let r_al = proc::run([gb, "check", fp_al], "", "", 30000);
    assert(r_al.code != 0 && (find_bytes(r_al.err[..], "#align") >= 0 || find_bytes(r_al.out[..], "#align") >= 0));

    // 5c. Fail-closed `sizeof<Expr..>` & `offsetof<Wrap, x>` after variable-mode recursive `Expr..`!
    var f_sz: u8[>..] = []; fs::join(f_sz, tmp, "neg_sizeof_rec.goose");
    assert(write_file(f_sz[..],
        "enum E { Num { v: i64 }, Neg { e: E.. } }\nfn main() { let n = sizeof<E..>; let _ = n; }\n"));
    let fp_sz: const u8[:] = f_sz[..];
    let r_sz = proc::run([gb, "check", fp_sz], "", "", 30000);
    assert(r_sz.code != 0 && (find_bytes(r_sz.err[..], "fixed-size") >= 0 || find_bytes(r_sz.out[..], "fixed-size") >= 0));

    var f_of: u8[>..] = []; fs::join(f_of, tmp, "neg_offsetof_rec.goose");
    assert(write_file(f_of[..],
        "enum E { Num { v: i64 }, Neg { e: E.. } }\nstruct W { e: E.. = E.Num { v: 0 }, x: i64 = 0 }\nfn main() { let o = offsetof<W, x>; let _ = o; }\n"));
    let fp_of: const u8[:] = f_of[..];
    let r_of = proc::run([gb, "check", fp_of], "", "", 30000);
    assert(r_of.code != 0 && (find_bytes(r_of.err[..], "variable-size") >= 0 || find_bytes(r_of.out[..], "variable-size") >= 0));

    // 5d. `36b2bfd3` + `76077934`: standalone `goose check` on a stdlib file catches errors in uncalled fns,
    //     while importing that stdlib file from a user program skips the uncalled fn!
    var slib: u8[>..] = []; fs::join(slib, tmp, "mini_stdlib");
    assert(fs::make_dirs(slib[..]));
    var f_lib: u8[>..] = []; fs::join(f_lib, slib[..], "toy_lib.goose");
    assert(write_file(f_lib[..],
        "fn good() -> i64 { return 7; }\nfn uncalled_bad(a: i32) -> i32 { return \"nope\"; }\n"));
    let sl_s: const u8[:] = slib[..];
    let fp_lib: const u8[:] = f_lib[..];
    let r_lib = proc::run([gb, "check", "--stdlib", sl_s, fp_lib], "", "", 30000);
    assert(r_lib.code != 0 && (find_bytes(r_lib.err[..], "uncalled_bad") >= 0 || find_bytes(r_lib.out[..], "uncalled_bad") >= 0));

    var f_usr: u8[>..] = []; fs::join(f_usr, tmp, "use_toy.goose");
    assert(write_file(f_usr[..], "import toy_lib;\nfn main() { assert(good() == 7); }\n"));
    let fp_usr: const u8[:] = f_usr[..];
    let r_usr = proc::run([gb, "check", "--stdlib", sl_s, fp_usr], "", "", 30000);
    assert(r_usr.code == 0);

    // 5e. Standalone `goose check` on all 4 fixed stdlib modules!
    assert(proc::run([gb, "check", "stdlib/checks.goose"], "", "", 30000).code == 0);
    assert(proc::run([gb, "check", "stdlib/comptime.goose"], "", "", 30000).code == 0);
    assert(proc::run([gb, "check", "stdlib/json.goose"], "", "", 30000).code == 0);
    assert(proc::run([gb, "check", "stdlib/gpu_hybrid.goose"], "", "", 30000).code == 0);

    pass("t5_negative_compiler_guards");
}

fn t6_walkers_and_secret_wrap() {
    let sw = SecretWrap { key: 0xDEADBEEF, tree: build_rec_tree(3, 2) };
    let sw2 = copy(sw);
    assert(sum_rec_tree(sw2.tree) == sum_rec_tree(sw.tree));
    let _ = sw2.key;
    pass("t6_walkers_and_secret_wrap");
}

fn main() {
    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_up7607_", pid(), "_", clock_ns());
    assert(fs::make_dirs(tmp[..]));
    defer { let _ = fs::remove_tree(tmp[..]); }

    t1_recursive_struct_trees();
    t2_direct_recursive_variants_and_payload_at();
    t3_stmt_checks_arithx_and_soa_colrow();
    t4_deque_interner_jsonb_and_hash_spread();
    t5_negative_compiler_guards(tmp[..]);
    t6_walkers_and_secret_wrap();
    print("ALL 6/6 54A-UPSTREAM-SYNC-76077934 CHECKS PASSED!\n");
}
