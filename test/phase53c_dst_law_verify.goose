// Stage 53C (`53C-DST-LAW-SYNERGY`): Comprehensive End-to-End Verification Gate (`0` C++):
//   1. `sim::PctScheduler` (`pct_init` / `pct_next_task`): fail-closed bounds, determinism,
//      exact preemption-depth accounting, & reliably catching a planted depth-2 concurrency ordering bug
//   2. `gfork_opt::multiverse_hunt_pct<S>`: 64-slot O(1) snapshot forking + 16 KiB AFL edge bitmap +
//      PCT(d) schedules finding a deep multi-task race + emitting valid `gfork.trace.v1` JSONL parsed by `trace_ir::read_jsonl`
//   3. `derive::arb_struct<T>` / `derive::arb_enum<E>` / `derive::arb_any<T>`: deterministic zero-alloc
//      generation with boundary coverage over nested POD structs, fixed arrays, tagged enums, & `U128`
//   4. Non-scalar `@law::*` on POD structs, enums, and byte codecs (`idempotent`, `commutative`,
//      `associative`, `roundtrip`, `non_malleable`) auto-emitting `#if !BUILD_RELEASE @spec::scenario("law_prop_*")`
//      discovered by `#platform test;` (`goose test`), plus negative planted-bug + shrink + `--release` 0-B strip!
//   5. `U128` `@law::order_preserving`, namespaced `@law::non_malleable`, `requires` forwarding
//      (`commutative`/`associative`/`order_preserving`/`non_malleable`), fail-closed opaque type rejection,
//      & deduplicated `law::check_streaming_parity` on `check_chunk_split_equiv`!

import std, os, fs, proc, test, sim, trace_ir, derive, law, gfork_opt;

// ---- Test 1 & 2 Concurrent State Machines ----
// Classic 2-task atomicity violation (depth-2 concurrency bug):
//   Task 0: pc 0 (load balance) -> pc 1 (add 10) -> pc 2 (store balance, done)
//   Task 1: pc 0 (load balance) -> pc 1 (add 20) -> pc 2 (store balance, done)
//   If Task 0 is preempted between pc 0 and pc 2 so Task 1 runs, one update is lost: final balance != 30!
struct AtomState {
    pc0:     i64 = 0,
    pc1:     i64 = 0,
    tmp0:    i64 = 0,
    tmp1:    i64 = 0,
    balance: i64 = 0,
}

pure fn atom_runnable(s: const AtomState&) -> u32 {
    var m: u32 = 0;
    if s.pc0 < 3 { m |= 1; }
    if s.pc1 < 3 { m |= 2; }
    return m;
}

fn atom_step(s: AtomState&, task: i64) {
    if task == 0 {
        if s.pc0 == 0 { s.tmp0 = s.balance; s.pc0 = 1; }
        else if s.pc0 == 1 { s.tmp0 += 10; s.pc0 = 2; }
        else if s.pc0 == 2 { s.balance = s.tmp0; s.pc0 = 3; }
    } else if task == 1 {
        if s.pc1 == 0 { s.tmp1 = s.balance; s.pc1 = 1; }
        else if s.pc1 == 1 { s.tmp1 += 20; s.pc1 = 2; }
        else if s.pc1 == 2 { s.balance = s.tmp1; s.pc1 = 3; }
    }
}

// Deep 3-task snapshot-forkable concurrency bug for `multiverse_hunt_pct<S>`:
//   Tasks 0, 1, 2 advance a shared protocol across phases 0..4; requires exact interleaving
//   (Task 0 arms lockless window -> preempted by Task 1 which bumps epoch -> preempted by Task 2
//   which writes stale epoch -> Task 0 commits stale value, driving margin < 0.0!).
struct DeepRaceState {
    t_pc:   i64[3] = [0; 3],
    phase:  i64    = 0,
    epoch:  i64    = 0,
    armed:  i64    = 0,
    stale:  i64    = 0,
    broken: bool   = false,
}

pure fn deep_runnable(s: const DeepRaceState&) -> u32 {
    var m: u32 = 0;
    for t in 0..3 {
        if s.t_pc[t] < 4 { m |= (1 as u32) << (t as! u32); }
    }
    return m;
}

fn deep_step(s: DeepRaceState&, task: i64, rng: u64&, swarm: u64) -> u32 {
    let _ = rng; let _ = swarm;
    let pc = s.t_pc[task];
    if task == 0 {
        if pc == 0 { s.phase = 1; s.armed = 1; }
        else if pc == 1 { if s.epoch >= 1 { s.armed = 2; } }
        else if pc == 2 { if s.stale == 1 { s.broken = true; } }
    } else if task == 1 {
        if pc == 0 { if s.armed >= 1 { s.epoch = 1; s.phase = 2; } }
        else if pc == 1 { if s.armed >= 2 { s.epoch = 2; } }
    } else if task == 2 {
        if pc == 0 { if s.epoch >= 1 && s.armed >= 1 { s.stale = 1; s.phase = 3; } }
        else if pc == 1 { if s.stale == 1 && s.epoch >= 2 { s.broken = true; } }
    }
    s.t_pc[task] = pc + 1;
    return (((task as! u32) << 8) ^ ((pc as! u32) << 4) ^ (s.phase as! u32) ^ ((s.armed as! u32) << 2));
}

pure fn deep_margin(s: const DeepRaceState&) -> f64 {
    if s.broken { return -1.0; }
    var slack: f64 = 4.0;
    if s.armed >= 1 { slack -= 1.0; }
    if s.epoch >= 1 { slack -= 1.0; }
    if s.stale >= 1 { slack -= 1.0; }
    if s.armed >= 2 { slack -= 0.5; }
    return slack;
}

// ---- Test 3 Types for `derive::arb_struct<T>` & `derive::arb_enum<E>` ----
struct InnerPod {
    flag: bool  = false,
    tag:  u8    = 0,
    wide: U128  = U128 { lo: 0, hi: 0 },
}

struct OuterPod {
    id:    i64      = 0,
    arr:   u16[3]   = [0; 3],
    inner: InnerPod = InnerPod {},
}

enum ArbMsg {
    Ping,
    Put { key: i32, val: u64 },
    Batch { inner: InnerPod, count: u8 },
}

pure fn dead_runnable(s: const DeepRaceState&) -> u32 {
    let _ = s;
    return 0;
}

pure fn d1_bug_margin(s: const DeepRaceState&) -> f64 {
    return if s.t_pc[0] >= 4 && s.t_pc[1] >= 4 { -1.0 } else { 1.0 };
}

fn find_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    resolve_goose_bin(out);
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose(gbin);
    let g_s: const u8[:] = gbin[..];

    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p53c_dst_law_", pid(), "_", clock_ns())[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var t = test::begin(20261230);

    // ---- 1. `sim::PctScheduler` fail-closed bounds, determinism, preemption accounting, & depth-2 bug ----
    {
        var bad = sim::PctScheduler {};
        var r0: u64 = 1;
        let b1 = !sim::pct_init(bad, 0, 2, 10, r0);
        let b2 = !sim::pct_init(bad, sim::PCT_MAX_TASKS + 1, 2, 10, r0);
        let b3 = !sim::pct_init(bad, 2, 0, 10, r0);
        let b4 = !sim::pct_init(bad, 2, sim::PCT_MAX_DEPTH + 1, 10, r0);
        let b5 = !sim::pct_init(bad, 2, 2, 0, r0);
        let b6 = sim::pct_next_task(bad, 0x3) == -1;

        // Determinism: identical seeds yield identical task schedules.
        var p1 = sim::PctScheduler {}; var p2 = sim::PctScheduler {};
        var rs1: u64 = 42; var rs2: u64 = 42;
        let ok_i = sim::pct_init(p1, 4, 3, 20, rs1) && sim::pct_init(p2, 4, 3, 20, rs2);
        var det_ok = ok_i && p1.n_drops == 2 && p1.drop_steps[0] < p1.drop_steps[1];
        for _ in 0..20 {
            let t1 = sim::pct_next_task(p1, 0xF);
            let t2 = sim::pct_next_task(p2, 0xF);
            if t1 != t2 || t1 < 0 || t1 >= 4 { det_ok = false; }
        }
        // Depth-1 PCT MUST cause 0 preemptions when all tasks stay runnable.
        var p_d1 = sim::PctScheduler {};
        var rd1: u64 = 99;
        assert(sim::pct_init(p_d1, 3, 1, 12, rd1));
        let first_t = sim::pct_next_task(p_d1, 0x7);
        var d1_ok = first_t >= 0;
        for _ in 0..11 {
            if sim::pct_next_task(p_d1, 0x7) != first_t { d1_ok = false; }
        }
        d1_ok = d1_ok && p_d1.preemptions == 0;

        // Depth-2 PCT catches the planted lost-update atomicity bug reliably within 32 seeds!
        var bug_hits: i64 = 0;
        var max_pre: i64 = 0;
        for sd in 1..33 {
            var st = AtomState {};
            var ps = sim::PctScheduler {};
            var rs = sd as! u64;
            assert(sim::pct_init(ps, 2, 2, 6, rs));
            for _ in 0..10 {
                let tk = sim::pct_next_task(ps, atom_runnable(st));
                if tk < 0 { break; }
                atom_step(st, tk);
            }
            if ps.preemptions > max_pre { max_pre = ps.preemptions; }
            if st.balance != 30 { bug_hits += 1; }
        }
        test::check(t, "1_pct_scheduler_bounds_determinism_and_depth2_bug",
                    b1 && b2 && b3 && b4 && b5 && b6 && det_ok && d1_ok && bug_hits >= 5 && max_pre >= 1,
                    str("b=", b1, b2, b3, b4, b5, b6, " det=", det_ok, " d1=", d1_ok,
                        " hits=", bug_hits, " max_pre=", max_pre));
    }

    // ---- 2. `gfork_opt::multiverse_hunt_pct<S>` snapshot forking + PCT(d) + valid `gfork.trace.v1` JSONL ----
    {
        var tr_js: u8[>..] = [];
        let rep = gfork_opt::multiverse_hunt_pct(
            DeepRaceState {}, 3, 3, 5000, 12, 777, tr_js,
            deep_runnable, deep_step, deep_margin
        );
        var tlog = trace_ir::TraceLog {};
        let n_ev = trace_ir::read_jsonl(tr_js[..], tlog);
        let has_fault = n_ev >= 2 &&
                        trace_ir::kind_name(trace_ir::event_at(tlog, n_ev - 1).kind) == "fault";
        let has_schema = test::contains(tr_js[..], "\"schema\":\"gfork.trace.v1\"");
        let has_preempt = test::contains(tr_js[..], "pct_preempt");
        // Fail-closed invalid bounds & deadlocked RunnableFn == 0 return cleanly without hanging!
        var bad_tr: u8[>..] = [];
        let bad_rep = gfork_opt::multiverse_hunt_pct(
            DeepRaceState {}, 0, 2, 100, 8, 1, bad_tr,
            deep_runnable, deep_step, deep_margin
        );
        var dead_tr: u8[>..] = [];
        let dead_rep = gfork_opt::multiverse_hunt_pct(
            DeepRaceState {}, 3, 2, 500, 8, 1, dead_tr,
            dead_runnable, deep_step, deep_margin
        );
        // Depth-1 PCT(1) MUST preserve `preemptions == 0` across deep snapshot forks!
        var d1_tr: u8[>..] = [];
        let d1_rep = gfork_opt::multiverse_hunt_pct(
            DeepRaceState {}, 2, 1, 200, 4, 5, d1_tr,
            deep_runnable, deep_step, d1_bug_margin
        );
        test::check(t, "2_multiverse_hunt_pct_finds_race_and_emits_valid_trace_ir",
                    rep.bug_found && rep.bug_step > 0 && rep.bug_depth >= 3 &&
                    rep.unique_edges >= 3 && rep.preemptions >= 1 &&
                    n_ev == rep.bug_depth + 1 && has_fault && has_schema && has_preempt &&
                    !bad_rep.bug_found && bad_tr.len == 0 &&
                    !dead_rep.bug_found && dead_rep.total_steps == 0 &&
                    d1_rep.bug_found && d1_rep.preemptions == 0,
                    str("found=", rep.bug_found, " step=", rep.bug_step, " depth=", rep.bug_depth,
                        " tot=", rep.total_steps, " ins=", rep.frontier_inserts, " min_m=", rep.min_margin,
                        " edges=", rep.unique_edges, " pre=", rep.preemptions, " has_pre=", has_preempt,
                        " n_ev=", n_ev, " dead=", dead_rep.total_steps, " d1_pre=", d1_rep.preemptions));
    }

    // ---- 3. `derive::arb_struct<T>` / `derive::arb_enum<E>` deterministic + boundary coverage ----
    {
        var rng_a: u64 = 123456;
        var rng_b: u64 = 123456;
        var det = true;
        var saw_zero_id = false;
        var saw_neg_id = false;
        var saw_ping = false;
        var saw_put = false;
        var saw_batch = false;
        var saw_u128_hi = false;
        for _ in 0..128 {
            var pa = OuterPod {}; var pb = OuterPod {};
            derive::arb_struct(rng_a, pa);
            derive::arb_struct(rng_b, pb);
            if pa != pb { det = false; }
            if pa.id == 0 { saw_zero_id = true; }
            if pa.id < 0 { saw_neg_id = true; }
            if pa.inner.wide.hi > 0 { saw_u128_hi = true; }

            var ea: ArbMsg = ArbMsg.Ping {}; var eb: ArbMsg = ArbMsg.Ping {};
            derive::arb_enum(rng_a, ea);
            derive::arb_enum(rng_b, eb);
            if ea != eb { det = false; }
            match ea {
                ArbMsg.Ping    => { saw_ping = true; },
                ArbMsg.Put _   => { saw_put = true; },
                ArbMsg.Batch _ => { saw_batch = true; },
            }
        }
        test::check(t, "3_derive_arb_struct_and_enum_deterministic_and_boundaries",
                    det && saw_zero_id && saw_neg_id && saw_u128_hi && saw_ping && saw_put && saw_batch,
                    str("det=", det, " z=", saw_zero_id, " neg=", saw_neg_id, " u128=", saw_u128_hi,
                        " vars=", saw_ping, saw_put, saw_batch));
    }

    // ---- 4. Non-scalar `@law::*` auto-emitting `@spec::scenario("law_prop_*")` + shrink + `--release` 0-B ----
    {
        var good_p: u8[>..] = []; fs::join(good_p, work[..], "law_nonscalar_good.goose");
        assert(write_file(good_p[..], """
#platform test;
import std, law, derive, spec;
#import law;

struct Vec2 { x: i32 = 0, y: i32 = 0 }

enum Action {
    Noop,
    Step { dx: i16, dy: i16 },
}

@law::idempotent
pure fn clamp_vec(v: Vec2) -> Vec2 {
    let cx: i32 = if v.x < -100 { -100 } else if v.x > 100 { 100 } else { v.x };
    let cy: i32 = if v.y < -100 { -100 } else if v.y > 100 { 100 } else { v.y };
    return Vec2 { x: cx, y: cy };
}

@law::commutative
@law::associative
pure fn join_vec(a: Vec2, b: Vec2) -> Vec2 {
    return Vec2 { x: if a.x > b.x { a.x } else { b.x }, y: if a.y > b.y { a.y } else { b.y } };
}

@law::idempotent
pure fn norm_action(a: Action) -> Action {
    match a {
        Action.Noop => { return Action.Noop {}; },
        Action.Step s => {
            let d: i16 = if s.dx < 0 { 0 } else { s.dx };
            return Action.Step { dx: d, dy: s.dy };
        },
    }
}

struct DecAction { val: Action = Action.Noop {}, ok: bool = false }

@law::non_malleable("decode_action")
fn encode_action(a: Action) -> u8[>..] {
    var out: u8[>..] = [];
    match a {
        Action.Noop => { out.push(0); },
        Action.Step s => {
            out.push(1);
            let ux = s.dx as! u16;
            let uy = s.dy as! u16;
            out.push((ux & 255) as! u8);
            out.push(((ux >> 8) & 255) as! u8);
            out.push((uy & 255) as! u8);
            out.push(((uy >> 8) & 255) as! u8);
        },
    }
    return out;
}

fn decode_action(raw: const u8[:]) -> DecAction {
    if raw.len == 1 && raw[0] == 0 { return DecAction { val: Action.Noop {}, ok: true }; }
    if raw.len == 5 && raw[0] == 1 {
        let ux = (raw[1] as u16) | ((raw[2] as u16) << 8);
        let uy = (raw[3] as u16) | ((raw[4] as u16) << 8);
        return DecAction { val: Action.Step { dx: ux as! i16, dy: uy as! i16 }, ok: true };
    }
    return DecAction { ok: false, .. };
}

@law::roundtrip("xor_bytes")
fn xor_bytes_enc(xs: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in xs { out.push(b ^ 0x5A); }
    return out;
}

fn xor_bytes(xs: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in xs { out.push(b ^ 0x5A); }
    return out;
}

#insert #run law::emit_proofs();

fn test_law_counts() {
    assert(LAW_Z3_PROOFS == 0);
    assert(LAW_PROP_SCENARIOS == 6);
}
"""));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let r1 = proc::run_args([g_s, "run", good_p[..]], o1, e1);

        // Negative mutant A: malleable byte codec (ignores trailing junk!) MUST FAIL auto-emitted `@spec::scenario`!
        var bad_nm: u8[>..] = []; fs::join(bad_nm, work[..], "law_bad_nm.goose");
        assert(write_file(bad_nm[..], """
#platform test;
import std, law, derive, spec;
#import law;

struct Tag { v: u8 = 0 }
struct DecTag { val: Tag = Tag {}, ok: bool = false }

@law::non_malleable("dec_tag")
fn enc_tag(x: Tag) -> u8[>..] {
    var out: u8[>..] = [];
    out.push(x.v);
    return out;
}

fn dec_tag(raw: const u8[:]) -> DecTag {
    if raw.len < 1 { return DecTag { ok: false, .. }; }
    // BUG: accepts trailing garbage bytes -> malleable!
    return DecTag { val: Tag { v: raw[0] }, ok: true };
}

#insert #run law::emit_proofs();
"""));
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let r2 = proc::run_args([g_s, "run", bad_nm[..]], o2, e2);

        // Negative mutant B: buggy byte roundtrip fails for len >= 3 -> auto-shrinks to `cex=3`!
        var bad_sh: u8[>..] = []; fs::join(bad_sh, work[..], "law_bad_shrink.goose");
        assert(write_file(bad_sh[..], """
#platform test;
import std, law, derive, spec;
#import law;

@law::roundtrip("bad_dec")
fn bad_enc(xs: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in xs { out.push(b); }
    return out;
}

fn bad_dec(xs: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in xs { out.push(b); }
    if out.len >= 3 { out[2] ^= 1; }
    return out;
}

#insert #run law::emit_proofs();
"""));
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let r3 = proc::run_args([g_s, "run", bad_sh[..]], o3, e3);
        let msg3 = str(o3[..], e3[..]);

        // Release check: `#if !BUILD_RELEASE` strips all `law_prop_*` scenarios under `goose build --release`!
        var rel_p: u8[>..] = []; fs::join(rel_p, work[..], "law_rel.goose");
        var rel_bin: u8[>..] = [];
        #if TARGET_OS == "windows" { fs::join(rel_bin, work[..], "law_rel.exe"); }
        else { fs::join(rel_bin, work[..], "law_rel"); }
        assert(write_file(rel_p[..], """
import std, law, derive, spec;
#import law;
struct Pair { a: i32 = 0, b: i32 = 0 }
@law::commutative pure fn add_p(x: Pair, y: Pair) -> Pair { return Pair { a: x.a + y.a, b: x.b + y.b }; }
#insert #run law::emit_proofs();
fn main() {
    #if !BUILD_RELEASE {
        var ctx = spec::ScenarioCtx {};
        spec::scenario_begin(ctx, "dbg");
        law_prop_0_add_p(ctx);
        assert(spec::scenario_ok(ctx));
    }
    print("REL_OK=", LAW_PROP_SCENARIOS);
}
"""));
        var o4b: u8[>..] = []; var e4b: u8[>..] = [];
        let r4b = proc::run_args([g_s, "build", "--release", rel_p[..], "-o", rel_bin[..]], o4b, e4b);
        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let rb_s: const u8[:] = rel_bin[..];
        let r4 = if r4b == 0 { proc::run_args([rb_s], o4, e4) } else { r4b };

        // Namespaced non-scalar `@law::*` with `requires` (guarded BEFORE call!), literal `'a'`/`0x1`, & param named `ctx`!
        var ns_prop_p: u8[>..] = []; fs::join(ns_prop_p, work[..], "law_ns_nonscalar_req.goose");
        assert(write_file(ns_prop_p[..], """
#platform test;
namespace ns_law;
import std, law, derive, spec;
#import law;

struct Boxed { v: i32 = 0, ch: u8 = 0 }

@law::idempotent
pure fn clamp_pos(ctx: Boxed) -> Boxed requires ctx.v >= 0 && ctx.ch != 'a' && ctx.v != 0x1 {
    return Boxed { v: if ctx.v > 10 { 10 } else { ctx.v }, ch: ctx.ch };
}

@law::commutative
@law::associative
pure fn max_box(a: Boxed, b: Boxed) -> Boxed requires a.v >= 0 && b.v >= 0 {
    return Boxed { v: if a.v >= b.v { a.v } else { b.v }, ch: if a.ch >= b.ch { a.ch } else { b.ch } };
}

#insert #run law::emit_proofs();

fn ::test_ns_prop_count() {
    assert(ns_law::LAW_PROP_SCENARIOS == 3);
}
"""));
        var o5: u8[>..] = []; var e5: u8[>..] = [];
        let r5 = proc::run_args([g_s, "run", ns_prop_p[..]], o5, e5);

        test::check(t, "4_nonscalar_law_scenarios_autodiscovery_shrink_and_release_strip",
                    r1 == 0 && test::contains(o1[..], "PASS: test_spec_scenarios") &&
                    test::contains(o1[..], "PASS: test_law_counts") &&
                    r2 != 0 && test::contains(str(o2[..], e2[..])[..], "law_prop_enc_tag") &&
                    r3 != 0 && test::contains(msg3[..], "cex=3") &&
                    r4b == 0 && r4 == 0 && test::contains(o4[..], "REL_OK=1") &&
                    r5 == 0 && test::contains(o5[..], "PASS: test_spec_scenarios") &&
                    test::contains(o5[..], "PASS: test_ns_prop_count"),
                    str("r1=", r1, " o1=", o1[..], " e1=", e1[..],
                        " r2=", r2, " r3=", r3, " msg3=", msg3[..],
                        " r4b=", r4b, " e4b=", e4b[..], " r4=", r4, " e4=", e4[..],
                        " r5=", r5, " o5=", o5[..], " e5=", e5[..]));
    }

    // ---- 5. `U128` `order_preserving`, namespaced `non_malleable`, `requires` forwarding,
    //         fail-closed unsupported type, & deduplicated `check_streaming_parity` ----
    {
        var ns_p: u8[>..] = []; fs::join(ns_p, work[..], "law_fixes_z3.goose");
        assert(write_file(ns_p[..], """
namespace mycodec;
import std, law;
#import law;

@law::order_preserving
pure fn id_u128(x: U128) -> U128 { return x; }

@law::order_preserving
pure fn inc_bounded(x: i64) -> i64 requires x >= 0 && x < 1000000 { return x + 1; }

@law::commutative
@law::associative
pure fn add_bounded(x: i64, y: i64) -> i64 requires x >= 0 && x <= 1000 && y >= 0 && y <= 1000 {
    return x + y;
}

struct DecU32 { val: u32 = 0, ok: bool = false }

@law::non_malleable("decode_u32")
pure fn encode_u32(d: u32) -> u32 requires d < 0x10000 {
    return d ^ 0x5A5A;
}

pure fn decode_u32(raw: u32) -> DecU32
    ensures result.ok == ((raw ^ 0x5A5A) < 0x10000) && (!result.ok || result.val == (raw ^ 0x5A5A))
{
    let v = raw ^ 0x5A5A;
    if v >= 0x10000 { return DecU32 { val: 0, ok: false }; }
    return DecU32 { val: v, ok: true };
}

#insert #run law::emit_proofs();

fn ::main() {
    assert(mycodec::LAW_Z3_PROOFS == 6);
    assert(mycodec::LAW_PROP_SCENARIOS == 0);
    print("Z3_FIXES_OK");
}
"""));
        var oz: u8[>..] = []; var ez: u8[>..] = [];
        let rz = proc::run_args([g_s, "check", "--verdict", "--format=json", ns_p[..]], oz, ez);
        let z_all = str(oz[..], ez[..]);
        var orun: u8[>..] = []; var erun: u8[>..] = [];
        let rrun = proc::run_args([g_s, "run", ns_p[..]], orun, erun);

        // Fail-closed: unsupported non-POD types (slice of structs & struct containing slice field) MUST compile-fail!
        var bad_ty: u8[>..] = []; fs::join(bad_ty, work[..], "law_bad_ty.goose");
        assert(write_file(bad_ty[..], """
import std, law;
#import law;
struct S { v: i64 = 0 }
@law::idempotent fn f(xs: const S[:]) -> const S[:] { return xs; }
#insert #run law::emit_proofs();
fn main() {}
"""));
        var obt: u8[>..] = []; var ebt: u8[>..] = [];
        let rbt = proc::run_args([g_s, "check", bad_ty[..]], obt, ebt);

        var bad_fld: u8[>..] = []; fs::join(bad_fld, work[..], "law_bad_fld.goose");
        assert(write_file(bad_fld[..], """
import std, law;
#import law;
struct HasSlice { s: const u8[:] = "" }
@law::idempotent fn g(x: HasSlice) -> HasSlice { return x; }
#insert #run law::emit_proofs();
fn main() {}
"""));
        var obf: u8[>..] = []; var ebf: u8[>..] = [];
        let rbf = proc::run_args([g_s, "check", bad_fld[..]], obf, ebf);

        // Deduplicated `law::check_streaming_parity`: passes exact streaming XOR/sum & catches chunk-size bug!
        var msg: u8[>..] = [];
        for i in 0..140 { msg.push(((i * 37 + 11) & 255) as! u8); }
        var exp: u8[>..] = [];
        for b in msg { exp.push(b ^ 0xA5); }
        let sp_good = law::check_streaming_parity(msg[..], exp[..]) { inp, cuts, out =>
            var pos: i64 = 0;
            for c in cuts {
                for i in pos..pos + c { out.push(inp[i] ^ 0xA5); }
                pos += c;
            }
            true
        };
        let sp_bad_blk = law::check_streaming_parity(msg[..], exp[..]) { inp, cuts, out =>
            var pos: i64 = 0;
            for c in cuts {
                for i in pos..pos + c {
                    let b = if c == 64 && i == 63 { inp[i] } else { inp[i] ^ 0xA5 };
                    out.push(b);
                }
                pos += c;
            }
            true
        };

        test::check(t, "5_u128_order_ns_nonmalleable_requires_failclosed_and_stream_parity",
                    rz == 0 && test::contains(z_all[..], "\"verdict\":\"PASS\"") &&
                    rrun == 0 && test::contains(orun[..], "Z3_FIXES_OK") &&
                    rbt != 0 && test::contains(str(obt[..], ebt[..])[..], "unsupported non-POD") &&
                    rbf != 0 && test::contains(str(obf[..], ebf[..])[..], "unsupported non-POD") &&
                    sp_good && !sp_bad_blk,
                    str("rz=", rz, " z_all=", z_all[..], " rrun=", rrun, " erun=", erun[..],
                        " rbt=", rbt, " rbf=", rbf, " sp=", sp_good, !sp_bad_blk));
    }

    exit(test::finish(t, "phase53c_dst_law_verify"));
}
