// Phase 31C Verification Suite:
//   1. Native Goose `@spec` locality (`sealed struct invariant` + `@spec::model`/`action`/`invariant`/`sometimes`)
//   2. Selective `select`, dead-action `--check-coverage`, CTL (`EF`/`AF`/`AG EF`) & LeadsTo (`P ~> Q`), JSON/SARIF
//   3. Zero-JSON in-memory `spec::TraceMonitor<M>` conformance (valid + stuttering + action filter + divergence)
//   4. Stage 2/3 `#check #run spec::check_annotations` (Z3 refinement injection + negative guards + LSP inlay badges)
//   5. Thin `#check #run tla::check_inline` + `tla::bind_const` verbatim TLA+ interop (pass & fail)
//   6. `tla2goose --lift` on `docs/design/gpu_stream.tla` (20,215 exact states), `docs/design/io_ring.tla` (716,086 exact states), and PlusCal
//   7. Verified GPU-Resident Exact Frontier BFS (65,536-state parity vs CPU, violation detection, out-of-core disk spill,
//      negative GPU atomic bounds/race compile-fail guards, and live GTX 1050 Ti >= 50M states/s exit gate!)
import std, os, fs, proc, test, spec, gpu, gpu_bfs;

// ---- Shared `sealed struct invariant` + native `@spec::model` (same file, single source of truth!) ----
sealed struct WalState invariant self.flushed_lsn <= self.appended_lsn && self.committed_lsn <= self.flushed_lsn {
    appended_lsn:  u64 = 0,
    flushed_lsn:   u64 = 0,
    committed_lsn: u64 = 0,
    epoch:         u32 = 1,
}

fn wal_append(w: WalState&) {
    w.appended_lsn += 1;
}

fn wal_flush_commit(w: WalState&, lsn: u64) {
    if lsn >= w.flushed_lsn && lsn <= w.appended_lsn {
        w.flushed_lsn = lsn;
        w.committed_lsn = lsn;
    }
}

fn wal_crash(w: WalState&, disk_lsn: u64) {
    if disk_lsn <= w.appended_lsn {
        w.appended_lsn = disk_lsn;
        w.flushed_lsn = disk_lsn;
        w.committed_lsn = disk_lsn;
        w.epoch += 1;
    }
}

@spec::model("WalCrashModel")
struct WalModel {
    wal:      WalState = WalState {},
    disk_lsn: u64      = 0,
    acked:    u64[4]   = [0; 4],
    n_acked:  i64      = 0,
}

const MAX_LSN: u64 = 3;
const MAX_EP:  u32 = 2;

@spec::invariant("durability")
pure fn wal_inv_durability(m: const WalModel&) -> bool {
    for i in 0..m.n_acked {
        if m.acked[i] > m.disk_lsn { return false; }
    }
    return true;
}

@spec::invariant("monotonic_wal")
pure fn wal_inv_monotonic(m: const WalModel&) -> bool = m.disk_lsn <= m.wal.appended_lsn

@spec::sometimes("crash_recovers_after_torn_write")
pure fn wal_wit_torn_recover(m: const WalModel&) -> bool =
    m.wal.epoch > 1 && m.disk_lsn > 0 && m.disk_lsn < m.wal.appended_lsn

@spec::action
fn wal_act_append(cur: const WalModel&, em: spec::Emitter<WalModel>&) {
    if cur.wal.appended_lsn < MAX_LSN {
        var nxt = cur;
        wal_append(nxt.wal);
        spec::emit(em, 0, nxt);
    }
}

@spec::action
fn wal_act_fsync_ack(cur: const WalModel&, em: spec::Emitter<WalModel>&) {
    if cur.wal.flushed_lsn < cur.wal.appended_lsn {
        var lsn = cur.disk_lsn + 1;
        while lsn <= cur.wal.appended_lsn {
            var nxt = cur;
            nxt.disk_lsn = lsn;
            wal_flush_commit(nxt.wal, lsn);
            if nxt.n_acked < 4 {
                nxt.acked[nxt.n_acked] = lsn;
                nxt.n_acked += 1;
            }
            spec::emit(em, 1, nxt);
            lsn += 1;
        }
    }
}

@spec::action(true, 1)
fn wal_act_power_loss(cur: const WalModel&, em: spec::Emitter<WalModel>&) {
    if cur.wal.epoch < MAX_EP && cur.wal.appended_lsn > cur.disk_lsn {
        var nxt = cur;
        wal_crash(nxt.wal, cur.disk_lsn);
        spec::emit(em, 2, nxt);
    }
}

fn spec_step(cur: const WalModel&, em: spec::Emitter<WalModel>&) {
    wal_act_append(cur, em);
    wal_act_fsync_ack(cur, em);
    wal_act_power_loss(cur, em);
}

pure fn spec_inv(cur: const WalModel&, idx: i64) -> bool {
    return match idx {
        0 => wal_inv_durability(cur),
        1 => wal_inv_monotonic(cur),
        _ => true,
    };
}

pure fn spec_wit(cur: const WalModel&, idx: i64) -> bool {
    return match idx {
        0 => wal_wit_torn_recover(cur),
        _ => false,
    };
}

pure fn spec_temp(cur: const WalModel&, idx: i64, is_q: bool) -> bool {
    let _ = is_q;
    return match idx {
        0 => cur.wal.committed_lsn == MAX_LSN, // EF: full commit is possible
        _ => false,
    };
}

// ---- Models for negative `spec::verify_exact` tests (invariant, deadlock, multi-init EF, max_states) ----
struct BadModel {
    x: i64 = 0,
}
fn spec_step(cur: const BadModel&, em: spec::Emitter<BadModel>&) {
    if cur.x == 0 {
        spec::emit(em, 0, BadModel { x: 1 });
    } else if cur.x == 1 {
        spec::emit(em, 0, BadModel { x: 2 });
    } else if cur.x == 10 {
        // Isolated component starting from second init `x = 10`: cycles 10 -> 10, never reaches `x == 2`!
        spec::emit(em, 0, BadModel { x: 10 });
    }
}
pure fn spec_inv(cur: const BadModel&, idx: i64) -> bool {
    return match idx {
        0 => cur.x < 2,      // fails at x == 2
        1 => cur.x <= 10,    // always holds
        _ => true,
    };
}
pure fn spec_wit(cur: const BadModel&, idx: i64) -> bool = cur.x == 99 // never hit -> vacuous
pure fn spec_temp(cur: const BadModel&, idx: i64, is_q: bool) -> bool {
    let _ = is_q;
    return cur.x == 2; // EF(x == 2): holds from init 0, FAILS from init 10!
}

// ---- Small cyclic model for CTL (AF / AG EF / P ~> Q) + dead-action coverage ----
@spec::model("ToggleModel")
struct ToggleModel {
    x: i64 = 0,
}

fn spec_step(cur: const ToggleModel&, em: spec::Emitter<ToggleModel>&) {
    var n0 = cur;
    n0.x = (cur.x + 1) % 3;
    spec::emit(em, 0, n0);
    // Action 1 is intentionally dead (`cur.x == 99`) to verify dead-action detection!
    if cur.x == 99 {
        var n1 = cur;
        n1.x = 0;
        spec::emit(em, 1, n1);
    }
}

pure fn spec_inv(cur: const ToggleModel&, idx: i64) -> bool = cur.x >= 0 && cur.x < 3
pure fn spec_wit(cur: const ToggleModel&, idx: i64) -> bool = cur.x == 2
pure fn spec_temp(cur: const ToggleModel&, idx: i64, is_q: bool) -> bool {
    return match idx {
        0 => cur.x == 0,                                    // AG EF (x == 0) resettable
        1 => cur.x == 2,                                    // AF (x == 2) inevitable
        2 => if !is_q { cur.x == 1 } else { cur.x == 2 },  // (x == 1) ~> (x == 2)
        _ => false,
    };
}

// ---- Verified `#gpu::kernel` BFS models (small 16^4 = 65,536 parity/spill + violating + 64^4 = 16.7M bench) ----
const SMALL_MAX: u64 = 15; // 16^4 = 65,536 exact states
const BENCH_MAX: u64 = 63; // 64^4 = 16,777,216 exact states

#gpu::kernel(256)
fn k_bfs_small_ok(cur_front: const u64[:], cur_len: u32,
                  nxt_front: distinct u64[:], seen: distinct u64[:], table_mask: u32,
                  meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid < cur_len && gid < cur_front.len {
        let key = cur_front[gid];
        let raw = key - 1;
        let c0 = raw & 0xF;
        let c1 = (raw >> 4) & 0xF;
        let c2 = (raw >> 8) & 0xF;
        let c3 = (raw >> 12) & 0xF;
        for dir in 0..8 {
            var n0 = c0; var n1 = c1; var n2 = c2; var n3 = c3;
            var en = false;
            if dir == 0 && c0 < SMALL_MAX { n0 = c0 + 1; en = true; }
            else if dir == 1 && c0 > 0 { n0 = c0 - 1; en = true; }
            else if dir == 2 && c1 < SMALL_MAX { n1 = c1 + 1; en = true; }
            else if dir == 3 && c1 > 0 { n1 = c1 - 1; en = true; }
            else if dir == 4 && c2 < SMALL_MAX { n2 = c2 + 1; en = true; }
            else if dir == 5 && c2 > 0 { n2 = c2 - 1; en = true; }
            else if dir == 6 && c3 < SMALL_MAX { n3 = c3 + 1; en = true; }
            else if dir == 7 && c3 > 0 { n3 = c3 - 1; en = true; }
            if en {
                let ns = ((n3 << 12) | (n2 << 8) | (n1 << 4) | n0) + 1;
                let h = mix64(ns);
                var probe: u32 = 0;
                while probe < 64 {
                    let slot = ((h as! u32) + probe) & table_mask;
                    if slot < seen.len {
                        let cv = gpu::atomic_load_u64(seen, slot);
                        if cv == ns { break; }
                        if cv == 0 {
                            let prev = gpu::atomic_cas_u64(seen, slot, 0, ns);
                            if prev == ns { break; }
                            if prev == 0 {
                                if 0 < meta.len {
                                    let pos = gpu::atomic_add_u32(meta, 0, 1);
                                    if pos < nxt_front.len { nxt_front[pos] = ns; }
                                    else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
                                }
                                break;
                            }
                        }
                    }
                    probe += 1;
                }
                if probe >= 64 && 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
            }
        }
    }
}

#gpu::kernel(256)
fn k_bfs_small_bug(cur_front: const u64[:], cur_len: u32,
                   nxt_front: distinct u64[:], seen: distinct u64[:], table_mask: u32,
                   meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid < cur_len && gid < cur_front.len {
        let key = cur_front[gid];
        let raw = key - 1;
        let c0 = raw & 0xF;
        let c1 = (raw >> 4) & 0xF;
        if c0 + c1 > 10 {
            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }
            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }
            return;
        }
        for dir in 0..4 {
            var n0 = c0; var n1 = c1; var en = false;
            if dir == 0 && c0 < SMALL_MAX { n0 = c0 + 1; en = true; }
            else if dir == 1 && c0 > 0 { n0 = c0 - 1; en = true; }
            else if dir == 2 && c1 < SMALL_MAX { n1 = c1 + 1; en = true; }
            else if dir == 3 && c1 > 0 { n1 = c1 - 1; en = true; }
            if en {
                let ns = ((n1 << 4) | n0) + 1;
                let h = mix64(ns);
                var probe: u32 = 0;
                while probe < 64 {
                    let slot = ((h as! u32) + probe) & table_mask;
                    if slot < seen.len {
                        let cv = gpu::atomic_load_u64(seen, slot);
                        if cv == ns { break; }
                        if cv == 0 {
                            let prev = gpu::atomic_cas_u64(seen, slot, 0, ns);
                            if prev == ns { break; }
                            if prev == 0 {
                                if 0 < meta.len {
                                    let pos = gpu::atomic_add_u32(meta, 0, 1);
                                    if pos < nxt_front.len { nxt_front[pos] = ns; }
                                    else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
                                }
                                break;
                            }
                        }
                    }
                    probe += 1;
                }
            }
        }
    }
}

#gpu::kernel(256)
fn k_bfs_bench_16m(cur_front: const u64[:], cur_len: u32,
                   nxt_front: distinct u64[:], seen: distinct u64[:], table_mask: u32,
                   meta: distinct u32[:], viol: distinct u64[:]) {
    let gid = gpu::gid_x();
    if gid < cur_len && gid < cur_front.len {
        let key = cur_front[gid];
        let raw = key - 1;
        let c0 = raw & 0xFF;
        let c1 = (raw >> 8) & 0xFF;
        let c2 = (raw >> 16) & 0xFF;
        let c3 = (raw >> 24) & 0xFF;
        for dir in 0..8 {
            var n0 = c0; var n1 = c1; var n2 = c2; var n3 = c3;
            var en = false;
            if dir == 0 && c0 < BENCH_MAX { n0 = c0 + 1; en = true; }
            else if dir == 1 && c0 > 0 { n0 = c0 - 1; en = true; }
            else if dir == 2 && c1 < BENCH_MAX { n1 = c1 + 1; en = true; }
            else if dir == 3 && c1 > 0 { n1 = c1 - 1; en = true; }
            else if dir == 4 && c2 < BENCH_MAX { n2 = c2 + 1; en = true; }
            else if dir == 5 && c2 > 0 { n2 = c2 - 1; en = true; }
            else if dir == 6 && c3 < BENCH_MAX { n3 = c3 + 1; en = true; }
            else if dir == 7 && c3 > 0 { n3 = c3 - 1; en = true; }
            if en {
                let ns = ((n3 << 24) | (n2 << 16) | (n1 << 8) | n0) + 1;
                let h = mix64(ns);
                var probe: u32 = 0;
                while probe < 64 {
                    let slot = ((h as! u32) + probe) & table_mask;
                    if slot < seen.len {
                        let cv = gpu::atomic_load_u64(seen, slot);
                        if cv == ns { break; }
                        if cv == 0 {
                            let prev = gpu::atomic_cas_u64(seen, slot, 0, ns);
                            if prev == ns { break; }
                            if prev == 0 {
                                if 0 < meta.len {
                                    let pos = gpu::atomic_add_u32(meta, 0, 1);
                                    if pos < nxt_front.len { nxt_front[pos] = ns; }
                                    else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
                                }
                                break;
                            }
                        }
                    }
                    probe += 1;
                }
                if probe >= 64 && 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }
            }
        }
    }
}

// CPU twin for `k_bfs_small_ok` (16^4 = 65,536 exact states) to assert exact CPU == GPU parity!
struct SmallGrid { c0: u8 = 0, c1: u8 = 0, c2: u8 = 0, c3: u8 = 0 }
fn spec_step(cur: const SmallGrid&, em: spec::Emitter<SmallGrid>&) {
    if cur.c0 < 15 { var n = cur; n.c0 += 1; spec::emit(em, 0, n); }
    if cur.c0 > 0  { var n = cur; n.c0 -= 1; spec::emit(em, 1, n); }
    if cur.c1 < 15 { var n = cur; n.c1 += 1; spec::emit(em, 2, n); }
    if cur.c1 > 0  { var n = cur; n.c1 -= 1; spec::emit(em, 3, n); }
    if cur.c2 < 15 { var n = cur; n.c2 += 1; spec::emit(em, 4, n); }
    if cur.c2 > 0  { var n = cur; n.c2 -= 1; spec::emit(em, 5, n); }
    if cur.c3 < 15 { var n = cur; n.c3 += 1; spec::emit(em, 6, n); }
    if cur.c3 > 0  { var n = cur; n.c3 -= 1; spec::emit(em, 7, n); }
}
pure fn spec_inv(cur: const SmallGrid&, idx: i64) -> bool = cur.c0 <= 15 && cur.c1 <= 15 && cur.c2 <= 15 && cur.c3 <= 15
pure fn spec_wit(cur: const SmallGrid&, idx: i64) -> bool = false
pure fn spec_temp(cur: const SmallGrid&, idx: i64, is_q: bool) -> bool = false

pure fn cs(s: const u8[:]) -> const u8[:] = s

fn append_lsp_msg(buf: u8[>..]&, body: const u8[:]) {
    format(buf, "Content-Length: ", body.len, "\r\n\r\n", body);
}

fn path_to_uri(out: u8[>..]&, p: const u8[:]) {
    out.append("file:///");
    var i: i64 = 0;
    if p.len > 0 && p[0] == '/' { i = 1; }
    while i < p.len {
        var ch = p[i];
        if i == 0 && p.len > 1 && p[1] == ':' && ch >= 'A' && ch <= 'Z' { ch = ch + 32; }
        if ch == '\\' { out.push('/'); }
        else if ch == ' ' { out.append("%20"); }
        else { out.push(ch); }
        i += 1;
    }
}

fn verdict_dir_contains(vdir: const u8[:], needle: const u8[:]) -> bool {
    if !is_dir(vdir) { return false; }
    var listing: u8[>..] = [];
    if !list_dir(vdir, listing) { return false; }
    var pos: i64 = 0;
    while pos < listing.len {
        let rel = find_byte(listing[pos..], '\n');
        let end = if rel < 0 { listing.len } else { pos + rel };
        let nm = trim(listing[pos..end]);
        pos = if end < listing.len { end + 1 } else { end };
        if nm.len == 0 { continue; }
        var bp: u8[>..] = [];
        fs::join(bp, vdir, nm);
        let txt, ok_r = read_file(bp[..]);
        if ok_r && test::contains(txt[..], needle) { return true; }
    }
    return false;
}

fn run_check_fail(exe: const u8[:], dir: const u8[:], name: const u8[:],
                  src: const u8[:], expect: const u8[:], env_s: const u8[:]) -> bool {
    var p: u8[>..] = [];
    fs::join(p, dir, str(name, ".goose")[..]);
    let _ = write_file(p[..], src);
    let res = proc::run([exe, "--check", p[..]], "", env_s);
    let diag = str(res.out[..], res.err[..]);
    return res.code != 0 && test::contains(diag[..], expect);
}

fn main() {
    var r = test::begin(20261213);
    var exe: u8[>..] = [];
    let av = args();
    if av.len > 1 { exe.append(av[1]); }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 { exe.clear(); exe.append("build/goose"); }
    let exe_s: const u8[:] = exe[..];

    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td[..], str("goose_p31c_", pid())[..]);
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    var ghome: u8[>..] = [];
    fs::join(ghome, wdir[..], "ghome");
    assert(fs::make_dirs(ghome[..]));
    let env_s = str("GOOSE_HOME=", ghome[..]);

    // ---- Test 1: Native `@spec` + shared `sealed struct invariant` + exact BFS + `@sometimes` + CTL + JSON/SARIF ----
    {
        let inits: WalModel[1] = [WalModel {}];
        let acts: (const u8[:])[3] = ["append", "fsync_ack", "power_loss"];
        let invs: (const u8[:])[2] = ["durability", "monotonic_wal"];
        let wits: (const u8[:])[1] = ["crash_recovers_after_torn_write"];
        let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "full_commit_possible", kind: spec::TEMP_POSSIBLE }];
        var rep = spec::VerifyReport {};
        let opts = spec::VerifyOpts { check_coverage: true, progress_every: 0, .. };
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..], opts, rep);
        var jout: u8[>..] = [];
        var sout: u8[>..] = [];
        spec::format_verdict(jout, "WalCrashModel", rep, "json");
        spec::format_verdict(sout, "WalCrashModel", rep, "sarif");
        test::check(r, "1_native_spec_sealed_exact_bfs_sometimes_ctl_json_sarif",
                    rep.ok && rep.states > 20 && rep.sometimes_hits[0] > 0 &&
                    rep.action_hits[0] > 0 && rep.action_hits[1] > 0 && rep.action_hits[2] > 0 &&
                    test::contains(jout[..], "\"verdict\":\"PASS\"") &&
                    test::contains(jout[..], "\"exact\":true") &&
                    test::contains(sout[..], "\"version\":\"2.1.0\""),
                    str("ok=", rep.ok, " states=", rep.states, " wit=", rep.sometimes_hits[0], " err=", rep.detail[..]));
    }

    // ---- Test 2: Selective `select`, dead-action detection, and CTL `AF` + `AG EF` + `P ~> Q` ----
    {
        let inits: ToggleModel[1] = [ToggleModel { x: 0 }];
        let acts: (const u8[:])[2] = ["step", "dead_branch"];
        let invs: (const u8[:])[1] = ["bounded"];
        let wits: (const u8[:])[1] = ["hits_two"];
        let temps: spec::TemporalDesc[3] = [
            spec::TemporalDesc { name: "resettable", kind: spec::TEMP_RESETTABLE },
            spec::TemporalDesc { name: "inevitable", kind: spec::TEMP_INEVITABLE },
            spec::TemporalDesc { name: "leadsto", kind: spec::TEMP_LEADSTO },
        ];
        var rep_ctl = spec::VerifyReport {};
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..],
                           spec::VerifyOpts { check_coverage: false, progress_every: 0, .. }, rep_ctl);
        var rep_cov = spec::VerifyReport {};
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..],
                           spec::VerifyOpts { check_coverage: true, progress_every: 0, .. }, rep_cov);
        var rep_sel = spec::VerifyReport {};
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..],
                           spec::VerifyOpts { select: "bounded,resettable", check_coverage: false, progress_every: 0, .. }, rep_sel);
        test::check(r, "2_ctl_af_agef_leadsto_select_and_dead_action_detection",
                    rep_ctl.ok && rep_ctl.states == 3 &&
                    !rep_cov.ok && rep_cov.failed_kind[..] == "dead_action" &&
                    test::contains(rep_cov.detail[..], "DEAD ACTION: dead_branch") &&
                    rep_sel.ok && rep_sel.states == 3,
                    str("ctl=", rep_ctl.ok, " cov=", rep_cov.detail[..], " sel=", rep_sel.ok));

        // 2b. Negative `spec::verify_exact`: invariant violation + trace + FAIL JSON/SARIF,
        //     deadlock, `@sometimes` vacuity, multi-init CTL `EF` soundness, and `max_states` cap!
        let b_init1: BadModel[1] = [BadModel { x: 0 }];
        let b_init2: BadModel[2] = [BadModel { x: 0 }, BadModel { x: 10 }];
        let b_acts: (const u8[:])[1] = ["step"];
        let b_inv_bad: (const u8[:])[1] = ["lt2"];
        let b_inv_ok: (const u8[:])[2] = ["lt2", "le10"];
        let b_wit_vac: (const u8[:])[1] = ["never_99"];
        let b_no_wits: (const u8[:])[0] = [];
        let b_no_temps: spec::TemporalDesc[0] = [];
        let b_ef: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "ef_two", kind: spec::TEMP_POSSIBLE }];

        // Invariant violation + trace + FAIL JSON/SARIF
        var rep_inv = spec::VerifyReport {};
        spec::verify_exact(b_init1[..], b_acts[..], b_inv_bad[..], b_no_wits[..], b_no_temps[..],
                           spec::VerifyOpts { progress_every: 0, .. }, rep_inv);
        var jfail: u8[>..] = [];
        var sfail: u8[>..] = [];
        spec::format_verdict(jfail, "BadModel", rep_inv, "json");
        spec::format_verdict(sfail, "BadModel", rep_inv, "sarif");

        // Deadlock detection (`x == 2` has 0 outgoing transitions!)
        var rep_dl = spec::VerifyReport {};
        spec::verify_exact(b_init1[..], b_acts[..], b_inv_ok[..], b_no_wits[..], b_no_temps[..],
                           spec::VerifyOpts { select: "le10", check_deadlock: true, progress_every: 0, .. }, rep_dl);

        // `@sometimes` vacuity failure
        var rep_vac = spec::VerifyReport {};
        spec::verify_exact(b_init1[..], b_acts[..], b_inv_ok[..], b_wit_vac[..], b_no_temps[..],
                           spec::VerifyOpts { select: "le10,never_99", progress_every: 0, .. }, rep_vac);

        // Multi-init CTL `EF` (`TEMP_POSSIBLE`): init 0 reaches `x == 2`, init 10 does NOT -> MUST FAIL!
        var rep_ef = spec::VerifyReport {};
        spec::verify_exact(b_init2[..], b_acts[..], b_inv_ok[..], b_no_wits[..], b_ef[..],
                           spec::VerifyOpts { select: "le10,ef_two", progress_every: 0, .. }, rep_ef);

        // `max_states: 3` still checks queued state `x == 2` (MUST catch invariant failure on queued state!)
        // and `max_states: 2` fails closed by default (`53C-SPEC-TRUNC-FAILCLOSED`), passing only with `allow_truncated: true`!
        var rep_cap_bad = spec::VerifyReport {};
        spec::verify_exact(b_init1[..], b_acts[..], b_inv_bad[..], b_no_wits[..], b_no_temps[..],
                           spec::VerifyOpts { max_states: 3, progress_every: 0, .. }, rep_cap_bad);
        var rep_cap_ok = spec::VerifyReport {};
        spec::verify_exact(b_init1[..], b_acts[..], b_inv_ok[..], b_wit_vac[..], b_no_temps[..],
                           spec::VerifyOpts { select: "le10,never_99", max_states: 2, progress_every: 0, allow_truncated: true, .. }, rep_cap_ok);

        test::check(r, "2b_negative_spec_inv_deadlock_vacuity_multi_init_ef_and_max_states",
                    !rep_inv.ok && rep_inv.failed_kind[..] == "invariant" && rep_inv.trace_states.len == 3 &&
                    test::contains(jfail[..], "\"verdict\":\"FAIL\"") &&
                    test::contains(sfail[..], "\"level\":\"error\"") &&
                    !rep_dl.ok && rep_dl.failed_kind[..] == "deadlock" &&
                    !rep_vac.ok && rep_vac.failed_kind[..] == "sometimes" &&
                    !rep_ef.ok && rep_ef.failed_kind[..] == "ctl_possible" &&
                    !rep_cap_bad.ok && rep_cap_bad.failed_kind[..] == "invariant" &&
                    rep_cap_ok.ok && rep_cap_ok.truncated && rep_cap_ok.states == 2,
                    str("inv=", rep_inv.failed_kind[..], "/", rep_inv.trace_states.len,
                        " dl=", rep_dl.failed_kind[..], " vac=", rep_vac.failed_kind[..],
                        " ef=", rep_ef.failed_kind[..], " cap_bad=", rep_cap_bad.failed_kind[..],
                        " cap_ok=", rep_cap_ok.ok, "/", rep_cap_ok.states));
    }

    // ---- Test 3: Zero-JSON in-memory `spec::TraceMonitor<M>` (valid + stutter + action filter + divergence) ----
    {
        let invs: (const u8[:])[2] = ["durability", "monotonic_wal"];
        var m0 = WalModel {};
        var mon = spec::TraceMonitor<WalModel> { cur: m0 };
        var em = spec::Emitter<WalModel> {};
        spec::trace_init(mon, m0, invs[..]);
        let s0 = spec::trace_step(mon, em, m0, -1, invs[..], true); // stutter OK
        var m1 = m0;
        wal_append(m1.wal);
        let s1 = spec::trace_step(mon, em, m1, 0, invs[..], false); // action 0 (append) OK
        var m2 = m1;
        m2.disk_lsn = 1;
        wal_flush_commit(m2.wal, 1);
        m2.acked[0] = 1;
        m2.n_acked = 1;
        let s2 = spec::trace_step(mon, em, m2, 1, invs[..], false); // action 1 (fsync_ack) OK
        // Bogus jump skipping append (disk_lsn jumps to 3 without append) must fail!
        var mbad = m2;
        mbad.disk_lsn = 3;
        let sbad = spec::trace_step(mon, em, mbad, -1, invs[..], false);
        test::check(r, "3_zero_json_in_memory_trace_monitor",
                    s0 && s1 && s2 && mon.stutters == 1 && !sbad && !mon.ok &&
                    test::contains(mon.err[..], "step 4"),
                    str("s=", s0, s1, s2, sbad, " err=", mon.err[..]));
    }

    // ---- Test 4: Stage 2/3 `#check #run spec::check_annotations` + Z3 refinement + negative guards + LSP badges ----
    {
        var sp: u8[>..] = [];
        fs::join(sp, wdir[..], "refines_ok.goose");
        let _ = write_file(sp[..], """
import std, spec;

@spec::model("CounterModel")
struct CounterModel { x: i64 = 0 }

@spec::action
fn act_inc(m: CounterModel&) { if m.x < 10 { m.x += 1; } }

pure fn counter_view(x: i64) -> CounterModel = CounterModel { x }

@spec::refines("CounterModel::act_inc", "counter_view", "x >= 0 && x < 10", "result == x + 1 && result <= 10")
fn impl_inc(x: i64) -> i64 {
    return x + 1;
}

#check #run spec::check_annotations("@spec 11 exact states");

fn main() {
    let v = impl_inc(3);
    assert(v == 4);
}
""");
        let res_ok = proc::run([exe_s, "check", "-O0", "--contracts=prove", sp[..]], "", env_s[..]);
        let diag_ok = str(res_ok.out[..], res_ok.err[..]);
        // Inspect written verdict badge file under `$GOOSE_HOME/build/z3cache/verdicts/`!
        var vdir: u8[>..] = [];
        fs::join(vdir, ghome[..], "build/z3cache/verdicts");
        let found_model_badge = verdict_dir_contains(vdir[..], "@spec 11 exact states");
        let found_ref_badge = verdict_dir_contains(vdir[..], "refines CounterModel::act_inc");
        // Live `goose lsp` JSON-RPC `textDocument/inlayHint` test reading the persisted `@spec` badges!
        var lsp_ok = false;
        var lsp_out: u8[>..] = [];
        {
            let sp_src, ok_src = read_file(sp[..]);
            var sp_uri: u8[>..] = [];
            path_to_uri(sp_uri, sp[..]);
            var esc_src: u8[>..] = [];
            spec::json_esc_into(esc_src, sp_src[..]);
            var rpc: u8[>..] = [];
            append_lsp_msg(rpc, """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}""");
            append_lsp_msg(rpc, """{"jsonrpc":"2.0","method":"initialized","params":{}}""");
            append_lsp_msg(rpc, str("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"",
                                    sp_uri[..], "\",\"languageId\":\"goose\",\"version\":1,\"text\":\"", esc_src[..], "\"}}}")[..]);
            append_lsp_msg(rpc, str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/inlayHint\",\"params\":{\"textDocument\":{\"uri\":\"",
                                    sp_uri[..], "\"},\"range\":{\"start\":{\"line\":0,\"character\":0},\"end\":{\"line\":30,\"character\":0}}}}")[..]);
            append_lsp_msg(rpc, """{"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}""");
            append_lsp_msg(rpc, """{"jsonrpc":"2.0","method":"exit","params":null}""");
            let ch, ok_sp = proc::spawn([exe_s, "lsp"], "", env_s[..]);
            var rc_lsp: i64 = -1;
            if ok_sp {
                let _ = proc::write(ch, rpc[..]);
                proc::close_stdin(ch);
                var ln: u8[>..] = [];
                while proc::read_line(ch, ln) {
                    lsp_out.append(ln[..]);
                    ln.clear();
                }
            }
            rc_lsp = proc::wait(ch);
            lsp_ok = ok_sp && rc_lsp == 0 && ok_src &&
                     test::contains(lsp_out[..], "@spec 11 exact states") &&
                     test::contains(lsp_out[..], "refines CounterModel::act_inc");
        }

        // Contract-free `@spec::model()` + `enable_hooks = true` + `spec::emit_report_badge`
        var sp_hk_lib: u8[>..] = [];
        fs::join(sp_hk_lib, wdir[..], "hk_check.goose");
        let _ = write_file(sp_hk_lib[..], """
namespace hk_check;
import std, spec;
fn run_checks() {
    let rep = spec::VerifyReport { ok: true, states: 42, .. };
    spec::emit_report_badge("HookModel", rep);
    spec::check_annotations("", true);
}
""");
        var sp_hk: u8[>..] = [];
        fs::join(sp_hk, wdir[..], "refines_hook.goose");
        let _ = write_file(sp_hk[..], """
import std, spec, hk_check;

var g_hook_hits: i64 = 0;

@spec::model()
struct HookModel { x: i64 = 0 }

@spec::action
fn act_bump(m: HookModel&) { m.x += 1; }

@spec::refines("HookModel::act_bump", "", "", "", "g_hook_hits += 1;")
fn impl_bump(x: i64) -> i64 { return x + 1; }

#check #run hk_check::run_checks();

fn main() {
    let y = impl_bump(7);
    assert(y == 8 && g_hook_hits == 1);
}
""");
        let res_hk = proc::run([exe_s, "run", sp_hk[..]], "", env_s[..]);
        let found_hk_badge = verdict_dir_contains(vdir[..], "@spec 42 exact states (depth 0)");

        // Negative 1: unknown target action fails `#check #run`
        let neg_bad_ref = run_check_fail(exe_s, wdir[..], "refines_unknown", """
import std, spec;
@spec::model("M")
struct M { x: i64 = 0 }
@spec::refines("M::missing_act")
fn f(x: i64) -> i64 = x
#check #run spec::check_annotations();
fn main() {}
""", "unknown action", env_s[..]);
        // Negative 2: implementation breaks Z3-injected refinement postcondition (`--contracts=prove`)
        var sp_badz3: u8[>..] = [];
        fs::join(sp_badz3, wdir[..], "refines_bad_z3.goose");
        let _ = write_file(sp_badz3[..], """
import std, spec;
@spec::model("M")
struct M { x: i64 = 0 }
@spec::action
fn act_inc(m: M&) { m.x += 1; }
@spec::refines("M::act_inc", "", "x >= 0 && x < 10", "result == x + 1")
fn broken_inc(x: i64) -> i64 = x + 2
#check #run spec::check_annotations();
fn main() { let _ = broken_inc(1); }
""");
        let res_badz3 = proc::run([exe_s, "check", "-O0", "--contracts=prove", sp_badz3[..]], "", env_s[..]);
        test::check(r, "4_spec_refines_z3_hooks_and_live_lsp_inlay_badges",
                    res_ok.code == 0 && found_model_badge && found_ref_badge && lsp_ok &&
                    res_hk.code == 0 && found_hk_badge &&
                    neg_bad_ref && res_badz3.code != 0,
                    str("ok=", res_ok.code, " mb=", found_model_badge, " rb=", found_ref_badge,
                        " lsp=", lsp_ok, " hk=", res_hk.code, "/", found_hk_badge,
                        " neg_ref=", neg_bad_ref, " neg_z3=", res_badz3.code, " d=", diag_ok[..]));
    }

    // ---- Test 5: Thin `#check #run tla::check_inline` + `tla::bind_const` interop ----
    {
        var tlc_exe: u8[>..] = [];
        fs::join(tlc_exe, wdir[..], "tlc_bin");
        let b_tlc = proc::run([exe_s, "build", "tools/tla/tlc.goose", "-o", tlc_exe[..]], "", env_s[..]);
        var tlc_real: u8[>..] = [];
        tlc_real.append(tlc_exe[..]);
        if !file_exists(tlc_real[..]) && file_exists(str(tlc_exe[..], ".exe")[..]) {
            tlc_real.append(".exe");
        }
        let env_tlc = str(env_s[..], "\0GOOSE_TLC_BIN=", tlc_real[..]);

        var tp_ok: u8[>..] = [];
        fs::join(tp_ok, wdir[..], "tla_interop_ok.goose");
        let _ = write_file(tp_ok[..], """
import std, tla;
struct Holder { x: i64 = 0 }
#check #run tla::check_inline("Tiny",
    "---- MODULE Tiny ----\nEXTENDS Naturals\nCONSTANT N\nVARIABLE x\nInit == x = 0\nNext == x < N /\\ x' = x + 1\nInv == x <= N\n====",
    "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n",
    [tla::bind_const("N", "4")], "Holder");
fn main() { let h = Holder {}; assert(h.x == 0); }
""");
        let res_tok = proc::run([exe_s, "--check", tp_ok[..]], "", env_tlc[..]);

        var tp_bad: u8[>..] = [];
        fs::join(tp_bad, wdir[..], "tla_interop_bad.goose");
        let _ = write_file(tp_bad[..], """
import std, tla;
#check #run tla::check_inline("TinyBad",
    "---- MODULE TinyBad ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x < 5 /\\ x' = x + 1\nInv == x < 3\n====",
    "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
fn main() {}
""");
        let res_tbad = proc::run([exe_s, "--check", tp_bad[..]], "", env_tlc[..]);
        let diag_tbad = str(res_tbad.out[..], res_tbad.err[..]);
        let diag_tok = str(res_tok.out[..], res_tok.err[..]);
        test::check(r, "5_thin_tla_check_inline_interop",
                    b_tlc.code == 0 && res_tok.code == 0 && res_tbad.code != 0 &&
                    test::contains(diag_tbad[..], "tla::check_file failed"),
                    str("btlc=", b_tlc.code, " ok=", res_tok.code, " bad=", res_tbad.code, " dok=", diag_tok[..]));
    }

    // ---- Test 6: `tla2goose --lift` on `gpu_stream.tla` (20,215), `io_ring.tla` (716,086), and PlusCal ----
    {
        var t2g_exe: u8[>..] = [];
        fs::join(t2g_exe, wdir[..], "t2g_bin");
        let b_t2g = proc::run([exe_s, "build", "tools/tla/tla2goose.goose", "-o", t2g_exe[..]], "", env_s[..]);
        var t2g_real: u8[>..] = [];
        t2g_real.append(t2g_exe[..]);
        if !file_exists(t2g_real[..]) && file_exists(str(t2g_exe[..], ".exe")[..]) { t2g_real.append(".exe"); }

        // 6a. gpu_stream.tla -> lifted native `@spec` (exact 20,215 states!)
        let l_gpu = proc::run([cs(t2g_real[..]), "--lift", "docs/design/gpu_stream.tla", "docs/design/gpu_stream.cfg"], "", env_s[..]);
        var gspec_p: u8[>..] = [];
        fs::join(gspec_p, wdir[..], "gpu_stream_lifted.goose");
        let _ = write_file(gspec_p[..], l_gpu.out[..]);
        var gspec_bin: u8[>..] = [];
        fs::join(gspec_bin, wdir[..], "gpu_stream_lifted");
        let bg = proc::run([exe_s, "build", "--release", gspec_p[..], "-o", gspec_bin[..]], "", env_s[..]);
        var gspec_real: u8[>..] = [];
        gspec_real.append(gspec_bin[..]);
        if !file_exists(gspec_real[..]) && file_exists(str(gspec_bin[..], ".exe")[..]) { gspec_real.append(".exe"); }
        let rg = proc::run([cs(gspec_real[..]), "--check-coverage", "--format=json"], "", env_s[..]);

        // 6b. io_ring.tla -> lifted native `@spec` (exact 716,086 states!)
        let l_io = proc::run([cs(t2g_real[..]), "--lift", "docs/design/io_ring.tla", "docs/design/io_ring.cfg"], "", env_s[..]);
        var ispec_p: u8[>..] = [];
        fs::join(ispec_p, wdir[..], "io_ring_lifted.goose");
        let _ = write_file(ispec_p[..], l_io.out[..]);
        var ispec_bin: u8[>..] = [];
        fs::join(ispec_bin, wdir[..], "io_ring_lifted");
        let bi = proc::run([exe_s, "build", "--release", ispec_p[..], "-o", ispec_bin[..]], "", env_s[..]);
        var ispec_real: u8[>..] = [];
        ispec_real.append(ispec_bin[..]);
        if !file_exists(ispec_real[..]) && file_exists(str(ispec_bin[..], ".exe")[..]) { ispec_real.append(".exe"); }
        let ri = proc::run([cs(ispec_real[..]), "--check-coverage", "--format=json"], "", env_s[..]);

        // 6c. PlusCal spec lifted via `tla2goose --lift`
        var pc_tla: u8[>..] = [];
        var pc_cfg: u8[>..] = [];
        fs::join(pc_tla, wdir[..], "PcalLift.tla");
        fs::join(pc_cfg, wdir[..], "PcalLift.cfg");
        let _ = write_file(pc_tla[..], """
---- MODULE PcalLift ----
EXTENDS Naturals
(* --algorithm Counter
variables x = 0;
begin
  Loop:
    while x < 4 do
      x := x + 1;
    end while;
end algorithm; *)
Inv == x >= 0 /\ x <= 4
====
""");
        let _ = write_file(pc_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n");
        let l_pc = proc::run([cs(t2g_real[..]), "--lift", pc_tla[..], pc_cfg[..]], "", env_s[..]);
        var pspec_p: u8[>..] = [];
        fs::join(pspec_p, wdir[..], "pcal_lifted.goose");
        let _ = write_file(pspec_p[..], l_pc.out[..]);
        let rp = proc::run([exe_s, "run", pspec_p[..], "--", "--format=json"], "", env_s[..]);

        // 6d. `--lift` edge cases: BOOLEAN domain, 1D LV_MASK + SUBSET + `\subseteq` + quantifier,
        //     Init var dependency (`y = x + 1`), N_IF string only in ELSE, negative `tla_div(5, -3) = -2`!
        var ed_tla: u8[>..] = [];
        var ed_cfg: u8[>..] = [];
        fs::join(ed_tla, wdir[..], "LiftEdge.tla");
        fs::join(ed_cfg, wdir[..], "LiftEdge.cfg");
        let _ = write_file(ed_tla[..], """
---- MODULE LiftEdge ----
EXTENDS Integers
VARIABLES x, y, s, flag, tag
Init ==
    /\ x = 1
    /\ y = x + 1
    /\ s = {}
    /\ flag = FALSE
    /\ tag = IF flag THEN "on" ELSE "only_else"
Next ==
    \/ /\ \E b \in BOOLEAN : flag' = b
       /\ x' = x /\ y' = y /\ s' = s
       /\ tag' = IF flag' THEN "on" ELSE "only_else"
    \/ /\ \E k \in 1..3 : s' = s \cup {k}
       /\ UNCHANGED <<x, y, flag, tag>>
    \/ /\ \E k \in 1..3 : s' = s \ {k}
       /\ UNCHANGED <<x, y, flag, tag>>
TypeOK ==
    /\ s \in SUBSET (1..3)
    /\ s \subseteq (1..3)
    /\ flag \in BOOLEAN
    /\ \A b \in BOOLEAN : (b = TRUE \/ b = FALSE)
    /\ \A k \in s : k >= 1 /\ k <= 3
    /\ y = x + 1
    /\ (5 \div (-3)) = -2
    /\ ((-5) \div (-3)) = 1
====
""");
        let _ = write_file(ed_cfg[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nCHECK_DEADLOCK FALSE\n");
        let l_ed = proc::run([cs(t2g_real[..]), "--lift", ed_tla[..], ed_cfg[..]], "", env_s[..]);
        var espec_p: u8[>..] = [];
        fs::join(espec_p, wdir[..], "lift_edge.goose");
        let _ = write_file(espec_p[..], l_ed.out[..]);
        let re = proc::run([exe_s, "run", espec_p[..], "--", "--format=json"], "", env_s[..]);

        // 6e. `--lift` Round 2 regression: nested `\E` + `N_APPLY` outer-continuation binder,
        //     `l_assigned` repeated `x' = ... /\ x' \in ...` & `UNCHANGED` conflict, and tighter second `s \subseteq` inv!
        var r2_tla: u8[>..] = [];
        var r2_cfg: u8[>..] = [];
        fs::join(r2_tla, wdir[..], "LiftR2.tla");
        fs::join(r2_cfg, wdir[..], "LiftR2.cfg");
        let _ = write_file(r2_tla[..], """
---- MODULE LiftR2 ----
EXTENDS Integers
VARIABLES x, y, s
SetX(p) == x' = p /\ x' \in 1..2
Init == x = 1 /\ y = 1 /\ s = {}
Next ==
    \/ /\ \E q \in 1..2 : SetX(q) /\ y' = q
       /\ UNCHANGED s
    \/ /\ x' = 2 /\ UNCHANGED x /\ UNCHANGED <<y, s>>
    \/ /\ \E k \in 1..3 : s' = s \cup {k}
       /\ UNCHANGED <<x, y>>
TypeOK == x \in 1..2 /\ y \in 1..2 /\ s \in SUBSET (1..3)
EqXY == x = y
TightS == s \subseteq (1..2)
====
""");
        // With TypeOK + EqXY (proves nested N_APPLY kept outer `q` for `y' = q`, and `x' = 2 /\ UNCHANGED x` blocked x=2,y=1!)
        let _ = write_file(r2_cfg[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT EqXY\nCHECK_DEADLOCK FALSE\n");
        let l_r2 = proc::run([cs(t2g_real[..]), "--lift", r2_tla[..], r2_cfg[..]], "", env_s[..]);
        var r2_p: u8[>..] = [];
        fs::join(r2_p, wdir[..], "lift_r2.goose");
        let _ = write_file(r2_p[..], l_r2.out[..]);
        let r_r2 = proc::run([exe_s, "run", r2_p[..], "--", "--format=json"], "", env_s[..]);

        // With TightS (`s \subseteq 1..2` after `TypeOK`'s `s \in SUBSET (1..3)`): MUST FAIL when 3 is added!
        var r2b_cfg: u8[>..] = [];
        fs::join(r2b_cfg, wdir[..], "LiftR2Bad.cfg");
        let _ = write_file(r2b_cfg[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nINVARIANT TightS\nCHECK_DEADLOCK FALSE\n");
        let l_r2b = proc::run([cs(t2g_real[..]), "--lift", r2_tla[..], r2b_cfg[..]], "", env_s[..]);
        var r2b_p: u8[>..] = [];
        fs::join(r2b_p, wdir[..], "lift_r2_bad.goose");
        let _ = write_file(r2b_p[..], l_r2b.out[..]);
        let r_r2b = proc::run([exe_s, "run", r2b_p[..], "--", "--format=json"], "", env_s[..]);

        // Fail-closed check: `--lift` rejects unsupported `.cfg` directives (POSTCONDITION / CONSTRAINT)
        var r2u_cfg: u8[>..] = [];
        fs::join(r2u_cfg, wdir[..], "LiftR2Unsup.cfg");
        let _ = write_file(r2u_cfg[..], "INIT Init\nNEXT Next\nINVARIANT TypeOK\nPOSTCONDITION EqXY\n");
        let l_r2u = proc::run([cs(t2g_real[..]), "--lift", r2_tla[..], r2u_cfg[..]], "", env_s[..]);
        let l_r2u_diag = str(l_r2u.out[..], l_r2u.err[..]);

        test::check(r, "6_tla2goose_lift_gpu_stream_io_ring_pluscal_and_edges",
                    b_t2g.code == 0 &&
                    l_gpu.code == 0 && bg.code == 0 && rg.code == 0 &&
                    test::contains(rg.out[..], "\"verdict\":\"PASS\"") &&
                    test::contains(rg.out[..], "\"states\":20215") &&
                    l_io.code == 0 && bi.code == 0 && ri.code == 0 &&
                    test::contains(ri.out[..], "\"verdict\":\"PASS\"") &&
                    test::contains(ri.out[..], "\"states\":716086") &&
                    l_pc.code == 0 && rp.code == 0 &&
                    test::contains(rp.out[..], "\"verdict\":\"PASS\"") &&
                    test::contains(rp.out[..], "\"states\":6") &&
                    l_ed.code == 0 && re.code == 0 &&
                    test::contains(re.out[..], "\"verdict\":\"PASS\"") &&
                    test::contains(re.out[..], "\"states\":16") &&
                    l_r2.code == 0 && r_r2.code == 0 &&
                    test::contains(r_r2.out[..], "\"verdict\":\"PASS\"") &&
                    test::contains(r_r2.out[..], "\"states\":16") &&
                    l_r2b.code == 0 && r_r2b.code != 0 &&
                    test::contains(r_r2b.out[..], "\"verdict\":\"FAIL\"") &&
                    test::contains(r_r2b.out[..], "TightS") &&
                    l_r2u.code != 0 && test::contains(l_r2u_diag[..], "POSTCONDITION"),
                    str("gpu=", rg.out[..], " io=", ri.out[..], " pcal=", rp.out[..],
                        " edge=", re.out[..], " r2=", r_r2.out[..], " r2b=", r_r2b.out[..], " r2u=", l_r2u.code));
    }

    // ---- Test 7: Verified GPU-Resident Exact Frontier BFS (parity + violation + disk spill + negative guards + >= 50M/s!) ----
    {
        // 7a. Negative compile-fail GPU atomic bounds & race guards
        let neg_atom_oob = run_check_fail(exe_s, wdir[..], "neg_gpu_atom_oob", """
import gpu;
#gpu::kernel(256)
fn k_bad_oob(seen: u64[:]) {
    let i = gpu::gid_x();
    let _ = gpu::atomic_cas_u64(seen, i, 0, 1);
}
fn main() { let _ = gpu_ptx(k_bad_oob); }
""", "unproven bounds check on GPU atomic access", env_s[..]);

        let neg_atom_race = run_check_fail(exe_s, wdir[..], "neg_gpu_atom_race", """
import gpu;
#gpu::kernel(256)
fn k_bad_mix(seen: u64[:]) {
    let i = gpu::gid_x();
    if i < seen.len {
        let _ = gpu::atomic_cas_u64(seen, i, 0, 1);
        seen[i] = 2;
    }
}
fn main() { let _ = gpu_ptx(k_bad_mix); }
""", "cannot mix non-atomic store with GPU atomic ops", env_s[..]);

        // Negative IK_ATOMIC_SLOT guards: varying counter idx, tainted counter slot, two counters to same out, GLSL u64
        let neg_slot_var = run_check_fail(exe_s, wdir[..], "neg_gpu_slot_var", """
import gpu;
#gpu::kernel(256)
fn k_bad_var(meta: u32[:], out: u64[:]) {
    let i = gpu::gid_x();
    if i < meta.len {
        let pos = gpu::atomic_add_u32(meta, i, 1);
        if pos < out.len { out[pos] = i; }
    }
}
fn main() { let _ = gpu_ptx(k_bad_var); }
""", "must use thread-unique index", env_s[..]);

        let neg_slot_taint = run_check_fail(exe_s, wdir[..], "neg_gpu_slot_taint", """
import gpu;
#gpu::kernel(256)
fn k_bad_taint(meta: u32[:], out: u64[:]) {
    let i = gpu::gid_x();
    if 0 < meta.len {
        let _ = gpu::atomic_or_u32(meta, 0, 1);
        let pos = gpu::atomic_add_u32(meta, 0, 1);
        if pos < out.len { out[pos] = i; }
    }
}
fn main() { let _ = gpu_ptx(k_bad_taint); }
""", "must use thread-unique index", env_s[..]);

        let neg_slot_two = run_check_fail(exe_s, wdir[..], "neg_gpu_slot_two", """
import gpu;
#gpu::kernel(256)
fn k_bad_two(meta: u32[:], out: u64[:]) {
    let i = gpu::gid_x();
    if 1 < meta.len {
        let p0 = gpu::atomic_add_u32(meta, 0, 1);
        let p1 = gpu::atomic_add_u32(meta, 1, 1);
        if p0 < out.len { out[p0] = i; }
        if p1 < out.len { out[p1] = i; }
    }
}
fn main() { let _ = gpu_ptx(k_bad_two); }
""", "must use thread-unique index", env_s[..]);

        let neg_glsl_u64 = run_check_fail(exe_s, wdir[..], "neg_gpu_glsl_u64", """
import gpu;
#gpu::kernel(256)
fn k_glsl_u64(out: u32[:]) {
    let i = gpu::gid_x();
    if i < out.len {
        var x: u64 = i;
        x += 1;
        out[i] = x as u32;
    }
}
fn main() { let _ = gpu_glsl(k_glsl_u64); }
""", "64-bit", env_s[..]);

        let neg_slot_narrow = run_check_fail(exe_s, wdir[..], "neg_gpu_slot_narrow", """
import gpu;
#gpu::kernel(256)
fn k_bad_narrow(meta: u32[:], out: u64[:]) {
    let i = gpu::gid_x();
    if 0 < meta.len {
        let _ = gpu::atomic_cas_u32(meta, (4294967296 as u32), 0, 99);
        let pos = gpu::atomic_add_u32(meta, 0, 1);
        if pos < out.len { out[pos] = i; }
    }
}
fn main() { let _ = gpu_ptx(k_bad_narrow); }
""", "must use thread-unique index", env_s[..]);

        // 7b. CPU twin exact BFS on SmallGrid (16^4 = 65,536 states)
        let sg_inits: SmallGrid[1] = [SmallGrid {}];
        let sg_acts: (const u8[:])[8] = ["i0", "d0", "i1", "d1", "i2", "d2", "i3", "d3"];
        let sg_invs: (const u8[:])[1] = ["ok"];
        let sg_wits: (const u8[:])[0] = [];
        let sg_temps: spec::TemporalDesc[0] = [];
        var cpu_rep = spec::VerifyReport {};
        spec::verify_exact(sg_inits[..], sg_acts[..], sg_invs[..], sg_wits[..], sg_temps[..],
                           spec::VerifyOpts { progress_every: 0, .. }, cpu_rep);

        // 7c. Live GTX 1050 Ti GPU-resident exact BFS: parity + violation + forced out-of-core spill + >= 50M states/s!
        let ctx, ok_ctx = gpu::open(0);
        assert(ok_ctx);
        let k_ok, ok1 = gpu::load_ptx(ctx, gpu_ptx(k_bfs_small_ok), "k_bfs_small_ok");
        let k_bug, ok2 = gpu::load_ptx(ctx, gpu_ptx(k_bfs_small_bug), "k_bfs_small_bug");
        let k_16m, ok3 = gpu::load_ptx(ctx, gpu_ptx(k_bfs_bench_16m), "k_bfs_bench_16m");
        assert(ok1 && ok2 && ok3);

        let init1: u64[1] = [1];
        // Parity (65,536 states in VRAM)
        var g_par = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs(ctx, k_ok, init1[..],
                               gpu_bfs::GpuBfsCfg { table_bits: 18, frontier_cap: 16384, .. }, g_par);

        // Invariant violation detection on GPU (`c0 + c1 > 10`)
        var g_bug = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs(ctx, k_bug, init1[..],
                               gpu_bfs::GpuBfsCfg { table_bits: 12, frontier_cap: 1024, .. }, g_bug);
        let vraw = if g_bug.viol_key > 0 { g_bug.viol_key - 1 } else { 0 };
        let vc0 = vraw & 0xF;
        let vc1 = (vraw >> 4) & 0xF;

        // Forced out-of-core disk spill (`table_bits = 12` = 4,096 slots on 65,536-state cyclic graph!)
        var spill_d: u8[>..] = [];
        fs::join(spill_d, wdir[..], "spill_out");
        var g_sp = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs(ctx, k_ok, init1[..],
                               gpu_bfs::GpuBfsCfg { table_bits: 12, frontier_cap: 16384, spill_dir: spill_d[..], spill_load_pc: 60, .. }, g_sp);

        // Forced FRONTIER-OVERFLOW disk spill (`frontier_cap: 256` << max width ~4,500 -> exercises raw_next > fcap!)
        var spill_ovf_d: u8[>..] = [];
        fs::join(spill_ovf_d, wdir[..], "spill_ovf");
        var g_ovf = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs(ctx, k_ok, init1[..],
                               gpu_bfs::GpuBfsCfg { table_bits: 12, frontier_cap: 256, spill_dir: spill_ovf_d[..], spill_load_pc: 60, .. }, g_ovf);

        // Tiny VRAM + tiny frontier_cap (< 64) spill check (`table_bits: 8, frontier_cap: 32`, max_levels: 20)
        var spill_tiny_d: u8[>..] = [];
        fs::join(spill_tiny_d, wdir[..], "spill_tiny");
        var g_tiny = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs(ctx, k_ok, init1[..],
                               gpu_bfs::GpuBfsCfg { table_bits: 8, frontier_cap: 32, max_levels: 20, spill_dir: spill_tiny_d[..], spill_load_pc: 60, .. }, g_tiny);

        // Live GTX 1050 Ti >= 50M states/s throughput gate (16,777,216 exact states, 253 levels!)
        var g_16m = gpu_bfs::GpuBfsReport {};
        gpu_bfs::run_exact_bfs(ctx, k_16m, init1[..],
                               gpu_bfs::GpuBfsCfg { table_bits: 25, frontier_cap: 2097152, .. }, g_16m);

        gpu::unload(k_ok);
        gpu::unload(k_bug);
        gpu::unload(k_16m);
        gpu::close(ctx);

        print("  [gpu_bfs] 16.78M exact states: kernel=", g_16m.kernel_ms, " ms (",
              g_16m.states_per_s / 1000000.0, " Mstates/s), e2e=", g_16m.total_ms, " ms");

        test::check(r, "7_gpu_exact_bfs_parity_violation_spill_guards_and_50ms_gate",
                    neg_atom_oob && neg_atom_race &&
                    neg_slot_var && neg_slot_taint && neg_slot_two && neg_slot_narrow && neg_glsl_u64 &&
                    cpu_rep.ok && cpu_rep.states == 65536 &&
                    g_par.ok && g_par.states == cpu_rep.states && g_par.spills == 0 &&
                    !g_bug.ok && g_bug.violation && (vc0 + vc1 > 10) &&
                    g_sp.ok && g_sp.states == 65536 && g_sp.spills >= 1 && g_sp.spill_bytes >= 65536 * 8 &&
                    g_ovf.ok && g_ovf.states == 65536 && g_ovf.spills >= 1 && g_ovf.spill_bytes >= 65536 * 8 &&
                    g_tiny.ok && g_tiny.states > 0 && g_tiny.spills >= 1 &&
                    g_16m.ok && g_16m.states == 16777216 && g_16m.states_per_s >= 50000000.0,
                    str("oob=", neg_atom_oob, " race=", neg_atom_race,
                        " svar=", neg_slot_var, " staint=", neg_slot_taint, " stwo=", neg_slot_two,
                        " snarrow=", neg_slot_narrow, " glsl=", neg_glsl_u64,
                        " par=", g_par.states, "/", cpu_rep.states,
                        " bug=", g_bug.violation, "(", vc0, "+", vc1, ")",
                        " sp=", g_sp.states, "(spills=", g_sp.spills, ",B=", g_sp.spill_bytes, ")",
                        " ovf=", g_ovf.states, "(spills=", g_ovf.spills, ",B=", g_ovf.spill_bytes, ")",
                        " tiny=", g_tiny.ok, "/", g_tiny.states,
                        " 16m=", g_16m.states, " M/s=", g_16m.states_per_s / 1000000.0));
    }

    let _ = fs::remove_tree(wdir[..]);
    let rc = test::finish(r, "phase31c_verify");
    if rc != 0 { exit(rc); }
}
