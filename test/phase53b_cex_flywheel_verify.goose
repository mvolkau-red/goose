// Stage 53B (`53B-CEX-FLYWHEEL`): End-to-End Verification Gate for:
//   1. Bidirectional `gfork.trace.v1` (with `web_rt` `trace_id`/`span_id`/`parent_span_id`/`lsn`) ->
//      `goose tla --trace` classification (`IMPL_BUG` vs `SPEC_BUG` vs fail-closed `ERROR`).
//   2. Concrete Z3 CEX Confirmation (`--confirm-z3` / Silk Stage-5 analog) separating
//      `CONFIRMED_IMPL_BUG` from `SPURIOUS_OVERAPPROX` against REAL `goose check --verdict=json`.
//   3. Cross-Axis Anomaly Joins (`HOT_PATH_PROOF_BLINDSPOT` + `DORMANT_PROOF_ROT`) over REAL
//      `GFTBLv1` compiler slabs via `goose sdlc verify --anomaly-joins`.
//   4. BLAKE3-deduped `.gfork/mem/inbox/` `FRICTION` emission across all axes.
import std, os, fs, proc;

fn count_inbox_files(root: const u8[:]) -> i64 {
    var d: u8[>..] = [];
    fs::join(d, root, ".gfork/mem/inbox");
    var fl: u8[>..] = [];
    if !list_dir(d[..], fl) { return 0; }
    var cnt: i64 = 0;
    each_split(fl[..], '\n') { nm_raw =>
        if ends_with(trim(nm_raw), ".ev.jsonl") { cnt += 1; }
    };
    return cnt;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    let gb: const u8[:] = gbin[..];

    var work: u8[>..] = [];
    format(work, ".work/p53b_cex_", pid());
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var froot: u8[>..] = [];
    fs::join(froot, work[..], "froot");
    assert(fs::make_dirs(froot[..]));

    // 0. Tool self-tests (fast, 0 warnings)
    let r_st1 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--", "--selftest"]);
    assert(r_st1.code == 0 && find(r_st1.out[..], "REPLAY_SELFTEST: PASS") >= 0);
    let r_st2 = proc::run([gb, "run", "--cache", "tools/sdlc_verify.goose", "--", "--self-test"]);
    assert(r_st2.code == 0 && find(r_st2.out[..], "sdlc_verify --self-test: PASS") >= 0);

    // 1. Bidirectional `gfork.trace.v1` -> `tlc --trace` (`IMPL_BUG` vs `SPEC_BUG` vs `ERROR`)
    var spec_p: u8[>..] = []; fs::join(spec_p, work[..], "Cnt.tla");
    var cfg_p: u8[>..] = [];  fs::join(cfg_p, work[..], "Cnt.cfg");
    assert(write_file(spec_p[..], """
---- MODULE Cnt ----
EXTENDS Integers
VARIABLE x
Init == x = 0
Inc == x < 2 /\ x' = x + 1
Next == Inc
Inv == x <= 2
====
"""));
    assert(write_file(cfg_p[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));

    var tr_impl: u8[>..] = []; fs::join(tr_impl, work[..], "trace_impl_bug.jsonl");
    assert(write_file(tr_impl[..], """
{"ts":100,"lsn":1,"trace_id":777,"span_id":10,"parent_span_id":1,"action":"Inc","state":{"x":0}}
{"ts":200,"lsn":2,"trace_id":777,"span_id":11,"parent_span_id":10,"action":"Inc","state":{"x":5}}
"""));

    let r_ib1 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_impl[..], "--tla-spec", spec_p[..], "--tla-cfg", cfg_p[..],
        "--log-friction", "--friction-root", froot[..], "--json"]);
    assert(r_ib1.code == 0);
    assert(find(r_ib1.out[..], "\"classification\":\"IMPL_BUG\"") >= 0);
    assert(find(r_ib1.out[..], "\"friction_emitted\":true") >= 0);
    assert(count_inbox_files(froot[..]) == 1);

    // Identical rerun MUST deduplicate via BLAKE3 (`friction_emitted:false`, still 1 inbox file)!
    let r_ib2 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_impl[..], "--tla-spec", spec_p[..], "--tla-cfg", cfg_p[..],
        "--log-friction", "--friction-root", froot[..], "--json"]);
    assert(r_ib2.code == 0);
    assert(find(r_ib2.out[..], "\"classification\":\"IMPL_BUG\"") >= 0);
    assert(find(r_ib2.out[..], "\"friction_emitted\":false") >= 0);
    assert(count_inbox_files(froot[..]) == 1);

    var tr_spec: u8[>..] = []; fs::join(tr_spec, work[..], "trace_spec_bug.jsonl");
    assert(write_file(tr_spec[..], """
{"ts":100,"lsn":1,"trace_id":888,"span_id":20,"parent_span_id":1,"label":"x=0"}
{"ts":200,"lsn":2,"trace_id":888,"span_id":21,"parent_span_id":20,"label":"x=1"}
{"ts":300,"lsn":3,"trace_id":888,"span_id":22,"parent_span_id":21,"label":"x=2"}
"""));

    let r_sb = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_spec[..], "--tla-spec", spec_p[..], "--tla-cfg", cfg_p[..],
        "--log-friction", "--friction-root", froot[..], "--json"]);
    assert(r_sb.code == 0);
    assert(find(r_sb.out[..], "\"classification\":\"SPEC_BUG\"") >= 0);
    assert(find(r_sb.out[..], "\"friction_emitted\":true") >= 0);
    assert(count_inbox_files(froot[..]) == 2);

    var tr_bad: u8[>..] = []; fs::join(tr_bad, work[..], "trace_bad.jsonl");
    assert(write_file(tr_bad[..], "{not valid json\n"));
    let r_err = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_bad[..], "--tla-spec", spec_p[..], "--json"]);
    assert(r_err.code == 2 && find(r_err.out[..], "\"classification\":\"ERROR\"") >= 0);

    // Malformed nested `"state"` value MUST return `ERROR` cleanly (never panic `assert(w.at != At.Value)`!)
    var tr_bad_st: u8[>..] = []; fs::join(tr_bad_st, work[..], "trace_bad_state.jsonl");
    assert(write_file(tr_bad_st[..], "{\"state\":{\"x\":!}}\n"));
    let r_err2 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_bad_st[..], "--tla-spec", spec_p[..], "--json"]);
    assert(r_err2.code == 2 && find(r_err2.out[..], "\"classification\":\"ERROR\"") >= 0);

    // Floats + duplicate keys across top-level and `label` MUST normalize without error or duplicate keys!
    var tr_flt: u8[>..] = []; fs::join(tr_flt, work[..], "trace_flt_dup.jsonl");
    assert(write_file(tr_flt[..], """
{"ts":100,"lsn":1,"latency_ms":1.5,"label":"lsn=99;x=0;x=9"}
{"ts":200,"lsn":2,"latency_ms":2.25,"label":"x=1"}
"""));
    let r_flt = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_flt[..], "--tla-spec", spec_p[..], "--tla-cfg", cfg_p[..], "--json"]);
    assert(r_flt.code == 0 && find(r_flt.out[..], "\"classification\":\"SPEC_BUG\"") >= 0);

    // 2. Concrete Z3 CEX Confirm (Silk Stage-5 analog): REAL `goose check --verdict --format=json`!
    var z3_tgt: u8[>..] = []; fs::join(z3_tgt, work[..], "z3_cex_probe.goose");
    assert(write_file(z3_tgt[..], """
import std, os;

pure fn buggy_pos(x: i64) -> i64
    requires x >= 0
    ensures result >= 0
{
    return x - 1;
}

@z3::opaque
pure fn opaque_ten(x: i64) -> i64 {
    return if x >= 0 { 10 } else { 10 };
}

pure fn overapprox_ok(x: i64) -> i64
    requires x >= 0
    ensures result >= 0
{
    return opaque_ten(x);
}

fn impure_after_pure(y: i64) -> i64 {
    return y + 1;
}

pure fn needs_pos(x: i64) -> i64
    requires x > 0
    ensures result > 0
{
    return x;
}

fn main() {
    let n = args().len;
    if n >= 0 {
        print(buggy_pos(n), " ", overapprox_ok(n), " ", impure_after_pure(n), "\n");
    }
    if n > 0 { print(needs_pos(n), "\n"); }
}
"""));
    let r_vc = proc::run([gb, "check", "--verdict", "--format=json", z3_tgt[..]]);
    var vd_p: u8[>..] = []; fs::join(vd_p, work[..], "verdict.json");
    let vd_src = if find(r_vc.out[..], "\"failures\"") >= 0 { r_vc.out[..] } else { r_vc.err[..] };
    assert(find(vd_src, "\"failures\"") >= 0);
    assert(write_file(vd_p[..], vd_src));

    let r_z1 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--confirm-z3", vd_p[..], "--target", z3_tgt[..],
        "--log-friction", "--friction-root", froot[..], "--json"]);
    assert(r_z1.code == 0);
    assert(find(r_z1.out[..], "\"confirmed\":1") >= 0);
    assert(find(r_z1.out[..], "\"spurious\":1") >= 0);
    assert(find(r_z1.out[..], "\"status\":\"CONFIRMED_IMPL_BUG\"") >= 0);
    assert(find(r_z1.out[..], "\"status\":\"SPURIOUS_OVERAPPROX\"") >= 0);
    assert(find(r_z1.out[..], "\"friction_emitted\":true") >= 0);
    assert(count_inbox_files(froot[..]) == 3);

    // Dedup check for Z3 concrete CEX FRICTION
    let r_z2 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--confirm-z3", vd_p[..], "--target", z3_tgt[..],
        "--log-friction", "--friction-root", froot[..], "--json"]);
    assert(r_z2.code == 0 && find(r_z2.out[..], "\"friction_emitted\":false") >= 0);
    assert(count_inbox_files(froot[..]) == 3);

    // Security & Soundness Hardening (`P0-1`/`P0-2`/`P0-3`):
    //   - Compilable injection binding `"0; let __inj = 1"` -> `UNCONFIRMED` (NEVER spliced/executed!)
    //   - Impure fn directly after closed `overapprox_ok` -> `UNCONFIRMED` (NEVER hijacks `overapprox_ok`!)
    //   - Missing binding defaulting to 0 violating `requires x > 0` on non-`requires` failure -> `UNCONFIRMED`!
    var vd_adv: u8[>..] = []; fs::join(vd_adv, work[..], "verdict_adv.json");
    assert(write_file(vd_adv[..], """
{"failures":[
  {"file":"z3_cex_probe.goose","line":6,"fn":"buggy_pos","kind":"ensures","reason_code":"MISSING_REQUIRES","bindings":{"x":"0; let __inj = 1"}},
  {"file":"z3_cex_probe.goose","line":25,"fn":"impure_after_pure","kind":"ensures","reason_code":"MISSING_REQUIRES","bindings":{"y":"0"}},
  {"file":"z3_cex_probe.goose","line":31,"fn":"needs_pos","kind":"ensures","reason_code":"MISSING_REQUIRES","bindings":{"other":"1"}}
]}
"""));
    let r_adv = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--confirm-z3", vd_adv[..], "--target", z3_tgt[..], "--json"]);
    assert(r_adv.code == 0);
    assert(find(r_adv.out[..], "\"confirmed\":0") >= 0);
    assert(find(r_adv.out[..], "\"spurious\":0") >= 0);
    assert(find(r_adv.out[..], "\"unconfirmed\":3") >= 0);
    assert(find(r_adv.out[..], "unsupported parameter type or invalid concrete Z3 binding") >= 0);
    assert(find(r_adv.out[..], "function is not a standalone pure fn: impure_after_pure") >= 0);
    assert(find(r_adv.out[..], "reconstructed inputs violated requires precondition") >= 0);

    // Dedup against already-flushed `.gfork/sdlc.jsonl` (`P2-4f`)
    var froot_log: u8[>..] = []; fs::join(froot_log, work[..], "froot_log");
    var gfork_dir: u8[>..] = []; fs::join(gfork_dir, froot_log[..], ".gfork");
    assert(fs::make_dirs(gfork_dir[..]));
    let r_fl1 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_impl[..], "--tla-spec", spec_p[..], "--tla-cfg", cfg_p[..],
        "--log-friction", "--friction-root", froot_log[..], "--json"]);
    assert(r_fl1.code == 0 && find(r_fl1.out[..], "\"friction_emitted\":true") >= 0);
    var inb_d: u8[>..] = []; fs::join(inb_d, froot_log[..], ".gfork/mem/inbox");
    var inb_ls: u8[>..] = [];
    assert(list_dir(inb_d[..], inb_ls));
    var flushed_line: u8[>..] = [];
    each_split(inb_ls[..], '\n') { nm_raw =>
        let nm = trim(nm_raw);
        if ends_with(nm, ".ev.jsonl") {
            var fp: u8[>..] = []; fs::join(fp, inb_d[..], nm);
            let _ = read_file(fp[..], flushed_line);
            let _ = delete_file(fp[..]);
        }
    };
    var sdlc_log_p: u8[>..] = []; fs::join(sdlc_log_p, gfork_dir[..], "sdlc.jsonl");
    assert(flushed_line.len > 0 && write_file(sdlc_log_p[..], flushed_line[..]));
    let r_fl2 = proc::run([gb, "run", "--cache", "tools/replay.goose", "--",
        "--trace-in", tr_impl[..], "--tla-spec", spec_p[..], "--tla-cfg", cfg_p[..],
        "--log-friction", "--friction-root", froot_log[..], "--json"]);
    assert(r_fl2.code == 0 && find(r_fl2.out[..], "\"friction_emitted\":false") >= 0);
    assert(count_inbox_files(froot_log[..]) == 0);

    // 3. Cross-Axis Anomaly Joins over REAL `GFTBLv1` slab via `goose sdlc verify --anomaly-joins`!
    var anom_p: u8[>..] = []; fs::join(anom_p, work[..], "anom_probe.goose");
    assert(write_file(anom_p[..], """
import std, os;

#hot
fn hot_blind(xs: const i64[:], i: i64) -> i64 {
    return xs[i];
}

@associative
pure fn unused_law(a: u32, b: u32) -> u32 {
    return a + b;
}

fn main() {
    let a: i64[2] = [10, 20];
    let n = args().len;
    let _ = hot_blind(a[..], n);
}
"""));
    let r_an1 = proc::run([gb, "run", "--cache", "tools/sdlc_verify.goose", "--",
        "verify", anom_p[..], "--axis=static", "--anomaly-joins",
        "--log-friction", "--friction-root", froot[..], "--format=json"]);
    assert(r_an1.code == 1);
    assert(find(r_an1.out[..], "\"hot_blindspots\":1") >= 0);
    assert(find(r_an1.out[..], "\"dormant_rot\":1") >= 0);
    assert(find(r_an1.out[..], "HOT_PATH_PROOF_BLINDSPOT hot_blind") >= 0);
    assert(find(r_an1.out[..], "DORMANT_PROOF_ROT unused_law") >= 0);
    assert(count_inbox_files(froot[..]) == 5); // +2 distinct anomalies!

    // Dedup check on 2nd `--anomaly-joins` run: MUST remain 5 inbox files!
    let r_an2 = proc::run([gb, "run", "--cache", "tools/sdlc_verify.goose", "--",
        "verify", anom_p[..], "--axis=static", "--anomaly-joins",
        "--log-friction", "--friction-root", froot[..], "--format=json"]);
    assert(r_an2.code == 1);
    assert(count_inbox_files(froot[..]) == 5);

    print("PHASE53B_CEX_FLYWHEEL_VERIFY: PASS (IMPL_BUG + SPEC_BUG + ERROR + Z3_CONFIRM[1/1] + ANOMALY_JOINS[2/2] + FRICTION_DEDUP[5/5])\n");
}
