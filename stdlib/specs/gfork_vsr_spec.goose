// Stage 34C Step 0: Extracted formal `@spec::model("gfork_vsr")` specification for `gfork_vsr`.
import std, spec;

namespace gfork_vsr_spec;

@spec::model("gfork_vsr")
struct VsrSpecModel {
    view:           u8[3]   = [0, 0, 0],
    last_norm_view: u8[3]   = [0, 0, 0],
    op_no:          u8[3]   = [0, 0, 0],
    op1_view:       u8[3]   = [0, 0, 0],
    commit_no:      u8[3]   = [0, 0, 0],
    schema_ver:     u8[3]   = [1, 1, 1],
    corrupt:        bool[3] = [false, false, false],
    halted:         bool[3] = [false, false, false],
    max_committed:  u8      = 0,
    commit1_view:   u8      = 0,
    repaired_once:  bool    = false,
    fenced_once:    bool    = false,
    vc_after_comm:  bool    = false,
    hb_phase:       u8      = 0,
}

pure fn spec_healthy(s: const VsrSpecModel&, i: i64) -> bool {
    return !s.halted[i] && !s.corrupt[i];
}

fn ::spec_step(cur: const gfork_vsr_spec::VsrSpecModel&, em: spec::Emitter<gfork_vsr_spec::VsrSpecModel>&) {
    for i in 0..3 {
        if gfork_vsr_spec::spec_healthy(cur, i) && (cur.view[i] % 3) == i && cur.op_no[i] < 2 {
            var n = cur;
            n.op_no[i] += 1;
            if n.op_no[i] == 1 { n.op1_view[i] = cur.view[i] + 1; }
            n.last_norm_view[i] = cur.view[i];
            spec::emit(em, 0, n);
        }
    }
    for i in 0..3 {
        let p = (cur.view[i] % 3) as i64;
        if i != p && cur.view[i] == cur.view[p] &&
           gfork_vsr_spec::spec_healthy(cur, i) && gfork_vsr_spec::spec_healthy(cur, p) &&
           cur.op_no[i] < cur.op_no[p] {
            var n = cur;
            n.op_no[i] += 1;
            if n.op_no[i] == 1 { n.op1_view[i] = cur.op1_view[p]; }
            n.last_norm_view[i] = cur.view[i];
            spec::emit(em, 1, n);
        }
    }
    for p in 0..3 {
        if gfork_vsr_spec::spec_healthy(cur, p) && (cur.view[p] % 3) == p {
            let next_c = cur.commit_no[p] + 1;
            if next_c <= cur.op_no[p] {
                var cnt: i64 = 0;
                for i in 0..3 {
                    if gfork_vsr_spec::spec_healthy(cur, i) &&
                       cur.view[i] == cur.view[p] && cur.op_no[i] >= next_c &&
                       (next_c != 1 || cur.op1_view[i] == cur.op1_view[p]) {
                        cnt += 1;
                    }
                }
                if cnt >= 2 {
                    var n = cur;
                    n.commit_no[p] = next_c;
                    if next_c > n.max_committed { n.max_committed = next_c; }
                    if next_c == 1 && n.commit1_view == 0 { n.commit1_view = cur.op1_view[p]; }
                    for i in 0..3 {
                        if gfork_vsr_spec::spec_healthy(n, i) &&
                           n.view[i] == n.view[p] && n.op_no[i] >= next_c && n.commit_no[i] < next_c {
                            n.commit_no[i] = next_c;
                        }
                    }
                    spec::emit(em, 2, n);
                }
            }
        }
    }
    for q_skip in 0..3 {
        let a = (q_skip + 1) % 3;
        let b = (q_skip + 2) % 3;
        if gfork_vsr_spec::spec_healthy(cur, a) && gfork_vsr_spec::spec_healthy(cur, b) {
            let nv = max(cur.view[a], cur.view[b]) + 1;
            let np = (nv % 3) as i64;
            if nv <= 2 && (np == a || np == b) {
                let best = if cur.last_norm_view[a] > cur.last_norm_view[b] ||
                              (cur.last_norm_view[a] == cur.last_norm_view[b] && cur.op_no[a] >= cur.op_no[b]) { a } else { b };
                let max_c = max(cur.commit_no[a], cur.commit_no[b]);
                var n = cur;
                n.view[a] = nv;
                n.view[b] = nv;
                n.last_norm_view[a] = nv;
                n.last_norm_view[b] = nv;
                n.op_no[a] = cur.op_no[best];
                n.op_no[b] = cur.op_no[best];
                n.op1_view[a] = cur.op1_view[best];
                n.op1_view[b] = cur.op1_view[best];
                if max_c > n.commit_no[a] { n.commit_no[a] = max_c; }
                if max_c > n.commit_no[b] { n.commit_no[b] = max_c; }
                if cur.max_committed > 0 { n.vc_after_comm = true; }
                spec::emit(em, 3, n);
            }
        }
    }
    for i in 0..3 {
        if gfork_vsr_spec::spec_healthy(cur, i) {
            for p in 0..3 {
                if p != i && gfork_vsr_spec::spec_healthy(cur, p) &&
                   (cur.view[p] % 3) == p && cur.view[p] > cur.view[i] {
                    var n = cur;
                    n.view[i] = cur.view[p];
                    n.last_norm_view[i] = cur.view[p];
                    n.op_no[i] = cur.op_no[p];
                    n.op1_view[i] = cur.op1_view[p];
                    n.commit_no[i] = cur.commit_no[p];
                    spec::emit(em, 4, n);
                }
            }
        }
    }
    if !cur.fenced_once && cur.max_committed >= 1 &&
       gfork_vsr_spec::spec_healthy(cur, 0) && gfork_vsr_spec::spec_healthy(cur, 1) && cur.view[0] == cur.view[1] {
        var n = cur;
        n.fenced_once = true;
        n.schema_ver[0] = 2;
        n.schema_ver[1] = 2;
        if !n.halted[2] { n.halted[2] = true; }
        spec::emit(em, 5, n);
    }
    if !cur.repaired_once && !cur.corrupt[0] && !cur.corrupt[1] && !cur.corrupt[2] {
        for i in 0..3 {
            if gfork_vsr_spec::spec_healthy(cur, i) && cur.op_no[i] > 0 {
                var n = cur;
                n.corrupt[i] = true;
                spec::emit(em, 6, n);
            }
        }
    }
    for i in 0..3 {
        if cur.corrupt[i] && !cur.halted[i] {
            var has_peer = false;
            for peer in 0..3 {
                if peer != i && gfork_vsr_spec::spec_healthy(cur, peer) && cur.op_no[peer] >= cur.op_no[i] {
                    has_peer = true;
                }
            }
            var n = cur;
            if has_peer {
                n.corrupt[i] = false;
                n.repaired_once = true;
            } else {
                n.halted[i] = true;
            }
            spec::emit(em, 7, n);
        }
    }
    var nh = cur;
    nh.hb_phase = if cur.hb_phase == 0 { 1 } else { 0 };
    spec::emit(em, 8, nh);
}

pure fn ::spec_inv(s: const gfork_vsr_spec::VsrSpecModel&, idx: i64) -> bool {
    if idx == 0 {
        for i in 0..3 { if s.commit_no[i] > s.op_no[i] { return false; } }
        return true;
    }
    if idx == 1 {
        if s.commit1_view > 0 {
            for i in 0..3 {
                if s.commit_no[i] >= 1 && s.op1_view[i] != s.commit1_view { return false; }
            }
        }
        return true;
    }
    if idx == 2 {
        var max_v: u8 = 0;
        for i in 0..3 { if s.view[i] > max_v { max_v = s.view[i]; } }
        let p = (max_v % 3) as i64;
        if s.view[p] == max_v && gfork_vsr_spec::spec_healthy(s, p) {
            if s.op_no[p] < s.max_committed { return false; }
        }
        return true;
    }
    if idx == 3 {
        return s.schema_ver[2] == 1 && (!s.fenced_once || s.halted[2]);
    }
    return true;
}

pure fn ::spec_wit(s: const gfork_vsr_spec::VsrSpecModel&, idx: i64) -> bool {
    if idx == 0 { return s.vc_after_comm && s.max_committed >= 1 && s.commit1_view > 0; }
    if idx == 1 { return s.fenced_once && s.schema_ver[0] == 2 && s.halted[2]; }
    if idx == 2 { return s.repaired_once && !s.corrupt[0] && !s.corrupt[1] && !s.corrupt[2]; }
    return false;
}

pure fn ::spec_temp(s: const gfork_vsr_spec::VsrSpecModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 { return s.max_committed >= 2 && s.fenced_once && s.repaired_once; }
    return false;
}

fn verify_vsr_spec(rep: spec::VerifyReport&) {
    let inits: VsrSpecModel[1] = [VsrSpecModel {}];
    let acts: (const u8[:])[9] = [
        "propose", "prepare", "quorum_commit", "quorum_view_change",
        "start_view_catchup", "version_fence", "lse_fault", "lse_repair", "heartbeat",
    ];
    let invs: (const u8[:])[4] = [
        "CommitBoundedByOp", "CommittedOpAgreement", "CommittedDurability", "VersionFenceSafety",
    ];
    let wits: (const u8[:])[3] = ["ViewChangeAfterCommit", "VersionFenceHaltsV1", "LseRepairedOnline"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "CanCommitFenceAndRepair", kind: spec::TEMP_POSSIBLE },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
