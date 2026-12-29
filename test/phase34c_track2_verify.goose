// Stage 34C Track 2 Verification Suite (`test/phase34c_track2_verify.goose`):
//   1. Pure-stdlib Stage-1.5 `#insert(whole_program)` via Level-1 `app::wire([gfork_records::p()], BUILD_MODE)`
//      (`#record`, `#pk`, `#unique`, `#index`, `#cold`, `#policy`, `#migrate`, Hot/Cold `soa struct` slabs,
//       PK/unique duplicate rejection, ADT inline/varlen sentinel isolation)
//   2. Native `enum` ADT columnar storage (`AdtCol`: 1-byte dense `tag` scan, <=16 B inline, >16 B varlen)
//   3. SwissTable unique indexes (`I64Idx`, `StrIdx` + `str_idx_del` + tombstone churn) & bitmap `JunctionStore`
//   4. Fail-closed compile-time `#policy` & `#migrate` negative gates (`shared_view`, unknown key typo,
//      invalid `shared_view`, missing `#pk`, `#migrate ver` code-injection guard) + REAL Z3 `--contracts=prove --verdict`
//   5. `#migrate` -> `GforkCore` WAL rotation (`freeze_warm` + `flush_cold` + `rotate_wal`) + atomic chunked blob
//      + `version_fence` + failure rollback + crash/recover `wal_get_record` byte-exact read-back VOPR
//   6. Live HTTP `--db-engine=shadow` 100% byte-for-byte parity vs SQLite (incl. `POST /api/articles` & `GET /articles`
//      & `offset=i64::MAX` overflow guard) + `--db-engine=gfork` Zero-SQL E2E + invalid `--db-engine` exit 2
import std, test, os, fs, proc, tcp, app, comptime, sim, gfork_core, storage_sim, gfork_records;

// ============================================================================
// Level-1 `app::wire` Schema Declarations (Zero `#platform` Magic, 0 C++ LOC!)
// ============================================================================

enum ArticleStatus {
    Draft,
    Published { views: i64 },
    Archived { reason: u8[32] },
}

#record
#policy(read = "public", write = "owner", shared_view = true)
struct ArticleRec {
    #pk     id:         i64,
    #unique slug:       u8[],
            title:      u8[],
    #cold   body:       u8[],
    #index  created_at: u8[],
            author_id:  i64,
            status:     ArticleStatus,
}

#record
#policy(read = "owner", write = "owner", shared_view = false)
struct SecretBid {
    #pk id:        i64,
        owner_id:  i64,
        max_cents: i64,
}

#record
struct NamedTag {
    #pk     id:    i64,
    #unique label: const u8[:],
    #cold   note:  const u8[:],
}

struct UserV1 {
    id:      i64 = 0,
    balance: i64 = 0,
}

struct UserV2 {
    id:            i64 = 0,
    balance_cents: i64 = 0,
}

pure fn user_v1_inv(u: UserV1) -> bool = u.balance >= 0 && u.balance <= 1000000000;
pure fn user_v2_inv(u: UserV2) -> bool = u.balance_cents >= 0;

#migrate(from = UserV1, to = UserV2, ver = 2)
pure fn migrate_user_v1_v2(old: UserV1) -> UserV2
    requires user_v1_inv(old)
    ensures user_v2_inv(result) && result.balance_cents == old.balance * 100
{
    return UserV2 { id: old.id, balance_cents: old.balance * 100 };
}

#insert #run app::wire([gfork_records::p()], BUILD_MODE);

// ============================================================================
// HTTP Test Helper (raw TCP HTTP/1.1 client for live `--db-engine=shadow|gfork`)
// ============================================================================

fn parse_status(resp: const u8[:]) -> i64 {
    let sp = find_byte(resp, ' ');
    if sp < 0 || sp + 4 > resp.len { return -1; }
    let v, ok = parse_int(resp[sp + 1..sp + 4]);
    return if ok { v } else { -1 };
}

fn response_body(resp: const u8[:]) -> const u8[:] {
    let sep = find_bytes(resp, "\r\n\r\n");
    if sep < 0 { return resp[0..0]; }
    return resp[sep + 4..];
}

fn http_req(port: i64, req: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let fd = tcp::connect("127.0.0.1", port, 3000);
    if fd < 0 { return out; }
    defer tcp::close(fd);
    if !tcp::send(fd, req, 3000) { return out; }
    loop {
        let n = tcp::recv(fd, out, 3000);
        if n <= 0 { break; }
    }
    return out;
}

fn wait_ready(port: i64) -> bool {
    for _ in 0..80 {
        let r = http_req(port, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        if parse_status(r[..]) == 200 { return true; }
        sleep_ms(50);
    }
    return false;
}

fn find_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    let av = args();
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--exe" && i + 1 < av.len { p.append(av[i + 1]); return p; }
        i += 1;
    }
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") {
        p.append("build_win/goose.exe");
        return p;
    }
    p.append("build/goose");
    return p;
}

fn test_1_stage15_records_and_hot_cold_soa(s: test::Suite&) {
    var tbl = ArticleRecTable { .. };
    let r0 = ArticleRec_insert(tbl, 1, "first-post", "First", "COLD_BODY_PAYLOAD_ALPHA_1234567890", "2026-01-01T00:00:00.000Z", 10, 1, "views=42");
    let r1 = ArticleRec_insert(tbl, 2, "second-post", "Second", "COLD_BODY_PAYLOAD_BETA_9876543210", "2026-01-02T00:00:00.000Z", 20, 2, "archived because it exceeded 16 bytes inline limit");
    let r2 = ArticleRec_insert(tbl, 3, "third-post", "Third", "COLD_BODY_PAYLOAD_GAMMA", "2026-01-01T00:00:00.000Z", 10, 0, "");

    // PK and `#unique` duplicate enforcement: must reject cleanly without appending orphan rows!
    let dup_pk = ArticleRec_insert(tbl, 1, "brand-new-slug", "DupPK", "body", "2026-01-03T00:00:00.000Z", 10, 0, "");
    let dup_uq = ArticleRec_insert(tbl, 99, "second-post", "DupSlug", "body", "2026-01-03T00:00:00.000Z", 10, 0, "");
    test::eq_i64(s, "dup_pk_rejected", dup_pk, gfork_records::IDX_EMPTY);
    test::eq_i64(s, "dup_uniq_rejected", dup_uq, gfork_records::IDX_EMPTY);
    test::eq_i64(s, "rec_rows", tbl.hot.len, 3);
    test::eq_i64(s, "pk_lookup_1", ArticleRec_by_pk(tbl, 1), r0);
    test::eq_i64(s, "pk_lookup_2", ArticleRec_by_pk(tbl, 2), r1);
    test::eq_i64(s, "pk_miss", ArticleRec_by_pk(tbl, 999), gfork_records::IDX_EMPTY);
    test::eq_i64(s, "slug_lookup", ArticleRec_by_slug(tbl, "second-post"), r1);
    test::eq_i64(s, "slug_miss", ArticleRec_by_slug(tbl, "nope"), gfork_records::IDX_EMPTY);

    // Hot/Cold arena isolation: `#cold body` MUST live in `cold_arena`, NEVER in `hot_arena`!
    test::eq_str(s, "hot_slug_view", ArticleRec_view_slug(tbl, r1), "second-post");
    test::eq_str(s, "cold_body_view", ArticleRec_view_body(tbl, r0), "COLD_BODY_PAYLOAD_ALPHA_1234567890");
    test::check(s, "hot_arena_excludes_cold_body", find_bytes(tbl.hot_arena.buf[..], "COLD_BODY_PAYLOAD") < 0);
    test::check(s, "cold_arena_holds_cold_body", find_bytes(tbl.cold_arena.buf[..], "COLD_BODY_PAYLOAD_ALPHA") >= 0);

    // Pre-sorted `(created_at DESC, id DESC)`: row 1 (Jan 2), then row 2 (Jan 1 id=3), then row 0 (Jan 1 id=1)!
    test::eq_i64(s, "desc_ord_0", gfork_records::order_desc_row(tbl.ord_desc, 0), r1);
    test::eq_i64(s, "desc_ord_1", gfork_records::order_desc_row(tbl.ord_desc, 1), r2);
    test::eq_i64(s, "desc_ord_2", gfork_records::order_desc_row(tbl.ord_desc, 2), r0);

    // Native `enum` ADT column generated on `ArticleRecTable.adt_status` + sentinel isolation!
    test::eq_i64(s, "adt_tag_0", gfork_records::adt_tag(tbl.adt_status, r0), 1);
    test::eq_str(s, "adt_inline_pay", gfork_records::adt_inline(tbl.adt_status, r0), "views=42");
    test::eq_str(s, "adt_inline_no_varlen_leak", gfork_records::adt_varlen(tbl.adt_status, tbl.cold_arena, r0), "");
    test::eq_i64(s, "adt_tag_1", gfork_records::adt_tag(tbl.adt_status, r1), 2);
    test::eq_str(s, "adt_varlen_pay", gfork_records::adt_varlen(tbl.adt_status, tbl.cold_arena, r1),
                 "archived because it exceeded 16 bytes inline limit");
    test::eq_str(s, "adt_varlen_no_inline_oob", gfork_records::adt_inline(tbl.adt_status, r1), "");
    test::eq_i64(s, "adt_count_tag1", gfork_records::adt_count_tag(tbl.adt_status, 1), 1);

    // Generated `#policy` constants & residual checks (incl. anonymous caller denial!)
    test::eq_i64(s, "art_read_cls", ArticleRec_READ_POLICY_CLASS, gfork_records::POLICY_ALWAYS_ALLOW);
    test::eq_i64(s, "art_write_cls", ArticleRec_WRITE_POLICY_CLASS, gfork_records::POLICY_ROW_PRED);
    test::check(s, "art_shared_safe", ArticleRec_SHARED_VIEW_SAFE);
    test::check(s, "bid_shared_unsafe", !SecretBid_SHARED_VIEW_SAFE);
    test::check(s, "art_can_read_anon", ArticleRec_can_read(10, 0, false));
    test::check(s, "art_can_write_owner", ArticleRec_can_write(10, 10, false));
    test::check(s, "art_cant_write_other", !ArticleRec_can_write(10, 20, false));
    test::check(s, "art_cant_write_anon", !ArticleRec_can_write(0, 0, false));
    test::check(s, "art_can_write_admin", ArticleRec_can_write(10, 99, true));
    test::check(s, "z3_policy_art_noninterf", !__z3_policy_ArticleRec_write_noninterference(10, 20, false));
    test::check(s, "z3_policy_art_anon_noninterf", !__z3_policy_ArticleRec_write_noninterference(0, 0, false));
    test::check(s, "z3_policy_bid_noninterf", !__z3_policy_SecretBid_read_noninterference(10, 20, false));
    test::eq_i64(s, "migrate_target_ver", migrate_user_v1_v2_TARGET_SCHEMA_VER, 2);

    // Stage 40B 95/5 zero-config openers: `<S>_open` + struct-value `<S>_put` (numeric & string/cold fields):
    SecretBid_open() { bt =>
        let br0 = SecretBid_put(bt, SecretBid { id: 701, owner_id: 10, max_cents: 5000 });
        let br1 = SecretBid_put(bt, SecretBid { id: 702, owner_id: 20, max_cents: 9000 });
        let bdup = SecretBid_put(bt, SecretBid { id: 701, owner_id: 30, max_cents: 100 });
        test::eq_i64(s, "rec_put_r0", br0, 0);
        test::eq_i64(s, "rec_put_r1", br1, 1);
        test::eq_i64(s, "rec_put_dup", bdup, gfork_records::IDX_EMPTY);
        test::eq_i64(s, "rec_put_pk", SecretBid_by_pk(bt, 702), 1);
    };
    NamedTag_open() { nt =>
        let tr0 = NamedTag_put(nt, NamedTag { id: 1, label: "urgent", note: "cold-note-payload" });
        let tr_dup = NamedTag_put(nt, NamedTag { id: 2, label: "urgent", note: "dup" });
        test::eq_i64(s, "rec_str_put_r0", tr0, 0);
        test::eq_i64(s, "rec_str_put_dup", tr_dup, gfork_records::IDX_EMPTY);
        test::eq_i64(s, "rec_str_put_uniq", NamedTag_by_label(nt, "urgent"), 0);
        test::eq_str(s, "rec_str_put_cold", NamedTag_view_note(nt, 0), "cold-note-payload");
    };
}

fn test_2_adt_column_storage(s: test::Suite&) {
    var col = gfork_records::AdtCol { .. };
    var arena = gfork_records::VarArena { .. };
    for i in 0..100 {
        if i % 3 == 0 {
            let _ = gfork_records::adt_push_unit(col, 0);
        } else if i % 3 == 1 {
            let _ = gfork_records::adt_push_inline(col, 1, "inline-12b!");
        } else {
            let _ = gfork_records::adt_push_varlen(col, arena, 2, "this-payload-exceeds-sixteen-bytes-and-spills-to-arena");
        }
    }
    test::eq_i64(s, "adt_len", col.rows.len, 100);
    test::eq_i64(s, "adt_tag0_cnt", gfork_records::adt_count_tag(col, 0), 34);
    test::eq_i64(s, "adt_tag1_cnt", gfork_records::adt_count_tag(col, 1), 33);
    test::eq_i64(s, "adt_tag2_cnt", gfork_records::adt_count_tag(col, 2), 33);
    test::eq_str(s, "adt_row1_inline", gfork_records::adt_inline(col, 1), "inline-12b!");
    test::eq_str(s, "adt_row1_varlen_empty", gfork_records::adt_varlen(col, arena, 1), "");
    test::eq_str(s, "adt_row2_varlen", gfork_records::adt_varlen(col, arena, 2),
                 "this-payload-exceeds-sixteen-bytes-and-spills-to-arena");
    test::eq_str(s, "adt_row2_inline_empty", gfork_records::adt_inline(col, 2), "");
}

fn test_3_swisstable_and_junction_bitmap(s: test::Suite&) {
    var idx = gfork_records::I64Idx { .. };
    for k in 1..201 { gfork_records::i64_idx_put(idx, k * 7, k as! i32); }
    var del_ok = true;
    for k in 1..101 { if !gfork_records::i64_idx_del(idx, k * 7) { del_ok = false; } }
    test::check(s, "i64_del_100", del_ok);
    var live_ok = true;
    for k in 101..201 { if gfork_records::i64_idx_get(idx, k * 7) != k { live_ok = false; } }
    test::check(s, "i64_live_100", live_ok);
    var gone_ok = true;
    for k in 1..101 { if gfork_records::i64_idx_get(idx, k * 7) != gfork_records::IDX_EMPTY { gone_ok = false; } }
    test::check(s, "i64_gone_100", gone_ok);
    for k in 1..251 { gfork_records::i64_idx_put(idx, k * 7, (k + 1000) as! i32); }
    test::eq_i64(s, "i64_reins", gfork_records::i64_idx_get(idx, 77 * 7), 1077);

    // Tombstone-churn bounded-cap test on `StrIdx` (grow, delete, rehash in-place without unbounded doubling!)
    var sidx = gfork_records::StrIdx { .. };
    var sar = gfork_records::VarArena { .. };
    for k in 0..120 {
        let h = gfork_records::arena_put(sar, str("slug-", k)[..]);
        gfork_records::str_idx_put(sidx, sar, h, k as! i32);
    }
    test::eq_i64(s, "str_idx_get_77", gfork_records::str_idx_get(sidx, sar, "slug-77"), 77);
    let cap_before = sidx.slots.len;
    var churn_del_ok = true;
    for round in 0..300 {
        let k = str("churn-", round);
        let h = gfork_records::arena_put(sar, k[..]);
        gfork_records::str_idx_put(sidx, sar, h, 999);
        if !gfork_records::str_idx_del(sidx, sar, k[..]) { churn_del_ok = false; }
    }
    test::check(s, "str_churn_del_300", churn_del_ok);
    test::check(s, "str_idx_tomb_bounded_cap", sidx.slots.len <= cap_before * 2);
    test::eq_i64(s, "str_idx_live_after_churn", gfork_records::str_idx_get(sidx, sar, "slug-77"), 77);

    // Bitmap JunctionStore: fast <= 64, overflow > 64, and invalid-ID guards!
    var j = gfork_records::JunctionStore { .. };
    test::check(s, "junc_reject_from0", !gfork_records::junc_put(j, 0, 1));
    test::check(s, "junc_reject_from_neg", !gfork_records::junc_put(j, -5, 1));
    test::check(s, "junc_reject_huge_to", !gfork_records::junc_put(j, 1, gfork_records::JUNC_MAX_TO_ID));
    var put_ok = true;
    for u in 1..120 {
        if !gfork_records::junc_put(j, u, 42) { put_ok = false; }
        if gfork_records::junc_put(j, u, 42) { put_ok = false; }
    }
    test::check(s, "junc_put_and_idem_119", put_ok);
    test::eq_i64(s, "junc_cnt_42", gfork_records::junc_count(j, 42), 119);
    test::check(s, "junc_has_fast", gfork_records::junc_has(j, 1, 42));
    test::check(s, "junc_has_fast64", gfork_records::junc_has(j, 64, 42));
    test::check(s, "junc_has_ov", gfork_records::junc_has(j, 119, 42));
    test::check(s, "junc_miss", !gfork_records::junc_has(j, 120, 42));
    test::check(s, "junc_del_fast", gfork_records::junc_del(j, 5, 42));
    test::check(s, "junc_del_ov", gfork_records::junc_del(j, 100, 42));
    test::eq_i64(s, "junc_cnt_after_del", gfork_records::junc_count(j, 42), 117);
    test::check(s, "junc_gone_fast", !gfork_records::junc_has(j, 5, 42));
    test::check(s, "junc_gone_ov", !gfork_records::junc_has(j, 100, 42));
}

fn test_4_policy_negative_and_z3_verdict(s: test::Suite&) {
    let gbin = find_goose_bin();
    let gbin_s: const u8[:] = gbin[..];
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    test::check(s, "td_ok", ok_td);
    let base = fs::join(td[..], str("gfork_rec_t4_", pid())[..]);
    let _ = fs::make_dirs(base[..]);
    defer { let _ = fs::remove_tree(base[..]); };

    // Neg A: `shared_view = true` on viewer-dependent `RowPred` MUST fail compile!
    let neg_a = fs::join(base[..], "neg_shared.goose");
    let _ = write_file(neg_a[..],
        "import std, app, comptime, gfork_records;\n#record\n#policy(read = \"owner\", write = \"owner\", shared_view = true)\nstruct BadShared { #pk id: i64, owner_id: i64 }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n");
    let av_a: (const u8[:])[3] = [gbin_s, "check", neg_a[..]];
    let ra = proc::run(av_a[..], "", "");
    test::check(s, "neg_shared_fails", ra.code != 0);
    test::check(s, "neg_shared_diag", test::contains(ra.err[..], "shared_view = true forbidden") || test::contains(ra.out[..], "shared_view = true forbidden"), ra.err[..]);

    // Neg B: unknown `#policy` rule MUST fail closed!
    let neg_b = fs::join(base[..], "neg_unknown.goose");
    let _ = write_file(neg_b[..],
        "import std, app, comptime, gfork_records;\n#record\n#policy(read = \"mystery_expr\", write = \"owner\")\nstruct BadRule { #pk id: i64 }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n");
    let av_b: (const u8[:])[3] = [gbin_s, "check", neg_b[..]];
    let rb = proc::run(av_b[..], "", "");
    test::check(s, "neg_unknown_fails", rb.code != 0);
    test::check(s, "neg_unknown_diag", test::contains(rb.err[..], "fail-closed") || test::contains(rb.out[..], "fail-closed"), rb.err[..]);

    // Neg C: `#record` missing `#pk` MUST fail!
    let neg_c = fs::join(base[..], "neg_nopk.goose");
    let _ = write_file(neg_c[..],
        "import std, app, comptime, gfork_records;\n#record\nstruct NoPk { x: i64 }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n");
    let av_c: (const u8[:])[3] = [gbin_s, "check", neg_c[..]];
    let rc = proc::run(av_c[..], "", "");
    test::check(s, "neg_nopk_fails", rc.code != 0);
    test::check(s, "neg_nopk_diag", test::contains(rc.err[..], "requires a `#pk` field") || test::contains(rc.out[..], "requires a `#pk` field"), rc.err[..]);

    // Neg D: `#policy` key typo (`reads = "owner"`) MUST fail closed!
    let neg_d = fs::join(base[..], "neg_typo.goose");
    let _ = write_file(neg_d[..],
        "import std, app, comptime, gfork_records;\n#record\n#policy(reads = \"owner\", write = \"owner\", shared_view = true)\nstruct TypoPol { #pk id: i64 }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n");
    let av_d: (const u8[:])[3] = [gbin_s, "check", neg_d[..]];
    let rd = proc::run(av_d[..], "", "");
    test::check(s, "neg_typo_fails", rd.code != 0);
    test::check(s, "neg_typo_diag", test::contains(rd.err[..], "unknown #policy key") || test::contains(rd.out[..], "unknown #policy key"), rd.err[..]);

    // Neg E: `#migrate(..., ver = "2; fn pwned() {}")` injection MUST fail closed!
    let neg_e = fs::join(base[..], "neg_mig_inj.goose");
    let _ = write_file(neg_e[..],
        "import std, app, comptime, gfork_records;\nstruct A { x: i64 = 0 }\nstruct B { x: i64 = 0 }\n#migrate(from = A, to = B, ver = \"2; fn pwned() {}\")\npure fn bad_m(a: A) -> B { return B { x: a.x }; }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n");
    let av_e: (const u8[:])[3] = [gbin_s, "check", neg_e[..]];
    let re = proc::run(av_e[..], "", "");
    test::check(s, "neg_mig_inj_fails", re.code != 0);
    test::check(s, "neg_mig_inj_diag", test::contains(re.err[..], "must be an integer >= 2") || test::contains(re.out[..], "must be an integer >= 2"), re.err[..]);

    // Neg F: duplicate `#policy` key (`read = "public", read = "owner"`) MUST fail closed!
    let neg_f = fs::join(base[..], "neg_dup_key.goose");
    let _ = write_file(neg_f[..],
        "import std, app, comptime, gfork_records;\n#record\n#policy(read = \"public\", read = \"owner\", shared_view = true)\nstruct DupPol { #pk id: i64 }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() {}\n");
    let av_f: (const u8[:])[3] = [gbin_s, "check", neg_f[..]];
    let rf = proc::run(av_f[..], "", "");
    test::check(s, "neg_dup_key_fails", rf.code != 0);
    test::check(s, "neg_dup_key_diag", test::contains(rf.err[..], "unknown #policy key") || test::contains(rf.out[..], "unknown #policy key"), rf.err[..]);

    // REAL Z3 `--contracts=prove --verdict --format=json` proof of generated `#policy` & `#migrate`!
    let pos_z3 = fs::join(base[..], "pos_z3.goose");
    let _ = write_file(pos_z3[..],
        "import std, app, comptime, gfork_records;\n#record\n#policy(read = \"public\", write = \"owner\", shared_view = true)\nstruct ZArt { #pk id: i64, author_id: i64 }\n#record\n#policy(read = \"owner\", write = \"owner\", shared_view = false)\nstruct ZBid { #pk id: i64, owner_id: i64 }\nstruct V1 { id: i64 = 0, bal: i64 = 0 }\nstruct V2 { id: i64 = 0, cents: i64 = 0 }\npure fn v1_inv(o: V1) -> bool = o.bal >= 0 && o.bal <= 1000000;\npure fn v2_inv(n: V2) -> bool = n.cents >= 0;\n#migrate(from = V1, to = V2, ver = 2)\npure fn mig(o: V1) -> V2 requires v1_inv(o) ensures v2_inv(result) && result.cents == o.bal * 100 { return V2 { id: o.id, cents: o.bal * 100 }; }\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\nfn main() { let _ = mig(V1 { id: 1, bal: 5 }); let _ = __z3_policy_ZArt_write_noninterference(1, 2, false); let _ = __z3_policy_ZBid_read_noninterference(1, 2, false); }\n");
    let av_z: (const u8[:])[6] = [gbin_s, "check", "--contracts=prove", "--verdict", "--format=json", pos_z3[..]];
    let rz = proc::run(av_z[..], "", "");
    let rz_all = str(rz.out[..], rz.err[..]);
    test::eq_i64(s, "z3_verdict_exit0", rz.code, 0);
    test::check(s, "z3_verdict_pass", test::contains(rz_all[..], "\"verdict\":\"PASS\""), rz_all[..]);
    test::check(s, "z3_proved_4_zero_unknown", test::contains(rz_all[..], "\"proved\":4,\"total\":4,\"vacuous\":0,\"kept\":0,\"unknown\":0"), rz_all[..]);

    // Also run Z3 `--contracts=prove --verdict --format=json` on `bench/fourneau/conduit_gfork.goose`!
    let cg_src, ok_cg = read_file("bench/fourneau/conduit_gfork.goose");
    test::check(s, "read_conduit_gfork", ok_cg);
    let cg_copy = fs::join(base[..], "conduit_gfork.goose");
    let _ = write_file(cg_copy[..], cg_src[..]);
    let pos_cz = fs::join(base[..], "pos_conduit_z3.goose");
    let _ = write_file(pos_cz[..],
        "import std, conduit_gfork;\nfn main() { let ok = conduit_gfork::z3_conduit_owner_noninterference(1, 2, false); assert(!ok); let ok2 = conduit_gfork::z3_conduit_owner_noninterference(0, 0, false); assert(!ok2); }\n");
    let av_cz: (const u8[:])[6] = [gbin_s, "check", "--contracts=prove", "--verdict", "--format=json", pos_cz[..]];
    let rc_z3 = proc::run(av_cz[..], "", "");
    let rcz_all = str(rc_z3.out[..], rc_z3.err[..]);
    test::eq_i64(s, "z3_conduit_gfork_exit0", rc_z3.code, 0);
    test::check(s, "z3_conduit_verdict_pass", test::contains(rcz_all[..], "\"verdict\":\"PASS\""), rcz_all[..]);
    test::check(s, "z3_conduit_proved_zero_unknown", test::contains(rcz_all[..], "\"vacuous\":0,\"kept\":0,\"unknown\":0"), rcz_all[..]);
}

fn test_5_migrate_version_fence_vopr(s: test::Suite&) {
    var core = gfork_core::GforkCore { .. };
    var dev = storage_sim::SimBlockDev { .. };
    var env = sim::Sim { .. };
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes: 32768, // Small 32 KiB WAL zone so 12+ writes force REAL `freeze_warm` + `flush_cold` + `rotate_wal`!
        disk_cap_bytes: 524288,
        n_workers:      1,
        schema_ver:     1, ..
    };
    let ok_open = gfork_core::open_sim(core, dev, env, cfg, storage_sim::FaultConfig { .. });
    test::check(s, "core_open_sim", ok_open);
    test::eq_i64(s, "init_schema_ver", core.cfg.schema_ver, 1);

    // 1. Apply Z3-verified row migration transform
    let v1 = UserV1 { id: 7, balance: 250 };
    let v2 = migrate_user_v1_v2(v1);
    test::eq_i64(s, "mig_cents", v2.balance_cents, 25000);

    // 2. Write 16 small records (forcing WAL rotation!) + 1 atomic 5000 B chunked blob!
    var rot_ok = true;
    var last_lsn: u64 = 0;
    for k in 1..17 {
        let lsn, ok = gfork_records::wal_put_record(core, dev, env, 1, k, str("v2-rec-", k)[..], (100 + k) as! u64);
        if !ok || lsn <= last_lsn { rot_ok = false; }
        last_lsn = lsn;
    }
    test::check(s, "wal_put_16_with_rotation", rot_ok);
    test::check(s, "cold_segs_flushed", core.cold_segs.len > 0);

    var big_blob: u8[>..] = [];
    big_blob.resize(5000, 'X');
    big_blob[0] = 'A';
    big_blob[4999] = 'Z';
    let lsn_big, ok_big = gfork_records::wal_put_record(core, dev, env, 1, 99, big_blob[..], 200);
    test::check(s, "wal_put_chunked_atomic", ok_big && lsn_big > last_lsn);

    // 3. Apply generated `version_fence` (v1 -> v2) and verify downgrade (v2 -> v1) is REJECTED!
    let ok_f = migrate_user_v1_v2_apply_fence(core, dev, env);
    test::check(s, "fence_v2_ok", ok_f);
    test::eq_i64(s, "schema_ver_is_2", core.cfg.schema_ver, 2);
    test::check(s, "fence_flushed_all", core.bounds.flushed == core.bounds.tail);
    test::check(s, "downgrade_rejected", !gfork_records::apply_version_fence(core, dev, env, 1));
    test::check(s, "same_ver_rejected", !gfork_records::apply_version_fence(core, dev, env, 2));

    // 4. Verify `apply_version_fence` rolls back `core.cfg.schema_ver` cleanly on I/O failure!
    dev.open = false;
    let ok_fail = gfork_records::apply_version_fence(core, dev, env, 3);
    dev.open = true;
    test::check(s, "fence_io_err_rejected", !ok_fail);
    test::eq_i64(s, "fence_io_err_rolled_back", core.cfg.schema_ver, 2);

    // 5. Crash & recover on a fresh `GforkCore` instance -> `schema_ver == 2` AND both small + chunked records survive!
    storage_sim::sim_dev_crash(dev, env);
    var core2 = gfork_core::GforkCore { .. };
    let ok_rec = gfork_core::recover(core2, dev, env);
    test::check(s, "recover_ok", ok_rec);
    test::eq_i64(s, "recovered_schema_ver_2", core2.cfg.schema_ver, 2);

    var got_sm: u8[>..] = [];
    let f_sm, ok_sm = gfork_records::wal_get_record(core2, dev, env, 1, 7, got_sm);
    test::check(s, "recovered_small_rec", ok_sm && f_sm && got_sm[..] == "v2-rec-7");
    var got_big: u8[>..] = [];
    let f_big, ok_rb = gfork_records::wal_get_record(core2, dev, env, 1, 99, got_big);
    test::check(s, "recovered_chunked_5000b", ok_rb && f_big && got_big[..] == big_blob[..]);

    // 6. Torn-overwrite crash-atomicity drill: overwrite pk=99 with a DIFFERENT 5000 B blob (`V2`),
    //    corrupt the manifest WAL page before crash so only V2's chunk 0 survives on disk -> recovery MUST
    //    return intact V1 (`big_blob`) with ZERO spliced bytes from V2!
    var v2_blob: u8[>..] = [];
    v2_blob.resize(5000, 'Q');
    v2_blob[0] = 'B';
    v2_blob[4999] = 'Y';
    let tail_before_v2 = core2.wal_tail_off as i64;
    let lsn_before_v2 = core2.bounds.tail;
    let _, ok_v2 = gfork_records::wal_put_record(core2, dev, env, 1, 99, v2_blob[..], 201);
    test::check(s, "wal_put_v2_chunked", ok_v2);
    // Simulate torn crash where the last WAL page (manifest page of V2) lost power while chunk 0 persisted!
    let manifest_page_off = gfork_core::WAL_START_OFF + (core2.wal_tail_off as i64) - gfork_core::PAGE_SIZE;
    test::check(s, "torn_v2_spanned_pages", manifest_page_off > gfork_core::WAL_START_OFF + tail_before_v2);
    dev.durable[manifest_page_off] ^= 0xFF;
    storage_sim::sim_dev_crash(dev, env);
    var core3 = gfork_core::GforkCore { .. };
    let ok_rec3 = gfork_core::recover(core3, dev, env);
    test::check(s, "recover_torn_v2_ok", ok_rec3);
    test::check(s, "torn_v2_chunk0_persisted", core3.bounds.tail > lsn_before_v2);
    var got_torn: u8[>..] = [];
    let f_torn, ok_torn = gfork_records::wal_get_record(core3, dev, env, 1, 99, got_torn);
    test::check(s, "torn_overwrite_preserves_v1_intact", ok_torn && f_torn && got_torn[..] == big_blob[..]);
}

fn test_6_conduit_shadow_and_gfork_live_http(s: test::Suite&) {
    let gbin = find_goose_bin();
    let gbin_s: const u8[:] = gbin[..];
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    test::check(s, "td6_ok", ok_td);
    let base = fs::join(td[..], str("gfork_conduit_t6_", pid())[..]);
    let _ = fs::make_dirs(base[..]);
    defer { let _ = fs::remove_tree(base[..]); };

    let srv_bin = fs::join(base[..], if TARGET_OS == "windows" { "conduit_srv.exe" } else { "conduit_srv" });
    let av_bld: (const u8[:])[6] = [gbin_s, "build", "--fast", "bench/fourneau/server.goose", "-o", srv_bin[..]];
    let rb = proc::run(av_bld[..], "", "");
    test::eq_i64(s, "build_conduit_srv", rb.code, 0);
    if rb.code != 0 {
        print("build stderr: ", rb.err[..]);
        return;
    }

    // Invalid `--db-engine=bogus` MUST exit 2 (fail-closed CLI validation)!
    let av_bad: (const u8[:])[2] = [srv_bin[..], "--db-engine=bogus"];
    let rbad = proc::run(av_bad[..], "", "");
    test::eq_i64(s, "invalid_db_engine_exit2", rbad.code, 2);

    let db_path = fs::join(base[..], "conduit.sqlite");
    let port_shadow: i64 = 18900 + ((pid() % 250) * 2);
    let port_gfork:  i64 = port_shadow + 1;
    let psh_s = str(port_shadow);
    let pgf_s = str(port_gfork);

    // --- Phase A: `--db-engine=shadow` asserts 100% byte-for-byte JSON + HTML + status parity vs SQLite! ---
    let argv_sh: (const u8[:])[10] = [srv_bin[..], "--port", psh_s[..], "--workers", "1",
                                      "--db", db_path[..], "--db-engine", "shadow", "--allow-quit"];
    let h_sh, ok_sh = proc::spawn(argv_sh[..]);
    test::check(s, "spawn_shadow", ok_sh);
    var list_body_shadow: u8[>..] = [];
    var sh_quit_ok = false;
    if ok_sh {
        let rdy = wait_ready(port_shadow);
        test::check(s, "shadow_ready", rdy);
        if rdy {
            let r1 = http_req(port_shadow, "GET /api/articles HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_list_200", parse_status(r1[..]), 200);
            let b1 = response_body(r1[..]);
            test::eq_i64(s, "sh_list_6686b", b1.len, 6686);
            list_body_shadow.append(b1);

            let r2 = http_req(port_shadow, "GET /api/articles?limit=5&offset=2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_list_page_200", parse_status(r2[..]), 200);
            // Overflow guard: `offset=i64::MAX` returns 200 with empty articles list (no signed overflow!)
            let rov = http_req(port_shadow, "GET /api/articles?limit=20&offset=9223372036854775807 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_list_ovf_200", parse_status(rov[..]), 200);

            let r3 = http_req(port_shadow, "GET /api/articles/article-1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_get_anon_200", parse_status(r3[..]), 200);
            let r3a = http_req(port_shadow, "GET /api/articles/article-1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_get_auth_200", parse_status(r3a[..]), 200);
            let r404 = http_req(port_shadow, "GET /api/articles/does-not-exist HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_get_404", parse_status(r404[..]), 404);

            let f401 = http_req(port_shadow, "POST /api/articles/article-1/favorite HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_fav_401", parse_status(f401[..]), 401);
            let f404 = http_req(port_shadow, "POST /api/articles/no-such/favorite HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_fav_404", parse_status(f404[..]), 404);
            let f200 = http_req(port_shadow, "POST /api/articles/article-1/favorite HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_fav_200", parse_status(f200[..]), 200);
            test::check(s, "sh_fav_true", test::contains(response_body(f200[..]), "\"favorited\":true,\"favoritesCount\":1"));
            let f200_2 = http_req(port_shadow, "POST /api/articles/article-1/favorite HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_fav_idem_200", parse_status(f200_2[..]), 200);

            let c401 = http_req(port_shadow, "POST /api/articles/article-1/comments HTTP/1.1\r\nHost: localhost\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"comment\":{\"body\":\"hello!\"}}");
            test::eq_i64(s, "sh_cmt_401", parse_status(c401[..]), 401);
            let c422 = http_req(port_shadow, "POST /api/articles/article-1/comments HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"comment\":{\"body\":\"\"}}");
            test::eq_i64(s, "sh_cmt_422", parse_status(c422[..]), 422);
            let c404 = http_req(port_shadow, "POST /api/articles/missing/comments HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"comment\":{\"body\":\"hello!\"}}");
            test::eq_i64(s, "sh_cmt_404", parse_status(c404[..]), 404);
            let c200 = http_req(port_shadow, "POST /api/articles/article-1/comments HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"comment\":{\"body\":\"hello!\"}}");
            test::eq_i64(s, "sh_cmt_200", parse_status(c200[..]), 200);
            test::check(s, "sh_cmt_body", test::contains(response_body(c200[..]), "\"body\":\"hello!\""));

            // Shadow parity on POST /api/articles (twice!) + GET /articles SSR HTML!
            let cr1 = http_req(port_shadow, "POST /api/articles HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_create1_201", parse_status(cr1[..]), 201);
            test::eq_str(s, "sh_create1_body", response_body(cr1[..]), "{\"ok\":true,\"id\":21}");
            let cr2 = http_req(port_shadow, "POST /api/articles HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_create2_201", parse_status(cr2[..]), 201);
            test::eq_str(s, "sh_create2_body", response_body(cr2[..]), "{\"ok\":true,\"id\":22}");
            let ssr_sh = http_req(port_shadow, "GET /articles HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_ssr_200", parse_status(ssr_sh[..]), 200);
            test::check(s, "sh_ssr_has_new", test::contains(response_body(ssr_sh[..]), "data-id=\"22\""));

            let r_af = http_req(port_shadow, "GET /api/articles HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "sh_list_after_fav_200", parse_status(r_af[..]), 200);
            let q = http_req(port_shadow, "GET /quit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            sh_quit_ok = parse_status(q[..]) == 200;
        }
    }
    if sh_quit_ok { let _ = proc::wait(h_sh); } else { let _ = proc::kill(h_sh); }

    // --- Phase B: `--db-engine=gfork` Zero-SQL mode importing seeded SQLite DB! ---
    let db_fresh = fs::join(base[..], "conduit_gfork.sqlite");
    let argv_gf: (const u8[:])[10] = [srv_bin[..], "--port", pgf_s[..], "--workers", "1",
                                      "--db", db_fresh[..], "--db-engine", "gfork", "--allow-quit"];
    let h_gf, ok_gf = proc::spawn(argv_gf[..]);
    test::check(s, "spawn_gfork", ok_gf);
    var gf_quit_ok = false;
    if ok_gf {
        let rdy = wait_ready(port_gfork);
        test::check(s, "gfork_ready", rdy);
        if rdy {
            let g1 = http_req(port_gfork, "GET /api/articles HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "gf_list_200", parse_status(g1[..]), 200);
            test::eq_str(s, "gf_list_exact_match", response_body(g1[..]), list_body_shadow[..]);

            let g2 = http_req(port_gfork, "POST /api/articles/article-2/favorite HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "gf_fav_200", parse_status(g2[..]), 200);
            test::check(s, "gf_fav_count1", test::contains(response_body(g2[..]), "\"favorited\":true,\"favoritesCount\":1"));

            let g3 = http_req(port_gfork, "POST /api/articles/article-2/comments HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token demo-token\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"comment\":{\"body\":\"zero-sql\"}}");
            test::eq_i64(s, "gf_cmt_200", parse_status(g3[..]), 200);
            test::check(s, "gf_cmt_body", test::contains(response_body(g3[..]), "\"body\":\"zero-sql\""));

            let g4a = http_req(port_gfork, "POST /api/articles HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "gf_create1_201", parse_status(g4a[..]), 201);
            test::eq_str(s, "gf_create1_body", response_body(g4a[..]), "{\"ok\":true,\"id\":21}");
            let g4b = http_req(port_gfork, "POST /api/articles HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "gf_create2_201", parse_status(g4b[..]), 201);
            test::eq_str(s, "gf_create2_body", response_body(g4b[..]), "{\"ok\":true,\"id\":22}");

            let g5 = http_req(port_gfork, "GET /articles HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            test::eq_i64(s, "gf_ssr_200", parse_status(g5[..]), 200);
            test::check(s, "gf_ssr_html", test::contains(response_body(g5[..]), "data-id=\"22\""));

            let q = http_req(port_gfork, "GET /quit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            gf_quit_ok = parse_status(q[..]) == 200;
        }
    }
    if gf_quit_ok { let _ = proc::wait(h_gf); } else { let _ = proc::kill(h_gf); }
}

fn main() {
    var s = test::begin();
    test_1_stage15_records_and_hot_cold_soa(s);
    test_2_adt_column_storage(s);
    test_3_swisstable_and_junction_bitmap(s);
    test_4_policy_negative_and_z3_verdict(s);
    test_5_migrate_version_fence_vopr(s);
    test_6_conduit_shadow_and_gfork_live_http(s);
    let rc = test::finish(s, "phase34c_track2");
    if rc != 0 { exit(1); }
}
