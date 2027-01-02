// Stage 53B (`53B-FOURNEAU-GFORK-CABI`):
//   1. `--static-lib` `gs_grow_or_overflow` extern linkage + real C host link & run (`libgfork.a` + `libconduit_gfork.a`)
//   2. Zero-copy `direct_into(out: u8[:]) -> i64` C-ABI (`gfork_kv_get_into`, `gfork_conduit_*_into`)
//   3. `#record` `<Rec>_apply_wal` + `"GWAL"` `SharedPage<u8>` CQRS replica + `<Rec>_update` zero-churn + `arena_compact_handles`
//   4. `conduit_gfork` bounded Cold comment eviction (<= 4096 warm rows, <= 4 MiB Cold arena)
//   5. `conduit_dx.goose` (<= 500 LOC, `--unslop --fail-on-proven`, `--selftest`)
import std, os, fs, proc, binary, sim, storage_sim, gfork_core, gfork_records, app, test;
#insert #run app::wire([gfork_records::p()], BUILD_MODE, "fused");

#record
struct ItemRec {
    #pk id:      i64,
    #unique sku: u8[],
    #index grp:  u8[],
    qty:         i64,
    #cold desc:  u8[],
}

fn count_file_lines(path: const u8[:]) -> i64 {
    let raw, ok = read_file(path);
    if !ok { return -1; }
    var n: i64 = 0;
    for b in raw { if b == '\n' { n += 1; } }
    if raw.len > 0 && raw[raw.len - 1] != '\n' { n += 1; }
    return n;
}

// ---- Test 1: `<Rec>_update` Zero-Churn + `#index` + `arena_compact_handles` ----
fn test_records_update_and_compact(t: test::Suite&) {
    var tbl = ItemRecTable { .. };
    let r0 = ItemRec_insert(tbl, 1, "SKU-A", "2026-01", 10, "Large cold description payload for item A");
    let r1 = ItemRec_insert(tbl, 2, "SKU-B", "2026-02", 20, "Large cold description payload for item B");
    assert(r0 == 0 && r1 == 1);

    let hot_before = tbl.hot_arena.buf.len;
    let cold_before = tbl.cold_arena.buf.len;
    // Scalar-only update (`qty: 10 -> 99`) MUST do 0 hot_arena and 0 cold_arena appends!
    let u0 = ItemRec_update(tbl, 1, "SKU-A", "2026-01", 99, "Large cold description payload for item A");
    let zero_churn = u0 == 0 && tbl.hot[0].qty == 99 &&
                     tbl.hot_arena.buf.len == hot_before &&
                     tbl.cold_arena.buf.len == cold_before &&
                     ItemRec_by_sku(tbl, "SKU-A") == 0;

    // Duplicate `#unique` SKU update MUST fail closed without mutating row 0!
    let u_dup = ItemRec_update(tbl, 1, "SKU-B", "2026-09", 55, "ignored");
    let dup_rej = u_dup < 0 && tbl.hot[0].qty == 99 && ItemRec_view_grp(tbl, 0) == "2026-01" &&
                  ItemRec_by_sku(tbl, "SKU-A") == 0 && ItemRec_by_sku(tbl, "SKU-B") == 1;

    // Changing SKU, `#index` grp ("2026-01" -> "2026-09", moving row 0 ahead of row 1 in DESC order), & cold description!
    let u1 = ItemRec_update(tbl, 1, "SKU-A2", "2026-09", 100, "Updated cold body");
    let upd_ok = u1 == 0 && ItemRec_by_sku(tbl, "SKU-A") < 0 && ItemRec_by_sku(tbl, "SKU-A2") == 0 &&
                 tbl.ord_desc.asc.len == 2 && tbl.ord_desc.asc[0].row_idx == 1 && tbl.ord_desc.asc[1].row_idx == 0 &&
                 ItemRec_view_desc(tbl, 0) == "Updated cold body";
    var ch: gfork_records::StrHandle[>..] = [tbl.cold[0].desc_h, tbl.cold[1].desc_h];
    let reclaimed = gfork_records::arena_compact_handles(tbl.cold_arena, ch[..]);
    tbl.cold[0].desc_h = ch[0];
    tbl.cold[1].desc_h = ch[1];
    let comp_ok = reclaimed > 0 &&
                  ItemRec_view_desc(tbl, 0) == "Updated cold body" &&
                  ItemRec_view_desc(tbl, 1) == "Large cold description payload for item B";
    test::check(t, "records_update_zero_churn_and_compact", zero_churn && dup_rej && upd_ok && comp_ok, "");
}

// ---- Test 2: `<Rec>_apply_wal` + `"GWAL"` `SharedPage<u8>` CQRS Fanout Replica ----
fn test_gwal_shared_page_cqrs_replica(t: test::Suite&) {
    var primary = ItemRecTable { .. };
    var replica = ItemRecTable { .. };
    assert(ItemRec_insert(primary, 10, "WIDGET-10", "2026-01", 5, "first desc") == 0);
    assert(ItemRec_insert(primary, 20, "WIDGET-20", "2026-02", 8, "second desc") == 1);

    var s = sim::Sim {};
    sim::init_seed(s, 77, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4096);
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 65536, .. }));
    core.wal_sub_tids.push(-1); // Deliver frozen `"GWAL"` `SharedPage<u8>` to main thread mailbox!

    var k10: u8[8] = [0; 8]; binary::put_u64le(k10[..], 0, 10);
    var k20: u8[8] = [0; 8]; binary::put_u64le(k20[..], 0, 20);
    var v10: u8[>..] = []; assert(ItemRec_encode_wal(primary, 0, v10));
    var v20: u8[>..] = []; assert(ItemRec_encode_wal(primary, 1, v20));
    assert(gfork_core::enqueue_put(core, 0, 1, k10[..], v10[..], 0));
    assert(gfork_core::enqueue_put(core, 0, 1, k20[..], v20[..], 0));
    let cr1 = gfork_core::commit_batch(core, dev, s);
    assert(cr1.ok);
    gfork_core::flush_wal_subscribers(core);

    let pg1, ok_pg1 = shared_mpoll<u8>();
    assert(ok_pg1);
    var raw1: u8[>..] = [];
    raw1.resize(shared_bytes(pg1), 0);
    assert(shared_read_bytes(pg1, 0, raw1[..]));
    shared_release(pg1);

    var gcur = gfork_records::GwalCursor {};
    let ok_a1, n1 = gfork_records::wal_apply_gwal_bytes(raw1[..], gcur) { op, tid, _lsn, k, v =>
        let _ = _lsn;
        if tid == 1 { ItemRec_apply_wal(replica, op, k, v) } else { false }
    };
    let ins_ok = ok_a1 && n1 == 2 && gcur.applied_lsn == 2 &&
                 ItemRec_by_pk(replica, 10) == 0 && ItemRec_by_sku(replica, "WIDGET-20") == 1 &&
                 ItemRec_view_desc(replica, 1) == "second desc";

    // Now test update + delete through `"GWAL"` `SharedPage<u8>`!
    assert(ItemRec_update(primary, 10, "WIDGET-10", "2026-01", 42, "first desc") == 0);
    v10.clear(); assert(ItemRec_encode_wal(primary, 0, v10));
    assert(gfork_core::enqueue_put(core, 0, 1, k10[..], v10[..], 0));
    assert(gfork_core::enqueue_del(core, 0, 1, k20[..], 0));
    let cr2 = gfork_core::commit_batch(core, dev, s);
    assert(cr2.ok);
    gfork_core::flush_wal_subscribers(core);

    let pg2, ok_pg2 = shared_mpoll<u8>();
    assert(ok_pg2);
    var raw2: u8[>..] = [];
    raw2.resize(shared_bytes(pg2), 0);
    assert(shared_read_bytes(pg2, 0, raw2[..]));
    shared_release(pg2);

    let ok_a2, n2 = gfork_records::wal_apply_gwal_bytes(raw2[..], gcur) { op, tid, _lsn, k, v =>
        let _ = _lsn;
        if tid == 1 { ItemRec_apply_wal(replica, op, k, v) } else { false }
    };
    // Duplicate replay of `raw2` MUST be idempotent (`n_dup == 0`)!
    let ok_dup, n_dup = gfork_records::wal_apply_gwal_bytes(raw2[..], gcur) { op, tid, _lsn, k, v =>
        let _ = _lsn;
        if tid == 1 { ItemRec_apply_wal(replica, op, k, v) } else { false }
    };
    let upd_del_ok = ok_a2 && n2 == 2 && ok_dup && n_dup == 0 &&
                     replica.hot[ItemRec_by_pk(replica, 10)].qty == 42 &&
                     ItemRec_by_pk(replica, 20) < 0 && ItemRec_by_sku(replica, "WIDGET-20") < 0;
    test::check(t, "gwal_shared_page_record_apply_wal_cqrs", ins_ok && upd_del_ok, "");
}

// ---- Test 3: `conduit_gfork` Bounded Cold Comment Eviction (1 KiB & 4 KiB bursts — 0 O(N^2) thrash!) + `reset()` ----
fn test_conduit_bounded_cold_eviction(t: test::Suite&, gbin: const u8[:], tmp: const u8[:]) {
    let cg_src, ok_cg = read_file("bench/fourneau/conduit_gfork.goose");
    assert(ok_cg);
    let cg_copy = str(tmp, "/conduit_gfork.goose");
    let drv_p = str(tmp, "/evict_drv.goose");
    assert(write_file(cg_copy[..], cg_src[..]));
    var drv: u8[>..] = [];
    drv.append("import std, os, gfork_records, conduit_gfork;\n");
    drv.append("fn seed1() {\n");
    drv.append("  conduit_gfork::reset();\n");
    drv.append("  let uh = gfork_records::arena_put(conduit_gfork::G_HOT_ARENA, \"jake\");\n");
    drv.append("  let bh = gfork_records::arena_put(conduit_gfork::G_HOT_ARENA, \"bio\");\n");
    drv.append("  let th = gfork_records::arena_put(conduit_gfork::G_HOT_ARENA, \"demo-token\");\n");
    drv.append("  conduit_gfork::G_USERS.push(conduit_gfork::UserHotRow { id: 1, username_h: uh, bio_h: bh, image_h: gfork_records::arena_null(), token_h: th });\n");
    drv.append("  gfork_records::i64_idx_put(conduit_gfork::G_USER_BY_ID, 1, 0);\n");
    drv.append("  gfork_records::str_idx_put(conduit_gfork::G_USER_BY_TOK, conduit_gfork::G_HOT_ARENA, th, 0);\n");
    drv.append("  conduit_gfork::G_LOADED = true;\n");
    drv.append("  var out: u8[>..] = [];\n");
    drv.append("  assert(conduit_gfork::exec_create_article(\"article-1\", \"Title\", \"Desc\", \"Initial article body\", 1, out) == 201);\n");
    drv.append("}\n");
    drv.append("fn main() {\n");
    drv.append("  seed1();\n");
    drv.append("  var out: u8[>..] = [];\n");
    drv.append("  var body4k: u8[>..] = [];\n");
    drv.append("  for _ in 0..4096 { body4k.push('B'); }\n");
    drv.append("  for _ in 0..2500 { out.clear(); assert(conduit_gfork::exec_comment(\"article-1\", \"demo-token\", body4k[..], \"2026-01-01T00:00:00.000Z\", out) == 200); }\n");
    drv.append("  assert(gfork_records::arena_view(conduit_gfork::G_COLD_ARENA, conduit_gfork::G_ARTICLES[0].body_h) == \"Initial article body\");\n");
    drv.append("  assert(conduit_gfork::G_COMMENTS.len <= conduit_gfork::MAX_WARM_COMMENTS);\n");
    drv.append("  assert(conduit_gfork::G_COLD_ARENA.buf.len <= conduit_gfork::MAX_COLD_ARENA_BYTES);\n");
    drv.append("  // Verify WAL rotation (64 KiB zone -> freeze_warm + flush_cold + rotate_wal) preserves pre-rotation data on recovery!\n");
    drv.append("  conduit_gfork::init_wal_queue();\n");
    drv.append("  let av = args();\n");
    drv.append("  seed1();\n");
    drv.append("  assert(conduit_gfork::open_wal(av[1], 65536));\n");
    drv.append("  out.clear(); assert(conduit_gfork::exec_favorite(\"article-1\", \"demo-token\", out, true) == 200);\n");
    drv.append("  var body1k: u8[>..] = []; for _ in 0..1024 { body1k.push('R'); }\n");
    drv.append("  for _ in 0..80 { out.clear(); assert(conduit_gfork::exec_comment(\"article-1\", \"demo-token\", body1k[..], \"2026-01-01T00:00:00.000Z\", out, true) == 200); }\n");
    drv.append("  conduit_gfork::close_wal();\n");
    drv.append("  seed1();\n");
    drv.append("  assert(conduit_gfork::open_wal(av[1], 65536));\n");
    drv.append("  out.clear(); assert(conduit_gfork::render_get(\"article-1\", \"demo-token\", out) == 200);\n");
    drv.append("  assert(find(out[..], \"\\\"favoritesCount\\\":1\") >= 0);\n");
    drv.append("  conduit_gfork::close_wal();\n");
    drv.append("  print(\"EVICT_OK\");\n");
    drv.append("}\n");
    assert(write_file(drv_p[..], drv[..]));
    let rot_wal = str(tmp, "/rot_wal/rot.gwal");
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc = proc::run_args([gbin, "run", "--no-z3", drv_p[..], "--", rot_wal[..]], bo, be, "", "", 60000);
    if rc != 0 { print("evict_drv failed: ", bo[..], be[..], "\n"); }
    test::check(t, "conduit_gfork_bounded_cold_eviction", rc == 0 && find(bo[..], "EVICT_OK") >= 0, "");
}

// ---- Test 4: `--static-lib` `gs_grow_or_overflow` Linkage + Zero-Copy `direct_into` C-ABI ----
fn test_static_lib_linkage_and_direct_into(t: test::Suite&, gbin: const u8[:], tmp: const u8[:]) {
    let lib_kv = str(tmp, "/libgfork_kv_test.a");
    let hdr_kv = str(tmp, "/gfork_kv_test.h");
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc_kv = proc::run_args([gbin, "build", "-O1", "--no-z3", "--static-lib", "--header", hdr_kv[..],
                                "packages/gfork_bridge/gfork_bridge.goose", "-o", lib_kv[..]],
                               bo, be, "", "", 120000);
    if rc_kv != 0 { print("libgfork build failed: ", bo[..], be[..], "\n"); }
    assert(rc_kv == 0);

    // Also build `bench/fourneau/conduit_bridge.goose` as `--static-lib` (the exact Zig/Roc bridge that failed before!)
    let lib_cb = str(tmp, "/libconduit_gfork_test.a");
    let hdr_cb = str(tmp, "/conduit_gfork_test.h");
    bo.clear(); be.clear();
    let rc_cb = proc::run_args([gbin, "build", "-O1", "--no-z3", "--static-lib", "--header", hdr_cb[..],
                                "bench/fourneau/conduit_bridge.goose", "-o", lib_cb[..]],
                               bo, be, "", "", 120000);
    if rc_cb != 0 { print("libconduit_gfork build failed: ", bo[..], be[..], "\n"); }
    assert(rc_cb == 0);

    // Link & execute a real C host against `libgfork_kv_test.a` testing `gs_grow_or_overflow` linkage + `gfork_kv_get_into`!
    let host_c = str(tmp, "/cabi_host.c");
    let host_bin = str(tmp, "/cabi_host", if TARGET_OS == "windows" { ".exe" } else { "" });
    let wal_f = str(tmp, "/shared_kv.gwal");
    var csrc: u8[>..] = [];
    csrc.append("#include <stdio.h>\n#include <string.h>\n#include \"gfork_kv_test.h\"\n");
    csrc.append("static sl_u8 sl(const char *s) { sl_u8 r = {(uint8_t *)s, (int64_t)strlen(s)}; return r; }\n");
    csrc.append("int main(int argc, char **argv) {\n");
    csrc.append("  goose_init(argc, argv);\n");
    csrc.append("  int64_t h = gfork_kv_shared_open_file(sl(argv[1]), 2);\n");
    csrc.append("  if (h < 65536) { fprintf(stderr, \"bad handle %lld\\n\", (long long)h); return 2; }\n");
    csrc.append("  uint64_t lsn = gfork_kv_put(h, sl(\"k1\"), sl(\"zero-copy-direct-into-ok\"));\n");
    csrc.append("  if (lsn == 0) return 3;\n");
    csrc.append("  uint8_t buf[64]; sl_u8 out = {buf, 64};\n");
    csrc.append("  int64_t n = gfork_kv_get_into(h, sl(\"k1\"), out);\n");
    csrc.append("  if (n != 24 || memcmp(buf, \"zero-copy-direct-into-ok\", 24) != 0) return 4;\n");
    csrc.append("  if (gfork_kv_get_into(h, sl(\"missing\"), out) != -1) return 5;\n");
    csrc.append("  sl_u8 tiny = {buf, 4};\n");
    csrc.append("  if (gfork_kv_get_into(h, sl(\"k1\"), tiny) != -2) return 6;\n");
    csrc.append("  gfork_kv_close(h);\n");
    csrc.append("  goose_exit();\n");
    csrc.append("  puts(\"CABI_HOST_OK\");\n");
    csrc.append("  return 0;\n");
    csrc.append("}\n");
    assert(write_file(host_c[..], csrc[..]));

    let cc_bin: const u8[:] = if TARGET_OS == "windows" { "clang" } else { "cc" };
    var cc_args: (const u8[:])[>..] = [cc_bin, "-O1", "-I", tmp, host_c[..], lib_kv[..], "-o", host_bin[..]];
    if TARGET_OS != "windows" {
        cc_args.push("-lpthread");
        cc_args.push("-lm");
        cc_args.push("-ldl");
    } else {
        cc_args.push("-lws2_32");
        cc_args.push("-lbcrypt");
    }
    bo.clear(); be.clear();
    let rc_cc = proc::run_args(cc_args[..], bo, be, "", "", 60000);
    if rc_cc != 0 { print("C host link failed (rc=", rc_cc, "): ", bo[..], be[..], "\n"); }
    var run_ok = false;
    if rc_cc == 0 {
        bo.clear(); be.clear();
        let run_av: (const u8[:])[] = [host_bin[..], wal_f[..]];
        let rc_run = proc::run_args(run_av[..], bo, be, "", "", 30000);
        if rc_run != 0 { print("C host run failed: ", rc_run, " ", bo[..], be[..], "\n"); }
        run_ok = rc_run == 0 && find(bo[..], "CABI_HOST_OK") >= 0;
    }
    // Also link & execute a real C host against `libconduit_gfork_test.a` verifying loaded SQLite,
    // `gfork_conduit_open_wal` (rejecting mismatched path when already open!), `*_into` CRUD, & recovery!
    let seed_db = str(tmp, "/conduit_seed.sqlite");
    let seed_drv = str(tmp, "/seed_sqlite.goose");
    assert(write_file(seed_drv[..],
        "import std, os, sqlite;\nfn main() {\n  let av = args(); let db = sqlite::open(av[1]); assert(db != 0);\n  sqlite::exec_ok(db, \"CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, bio TEXT NOT NULL, image TEXT, token TEXT NOT NULL UNIQUE) STRICT;\");\n  sqlite::exec_ok(db, \"CREATE TABLE articles (id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL, body TEXT NOT NULL, author_id INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT;\");\n  sqlite::exec_ok(db, \"CREATE TABLE tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE) STRICT;\");\n  sqlite::exec_ok(db, \"CREATE TABLE article_tags (article_id INTEGER NOT NULL, tag_id INTEGER NOT NULL, PRIMARY KEY (article_id, tag_id)) STRICT, WITHOUT ROWID;\");\n  sqlite::exec_ok(db, \"CREATE TABLE favorites (user_id INTEGER NOT NULL, article_id INTEGER NOT NULL, PRIMARY KEY (user_id, article_id)) STRICT, WITHOUT ROWID;\");\n  sqlite::exec_ok(db, \"CREATE TABLE comments (id INTEGER PRIMARY KEY, article_id INTEGER NOT NULL, author_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT;\");\n  sqlite::exec_ok(db, \"INSERT INTO users VALUES (1, 'jake', 'bio', NULL, 'demo-token');\");\n  sqlite::exec_ok(db, \"INSERT INTO articles VALUES (1, 'article-1', 'T1', 'D1', 'B1', 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');\");\n  sqlite::close(db);\n}\n"));
    bo.clear(); be.clear();
    let seed_av: (const u8[:])[] = [gbin, "run", "--no-z3", seed_drv[..], "--", seed_db[..]];
    assert(proc::run_args(seed_av[..], bo, be, "", "", 60000) == 0);

    let cb_c = str(tmp, "/cb_host.c");
    let cb_bin = str(tmp, "/cb_host", if TARGET_OS == "windows" { ".exe" } else { "" });
    let cb_wal = str(tmp, "/conduit_shared.gwal");
    var cbsrc: u8[>..] = [];
    cbsrc.append("#include <stdio.h>\n#include <string.h>\n");
    cbsrc.append("#ifdef _WIN32\n#include <windows.h>\n#else\n#include <pthread.h>\n#endif\n");
    cbsrc.append("#include \"conduit_gfork_test.h\"\n");
    cbsrc.append("static sl_u8 sl(const char *s) { sl_u8 r = {(uint8_t *)s, (int64_t)strlen(s)}; return r; }\n");
    cbsrc.append("struct ShardArg { const char *db; const char *wal; int ok; };\n");
    cbsrc.append("static void run_shard2(struct ShardArg *a) {\n");
    cbsrc.append("  goose_thread_attach();\n");
    cbsrc.append("  uint8_t b2[4096]; sl_u8 o2 = {b2, 4096}; memset(b2, 0, sizeof(b2));\n");
    cbsrc.append("  if (gfork_conduit_load_sqlite(sl(a->db)) && gfork_conduit_open_wal(sl(a->wal))) {\n");
    cbsrc.append("    int64_t nr = gfork_conduit_get_article_into(sl(\"article-1\"), sl(\"demo-token\"), o2);\n");
    cbsrc.append("    if (nr > 0 && strstr((const char*)b2, \"\\\"favoritesCount\\\":1\")) {\n");
    cbsrc.append("      int64_t nc = gfork_conduit_add_comment_into(sl(\"article-1\"), sl(\"demo-token\"), sl(\"shard2 comment\"), o2);\n");
    cbsrc.append("      if (nc > 0 && gfork_conduit_last_status() == 200) a->ok = 1;\n");
    cbsrc.append("    }\n");
    cbsrc.append("  }\n");
    cbsrc.append("  goose_thread_detach();\n");
    cbsrc.append("}\n");
    cbsrc.append("#ifdef _WIN32\nstatic DWORD WINAPI shard2_entry(LPVOID p) { run_shard2((struct ShardArg*)p); return 0; }\n");
    cbsrc.append("#else\nstatic void *shard2_entry(void *p) { run_shard2((struct ShardArg*)p); return NULL; }\n#endif\n");
    cbsrc.append("int main(int argc, char **argv) {\n");
    cbsrc.append("  goose_init(argc, argv);\n");
    cbsrc.append("  uint8_t buf[4096]; sl_u8 out = {buf, 4096};\n");
    cbsrc.append("  if (gfork_conduit_list_articles_into(10, 0, sl(\"\"), out) <= 0 || gfork_conduit_last_status() != 503) return 2;\n");
    cbsrc.append("  if (!gfork_conduit_load_sqlite(sl(argv[1]))) return 3;\n");
    cbsrc.append("  if (!gfork_conduit_open_wal(sl(argv[2]))) return 4;\n");
    cbsrc.append("  if (gfork_conduit_open_wal(sl(\"different_path.gwal\"))) return 5;\n");
    cbsrc.append("  int64_t n1 = gfork_conduit_list_articles_into(10, 0, sl(\"\"), out);\n");
    cbsrc.append("  if (n1 <= 0 || gfork_conduit_last_status() != 200 || !strstr((const char*)buf, \"article-1\")) return 6;\n");
    cbsrc.append("  int64_t n2 = gfork_conduit_get_article_into(sl(\"article-1\"), sl(\"demo-token\"), out);\n");
    cbsrc.append("  if (n2 <= 0 || gfork_conduit_last_status() != 200) return 7;\n");
    cbsrc.append("  int64_t n3 = gfork_conduit_favorite_into(sl(\"article-1\"), sl(\"demo-token\"), out);\n");
    cbsrc.append("  if (n3 <= 0 || gfork_conduit_last_status() != 200 || !strstr((const char*)buf, \"\\\"favoritesCount\\\":1\")) return 8;\n");
    cbsrc.append("  int64_t n4 = gfork_conduit_add_comment_into(sl(\"article-1\"), sl(\"demo-token\"), sl(\"durable comment\"), out);\n");
    cbsrc.append("  if (n4 <= 0 || gfork_conduit_last_status() != 200) return 9;\n");
    cbsrc.append("  sl_u8 tiny = {buf, 4};\n");
    cbsrc.append("  if (gfork_conduit_list_articles_into(10, 0, sl(\"\"), tiny) != -1) return 10;\n");
    cbsrc.append("  gfork_conduit_close_wal();\n");
    cbsrc.append("  // Reload from SQLite (0 favorites) & reopen WAL -> crash recovery MUST restore favoriteCount == 1 on BOTH Shard 1 & Shard 2!\n");
    cbsrc.append("  if (!gfork_conduit_load_sqlite(sl(argv[1]))) return 11;\n");
    cbsrc.append("  if (!gfork_conduit_open_wal(sl(argv[2]))) return 12;\n");
    cbsrc.append("  memset(buf, 0, sizeof(buf));\n");
    cbsrc.append("  int64_t n5 = gfork_conduit_get_article_into(sl(\"article-1\"), sl(\"demo-token\"), out);\n");
    cbsrc.append("  if (n5 <= 0 || !strstr((const char*)buf, \"\\\"favoritesCount\\\":1\")) return 13;\n");
    cbsrc.append("  struct ShardArg sa = { argv[1], argv[2], 0 };\n");
    cbsrc.append("#ifdef _WIN32\n  HANDLE th = CreateThread(NULL, 0, shard2_entry, &sa, 0, NULL); WaitForSingleObject(th, INFINITE); CloseHandle(th);\n");
    cbsrc.append("#else\n  pthread_t th; pthread_create(&th, NULL, shard2_entry, &sa); pthread_join(th, NULL);\n#endif\n");
    cbsrc.append("  if (!sa.ok) return 14;\n");
    cbsrc.append("  gfork_conduit_close_wal();\n");
    cbsrc.append("  goose_exit();\n");
    cbsrc.append("  puts(\"CONDUIT_BRIDGE_HOST_OK\");\n");
    cbsrc.append("  return 0;\n");
    cbsrc.append("}\n");
    assert(write_file(cb_c[..], cbsrc[..]));

    var cb_cc: (const u8[:])[>..] = [cc_bin, "-O1", "-I", tmp, cb_c[..], lib_cb[..], "-o", cb_bin[..]];
    if TARGET_OS != "windows" { cb_cc.push("-lpthread"); cb_cc.push("-lm"); cb_cc.push("-ldl"); }
    else { cb_cc.push("-lws2_32"); cb_cc.push("-lbcrypt"); }
    bo.clear(); be.clear();
    let rc_cbcc = proc::run_args(cb_cc[..], bo, be, "", "", 60000);
    if rc_cbcc != 0 { print("Conduit C host link failed (rc=", rc_cbcc, "): ", bo[..], be[..], "\n"); }
    var cb_run_ok = false;
    if rc_cbcc == 0 {
        bo.clear(); be.clear();
        let cb_av: (const u8[:])[] = [cb_bin[..], seed_db[..], cb_wal[..]];
        let rc_cbr = proc::run_args(cb_av[..], bo, be, "", "", 30000);
        if rc_cbr != 0 { print("Conduit C host run failed: ", rc_cbr, " ", bo[..], be[..], "\n"); }
        cb_run_ok = rc_cbr == 0 && find(bo[..], "CONDUIT_BRIDGE_HOST_OK") >= 0;
    }
    test::check(t, "static_lib_linkage_and_direct_into_cabi",
                rc_kv == 0 && rc_cb == 0 && rc_cc == 0 && run_ok && rc_cbcc == 0 && cb_run_ok, "");
}

// ---- Test 5: `conduit_dx.goose` (<= 500 LOC, `--unslop`, `--selftest`) + `bench/fourneau/server.goose` check! ----
fn test_conduit_dx_closure(t: test::Suite&, gbin: const u8[:]) {
    let loc = count_file_lines("bench/fourneau/conduit_dx.goose");
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc_u = proc::run_args([gbin, "check", "--no-z3", "bench/fourneau/conduit_dx.goose", "--unslop"],
                              bo, be, "", "", 60000);
    let upos = find(bo[..], "unslop:");
    let dx_unslop_clean = rc_u == 0 && upos >= 0 && find(bo[upos..], "conduit_dx.goose") < 0;
    bo.clear(); be.clear();
    let rc_srv = proc::run_args([gbin, "check", "--no-z3", "bench/fourneau/server.goose"],
                                bo, be, "", "", 60000);
    if rc_srv != 0 { print("server.goose check failed: ", bo[..], be[..], "\n"); }
    bo.clear(); be.clear();
    let rc_s = proc::run_args([gbin, "run", "--no-z3", "bench/fourneau/conduit_dx.goose", "--", "--selftest"],
                              bo, be, "", "", 120000);
    if rc_s != 0 { print("conduit_dx selftest failed: ", bo[..], be[..], "\n"); }
    let st_pass = find(bo[..], "conduit_dx selftest: PASS") >= 0;
    test::check(t, "conduit_dx_loc_unslop_and_selftest",
                loc > 0 && loc <= 500 && dx_unslop_clean && rc_srv == 0 && rc_s == 0 && st_pass,
                str("loc=", loc, " rc_u=", rc_u, " upos=", upos, " uclean=", dx_unslop_clean,
                    " rc_srv=", rc_srv, " rc_s=", rc_s, " st_pass=", st_pass));
}

fn main() {
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        gbin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "/home/dadhi/goose_wsl_mod/goose" });
    }
    let tmp = str(".work/phase53b_fourneau_cabi_", pid());
    let _ = fs::make_dirs(tmp[..]);
    defer { let _ = fs::remove_tree(tmp[..]); }
    var t = test::begin();
    test_records_update_and_compact(t);
    test_gwal_shared_page_cqrs_replica(t);
    test_conduit_bounded_cold_eviction(t, gbin[..], tmp[..]);
    test_static_lib_linkage_and_direct_into(t, gbin[..], tmp[..]);
    test_conduit_dx_closure(t, gbin[..]);
    let rc = test::finish(t, "phase53b_fourneau_gfork_cabi_verify");
    if rc != 0 { exit(rc); }
}
