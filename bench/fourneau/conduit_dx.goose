// Phase 42 Stage 42D — Shape 1 Flagship: RealWorld Conduit DX (`bench/fourneau/conduit_dx.goose`, vs 849 LOC `conduit_gfork.goose`).
// Hybrid 85/15/20 architecture:
//   - 85% Data: `#record`/`#policy` (`ConduitUser`, `ConduitArticle` w/ `#cold body`, `ConduitComment`, `ConduitSecretNote`)
//               + `#view` (`ArticleCountView`) + loop-free `#query` (`q_article_stats`) + `JunctionStore` bitmap favorites.
//   - 15% Workflow: `#sm::machine` (`AuthSession` pure decider/evolver) + CALM Concern #8 monotone pruning (`flow`).
//   - 20% Freehand: Zero-alloc `json::format_string` Conduit feed/CRUD/SSR + Dragrace routes (`0.0%` tax vs `server.goose`).
import std, app, comptime, crypto, json, html, time, binary, sim, storage_sim, gfork_core, gfork_kv, gfork_records, gfork_views, gfork_query, gfork_stream, flow, web_routes;
import gfork_sm from "../../packages/gfork_sm";
#insert #run app::wire([sm::p(), gfork_records::p(), gfork_views::p(), gfork_query::p(), web::p()], BUILD_MODE, "fused");

const JWT_SECRET = "goose-fourneau-dragrace-jwt-key";
const CAT_NAMES  = ["Roux", "Skyr & ber", "Crème", "<b>Stew</b>", "Hákarl", "Kjöt \"s\"", "O'Brien", "Pylsa"];
const CAT_MONS   = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const OFFERS     = [.{ name: "Soup of the day", pct: 10 }, .{ name: "Bread & butter", pct: 25 }, .{ name: "Coffee <hot>", pct: 5 }];
struct TwoD(i64);
struct Kr(i64);
struct Day(i64);

fn html_append(w: u8[>..]&, x: TwoD) {
    w.push(('0' + (x.0 / 10)) as! u8);
    w.push(('0' + (x.0 % 10)) as! u8);
}

fn html_append(w: u8[>..]&, x: Kr) {
    format(w, x.0 / 100, ".");
    html_append(w, TwoD(x.0 % 100));
}

fn html_append(w: u8[>..]&, x: Day) {
    var left = x.0;
    var m: i64 = 1;
    for d in CAT_MONS {
        if left < d { break; }
        left -= d;
        m += 1;
    }
    html_append(w, TwoD(m));
    w.push('-');
    html_append(w, TwoD(left + 1));
}

fn render_catalog(w: u8[>..]&) {
    let title = "Catalog <&> \"one\" 'two'";
    var total: i64 = 0;
    for i in 0..96 { total += 500 + (i * 7919) % 20000; }
    #html"""
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${title}</title></head>
<body>
<h1>${title}</h1>
<p><em>Fresh</em> &amp; local</p>
<p>${"Eldhús"}, ${"Reykjavík"} (open)</p>
<p>Open today.</p>
<p>No specials.</p>
<ul>
$for o in OFFERS {<li>${o.name}: ${o.pct}% off</li>
}</ul>
<p>6 groups, 96 rows, ${Kr(total)} kr in stock</p>
$for k in 0..6 {<h2>Group ${k + 1}</h2><p>$for j in 0..3 {${CAT_NAMES[(k + j) % 8]};}</p>
}<ul>
$for i in 0..96 {
    $do {
        let price = 500 + (i * 7919) % 20000;
        let disc = (i * 37) % 40;
        let stock = (i * 13) % 50 - 10;
        let grams = 50 + (i * 997) % 5000;
        let lvl = if stock <= 0 { "out" } else if stock < 10 { "low" } else { "ok" };
        let hot = if i % 7 == 0 { " hot" } else { "" };
        let tag = if i % 3 == 0 { " -, " } else if i % 3 == 1 { " veg, " } else { " veg gf, " };
    }
<li class="${=lvl}${=hot}">${i + 1} ${CAT_NAMES[i % 8]}, $if stock <= 0 {out}$else if stock < 10 {${stock} left}$else {${stock}}${=tag}$if disc > 0 {<s>${Kr(price)}</s> ${Kr(price - price * disc / 100)}}$else {${Kr(price)}}, ${Day((i * 53) % 365)}, $if grams < 1000 {${grams} g}$else {${grams / 1000}.${TwoD((grams % 1000) / 10)} kg}</li>
}</ul>
</body>
</html>

"""
}

// ---- 85% Data Layer: `#record` + `#policy` + `#view` + loop-free `#query` ----
#record #policy(read = "public", write = "owner", shared_view = true)
struct ConduitUser { #pk id: i64, #unique token: u8[], username: u8[], bio: u8[], image: u8[] }

#record #policy(read = "public", write = "owner", shared_view = true)
struct ConduitArticle { #pk id: i64, #unique slug: u8[], author_id: i64, title: u8[], description: u8[], #cold body: u8[], created_at: u8[], updated_at: u8[], tags_csv: u8[] }

#record #policy(read = "public", write = "owner", shared_view = true)
struct ConduitComment { #pk id: i64, article_id: i64, author_id: i64, #cold body: u8[], created_at: u8[] }

#record #policy(read = "owner", write = "owner", shared_view = false)
struct ConduitSecretNote { #pk id: i64, owner_id: i64, #secret note: u8[] }

#view(table = "ConduitArticle", op = "count")
struct ArticleCountView {}

#query(tables = "ConduitArticle", fields = "id,slug,title", table_ids = "1")
fn q_article_stats(t: const ConduitArticleTable&, v: const ArticleCountViewState&) -> i64 {
    return if ArticleCountView_get(v) > 0 { ArticleCountView_get(v) } else { t.hot.len };
}

// ---- 15% Workflow Layer: `#sm::machine` AuthSession ----
enum AuthPhase { Anon, Active, Revoked }
enum AuthCmd { Register { uid: i64 }, Revoke }
struct AuthOut { accepted: bool = false, next_phase: AuthPhase = AuthPhase.Anon, uid: i64 = 0, rev_delta: i64 = 0 }

#sm::machine
struct AuthSession { #pk id: i64 = 1, phase: AuthPhase = AuthPhase.Anon, user_id: i64 = 0, revocations: i64 = 0 }

pure fn decide(s: const AuthSession&, c: AuthCmd) -> AuthOut {
    match c {
        .Register r => {
            if r.uid <= 0 || s.phase == AuthPhase.Active {
                return AuthOut { next_phase: s.phase, uid: s.user_id, .. };
            }
            return AuthOut { accepted: true, next_phase: AuthPhase.Active, uid: r.uid, rev_delta: 0 };
        },
        .Revoke => {
            if s.phase != AuthPhase.Active {
                return AuthOut { next_phase: s.phase, uid: s.user_id, .. };
            }
            return AuthOut { accepted: true, next_phase: AuthPhase.Revoked, uid: s.user_id, rev_delta: 1 };
        },
    }
}

pure fn evolve(s: AuthSession, o: AuthOut) -> AuthSession {
    if !o.accepted { return s; }
    return AuthSession { id: s.id, phase: o.next_phase, user_id: o.uid, revocations: s.revocations + o.rev_delta };
}

// ---- Flat Worker-Local Store (zero lock contention on hot read path) ----
var G_INIT:      bool                         = false;
var G_USERS:     ConduitUserTable             = ConduitUserTable { .. };
var G_ARTS:      ConduitArticleTable          = ConduitArticleTable { .. };
var G_CMTS:      ConduitCommentTable          = ConduitCommentTable { .. };
var G_ART_CNT:   ArticleCountViewState        = ArticleCountViewState {};
var G_ART_ORD:   gfork_records::DescOrderIdx  = gfork_records::DescOrderIdx { .. };
var G_FAVS:      gfork_records::JunctionStore = gfork_records::JunctionStore { .. };
var G_REVOKED:   gfork_records::StrIdx        = gfork_records::StrIdx { .. };
var G_REV_ARENA: gfork_records::VarArena      = gfork_records::VarArena { .. };
var G_NEXT_ART:  i64                          = 1;
var G_NEXT_CMT:  i64                          = 1;
var G_CMT_HEAD:       i64 = 0;
var G_CMT_COMPACT_AT: i64 = 4194304;
var G_LSN:            u64 = 0;
const DX_MAX_CMTS:    i64 = 4096;

fn dx_compact_cmts() {
    let live = G_CMTS.hot.len - G_CMT_HEAD;
    if live <= DX_MAX_CMTS && G_CMTS.cold_arena.buf.len <= G_CMT_COMPACT_AT { return; }
    if live > 1 {
        let drop_to = min(G_CMTS.cold.len - 1, G_CMT_HEAD + max(1, live / 2));
        while G_CMT_HEAD < drop_to {
            let _ = ConduitComment_delete(G_CMTS, G_CMTS.hot[G_CMT_HEAD].id);
            G_CMTS.cold[G_CMT_HEAD].body_h = gfork_records::arena_null();
            G_CMT_HEAD += 1;
        }
    }
    var hs: gfork_records::StrHandle[>..] = [];
    for i in G_CMT_HEAD..G_CMTS.cold.len { hs.push(G_CMTS.cold[i].body_h); }
    let _ = gfork_records::arena_compact_handles(G_CMTS.cold_arena, hs[..]);
    for i in G_CMT_HEAD..G_CMTS.cold.len { G_CMTS.cold[i].body_h = hs[i - G_CMT_HEAD]; }
    G_CMT_COMPACT_AT = max(4194304, G_CMTS.cold_arena.buf.len * 2);
}

fn seed_store() {
    if G_INIT { return; }
    G_INIT = true;
    let _ = ConduitUser_insert(G_USERS, 1, "demo-token", "jake", "Goose Fourneau author", "");
    for k in 1..21 {
        let slug = str("article-", k);
        let title = str("Goose Fourneau #", k);
        let desc = str("Zero-alloc Conduit article #", k);
        let body = str("Zero-alloc HTML & GforkRecords body #", k);
        let row = ConduitArticle_insert(G_ARTS, k, slug[..], 1, title[..], desc[..], body[..],
                                        "2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z", "fourneau,goose");
        if row >= 0 {
            ArticleCountView_on_insert(G_ART_CNT, k as u64);
            gfork_records::order_insert(G_ART_ORD, G_ARTS.hot_arena, G_ARTS.hot[row].created_at_h, k, row);
        }
    }
    G_NEXT_ART = 21;
}

pure fn query_int(q: const u8[:], name: const u8[:], fallback: i64) -> i64 {
    var pos: i64 = 0;
    while pos < q.len {
        var end = pos;
        while end < q.len && q[end] != '&' { end += 1; }
        let seg = q[pos..end];
        if seg.len > name.len + 1 && seg[0..name.len] == name && seg[name.len] == '=' {
            let v, ok = parse_int(seg[name.len + 1..]);
            return if ok && v >= 0 { v } else { fallback };
        }
        pos = end + 1;
    }
    return fallback;
}

fn auth_user_row(tok: const u8[:]) -> i64 {
    if tok.len == 0 { return -1; }
    if gfork_records::str_idx_get(G_REVOKED, G_REV_ARENA, tok) >= 0 { return -2; }
    return ConduitUser_by_token(G_USERS, tok);
}

fn write_author_json(uid: i64, out: u8[>..]&) {
    let ur = ConduitUser_by_pk(G_USERS, uid);
    out.append("{\"username\":");
    if ur >= 0 {
        json::format_string(out, ConduitUser_view_username(G_USERS, ur));
        out.append(",\"bio\":");
        json::format_string(out, ConduitUser_view_bio(G_USERS, ur));
        let img = ConduitUser_view_image(G_USERS, ur);
        out.append(",\"image\":");
        if img.len == 0 { out.append("null"); } else { json::format_string(out, img); }
    } else {
        out.append("\"\",\"bio\":\"\",\"image\":null");
    }
    out.append(",\"following\":false}");
}

fn write_article_json(ar: i64, viewer_row: i64, with_body: bool, out: u8[>..]&) {
    out.append("{\"slug\":");
    json::format_string(out, ConduitArticle_view_slug(G_ARTS, ar));
    out.append(",\"title\":");
    json::format_string(out, ConduitArticle_view_title(G_ARTS, ar));
    out.append(",\"description\":");
    json::format_string(out, ConduitArticle_view_description(G_ARTS, ar));
    if with_body {
        out.append(",\"body\":");
        json::format_string(out, ConduitArticle_view_body(G_ARTS, ar));
    }
    out.append(",\"tagList\":[");
    let tags = ConduitArticle_view_tags_csv(G_ARTS, ar);
    var tp: i64 = 0;
    var first = true;
    while tp < tags.len {
        var te = tp;
        while te < tags.len && tags[te] != ',' { te += 1; }
        if te > tp {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, tags[tp..te]);
        }
        tp = te + 1;
    }
    out.append("],\"createdAt\":");
    json::format_string(out, ConduitArticle_view_created_at(G_ARTS, ar));
    out.append(",\"updatedAt\":");
    json::format_string(out, ConduitArticle_view_updated_at(G_ARTS, ar));
    let fav = if viewer_row >= 0 { gfork_records::junc_has(G_FAVS, viewer_row + 1, ar) } else { false };
    let cnt = gfork_records::junc_count(G_FAVS, ar);
    format(out, ",\"favorited\":", if fav { "true" } else { "false" }, ",\"favoritesCount\":", cnt, ",\"author\":");
    write_author_json(G_ARTS.hot[ar].author_id, out);
    out.push('}');
}

// ---- 20% Freehand Routes: Dragrace Tier 1/2 + Full RealWorld Conduit API ----
#!web::static_text("/plaintext", "Hello, World!")
#!web::static_text("/health", "ok")
#!web::static_text("/churn", "ok", true)
#web::post("/echo") fn handle_echo(r: linear WebRes) = r.echo_body()
#web::get("/catalog") fn handle_catalog(r: linear WebRes) = r.html(200) { w => render_catalog(w); }
#web::get("/templates") fn handle_templates(r: linear WebRes) = r.html(200) { w => render_catalog(w); }
#web::get("/sse") fn handle_sse(r: linear WebRes) {
    if r.query().len == 0 {
        r.datastar(42);
        return;
    }
    let cnt, ok = r.datastar_count();
    if !ok {
        r.text(400, "bad datastar query");
        return;
    }
    r.datastar(cnt + 1);
}

#web::get("/api/articles") fn handle_list(r: linear WebRes) {
    seed_store();
    let ur = auth_user_row(r.auth_token());
    if ur == -2 {
        r.json(401) { out => out.append("{\"errors\":{\"token\":[\"revoked\"]}}"); };
        return;
    }
    let lim = clamp(query_int(r.query(), "limit", 20), 0, 100);
    let off = query_int(r.query(), "offset", 0);
    let total = G_ART_ORD.asc.len;
    r.json(200) { out =>
        out.append("{\"articles\":[");
        var emitted: i64 = 0;
        var i = off;
        while i < total && emitted < lim {
            if emitted > 0 { out.push(','); }
            write_article_json(G_ART_ORD.asc[total - 1 - i].row_idx, ur, false, out);
            emitted += 1;
            i += 1;
        }
        format(out, "],\"articlesCount\":", total, "}");
    };
}

#web::get("/api/articles/:slug") fn handle_get(r: linear WebRes) {
    seed_store();
    let ur = auth_user_row(r.auth_token());
    if ur == -2 {
        r.json(401) { out => out.append("{\"errors\":{\"token\":[\"revoked\"]}}"); };
        return;
    }
    let ar = ConduitArticle_by_slug(G_ARTS, r.param());
    if ar < 0 {
        r.json(404) { out => out.append("{\"errors\":{\"article\":[\"not found\"]}}"); };
        return;
    }
    r.json(200) { out =>
        out.append("{\"article\":");
        write_article_json(ar, ur, true, out);
        out.push('}');
    };
}

#web::post("/api/articles") fn handle_create(r: linear WebRes) {
    seed_store();
    let id = G_NEXT_ART;
    G_NEXT_ART += 1;
    let slug = str("post-", id);
    let row = ConduitArticle_insert(G_ARTS, id, slug[..], 1, "Benchmark Article", "bench", "GforkRecords write",
                                    "2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z", "goose");
    if row < 0 {
        r.json(409) { out => out.append("{\"errors\":{\"article\":[\"conflict\"]}}"); };
        return;
    }
    G_LSN += 1;
    ArticleCountView_on_insert(G_ART_CNT, G_LSN);
    gfork_records::order_insert(G_ART_ORD, G_ARTS.hot_arena, G_ARTS.hot[row].created_at_h, id, row);
    r.set_gfork_lsn(G_LSN);
    r.json(201) { out =>
        out.append("{\"article\":");
        write_article_json(row, 0, true, out);
        out.push('}');
    };
}

#web::post("/api/articles/:slug/favorite") fn handle_favorite(r: linear WebRes) {
    seed_store();
    let ur = auth_user_row(r.auth_token());
    if ur < 0 {
        r.json(401) { out => out.append("{\"errors\":{\"auth\":[\"unauthorized\"]}}"); };
        return;
    }
    let ar = ConduitArticle_by_slug(G_ARTS, r.param());
    if ar < 0 {
        r.json(404) { out => out.append("{\"errors\":{\"article\":[\"not found\"]}}"); };
        return;
    }
    let _ = gfork_records::junc_put(G_FAVS, ur + 1, ar);
    G_LSN += 1;
    r.set_gfork_lsn(G_LSN);
    r.json(200) { out =>
        out.append("{\"article\":");
        write_article_json(ar, ur, true, out);
        out.push('}');
    };
}

#web::post("/api/articles/:slug/comments") fn handle_comment(r: linear WebRes) {
    seed_store();
    let ur = auth_user_row(r.auth_token());
    if ur < 0 {
        r.json(401) { out => out.append("{\"errors\":{\"auth\":[\"unauthorized\"]}}"); };
        return;
    }
    let ar = ConduitArticle_by_slug(G_ARTS, r.param());
    if ar < 0 {
        r.json(404) { out => out.append("{\"errors\":{\"article\":[\"not found\"]}}"); };
        return;
    }
    let cid = G_NEXT_CMT;
    G_NEXT_CMT += 1;
    G_LSN += 1;
    let body = if r.body().len > 0 { r.body() } else { "Nice article!" };
    let _ = ConduitComment_insert(G_CMTS, cid, G_ARTS.hot[ar].id, G_USERS.hot[ur].id, body, "2026-01-01T00:00:00.000Z");
    dx_compact_cmts();
    r.set_gfork_lsn(G_LSN);
    r.json(200) { out =>
        format(out, "{\"comment\":{\"id\":", cid, ",\"createdAt\":\"2026-01-01T00:00:00.000Z\",\"updatedAt\":\"2026-01-01T00:00:00.000Z\",\"body\":");
        json::format_string(out, body); out.append(",\"author\":");
        write_author_json(G_USERS.hot[ur].id, out); out.append("}}");
    };
}

#web::get("/articles") fn handle_ssr(r: linear WebRes) {
    seed_store();
    r.html(200) { w =>
        w.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>Goose Fourneau Conduit DX</title></head><body><section id=\"articles\"><h1>Goose Fourneau Conduit DX</h1><ul>");
        let total = G_ART_ORD.asc.len;
        for i in 0..min(20, total) {
            let ri = G_ART_ORD.asc[total - 1 - i].row_idx;
            format(w, "<li data-id=\"", G_ARTS.hot[ri].id, "\"><a href=\"/articles/");
            html::escape(w, ConduitArticle_view_slug(G_ARTS, ri)); w.append("\">");
            html::escape(w, ConduitArticle_view_title(G_ARTS, ri)); w.append("</a><p>");
            html::escape(w, ConduitArticle_view_body(G_ARTS, ri)); w.append("</p></li>");
        }
        w.append("</ul></section></body></html>");
    };
}

#web::post("/api/users") fn handle_register(r: linear WebRes) {
    seed_store();
    if r.query() == "revoke=1" {
        let tok = r.auth_token();
        if tok.len == 0 || gfork_records::str_idx_get(G_REVOKED, G_REV_ARENA, tok) >= 0 {
            r.json(400) { out => format(out, "{\"revoked\":false,\"lsn\":", G_LSN, "}"); }; return;
        }
        let h = gfork_records::arena_put(G_REV_ARENA, tok);
        gfork_records::str_idx_put(G_REVOKED, G_REV_ARENA, h, 1);
        G_LSN += 1; r.set_gfork_lsn(G_LSN);
        r.json(200) { out => format(out, "{\"revoked\":true,\"lsn\":", G_LSN, "}"); }; return;
    }
    var pw_h: u8[>..] = [];
    crypto::password_hash("s3cr3t!", "salt42", 4, pw_h);
    let tok = r.jwt_sign("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET);
    G_LSN += 1; r.set_gfork_lsn(G_LSN);
    r.json(201) { out =>
        out.append("{\"user\":{\"email\":\"bench@fourneau.dev\",\"token\":");
        json::format_string(out, tok); out.append("}}");
    };
}

fn run_selftest() -> i64 {
    seed_store();
    assert(ConduitArticle_SHARED_VIEW_SAFE && !ConduitSecretNote_SHARED_VIEW_SAFE);
    assert(!__z3_policy_ConduitSecretNote_read_noninterference(1, 2, false) && ConduitSecretNote_can_read(1, 1, false));
    assert(q_article_stats(G_ARTS, G_ART_CNT) == 20 && ArticleCountView_get(G_ART_CNT) == 20);
    // AuthSession `#sm::machine` + CALM Concern #8 local-commit vs strict VSR verification!
    var sess = AuthSession {};
    sess = evolve(sess, decide(sess, AuthCmd.Register { uid: 1 }));
    assert(sess.phase == AuthPhase.Active && sess.user_id == 1);
    sess = evolve(sess, decide(sess, AuthCmd.Revoke));
    assert(sess.phase == AuthPhase.Revoked && sess.revocations == 1);
    let calm_plan = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_comm_law: true, has_assoc_law: true, has_idem_law: true,
        has_infl_law: true, has_non_monotone_guard: false, topology: "service", ..
    });
    assert(calm_plan.prune_vsr_consensus && calm_plan.prune_idem);
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {}; var sim_s = sim::Sim {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, sim_s, gfork_kv::KvConfig { n_shards: 2, wal_zone_bytes: 65536, .. }));
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "crdt", 3));
    let off0 = part.next_offset; let no_fx: i64 = 0;
    let lsn_c, _, app_c, local_c, ok_c = flow::commit_step_calm(kv, core, dev, sim_s, part, "sess/1", "k1", sess, true, false, no_fx, calm_plan, "service");
    assert(ok_c && app_c && local_c && lsn_c > 0 && part.next_offset == off0 + 1);
    var out: u8[>..] = []; write_article_json(0, 0, false, out);
    assert(find_bytes(out[..], "\"slug\":\"article-1\"") >= 0);
    // Verify `<Rec>_apply_wal` CQRS replica replay + unchanged-string `<Rec>_update` zero-churn!
    var enc_a: u8[>..] = []; assert(ConduitArticle_encode_wal(G_ARTS, 0, enc_a));
    var pk_k: u8[8] = [0; 8]; binary::put_u64le(pk_k[..], 0, 1);
    var rep_a = ConduitArticleTable { .. };
    assert(ConduitArticle_apply_wal(rep_a, 1, pk_k[..], enc_a[..]) && ConduitArticle_by_pk(rep_a, 1) == 0);
    let cold_before = rep_a.cold_arena.buf.len;
    assert(ConduitArticle_update(rep_a, 1, "article-1", 2, "Goose Fourneau #1", "Zero-alloc Conduit article #1",
                                 "Zero-alloc HTML & GforkRecords body #1", "2026-01-01T00:00:00.000Z",
                                 "2026-01-01T00:00:00.000Z", "fourneau,goose") == 0);
    assert(rep_a.cold_arena.buf.len == cold_before && rep_a.hot[0].author_id == 2);
    assert(ConduitArticle_apply_wal(rep_a, 2, pk_k[..], "") && ConduitArticle_by_pk(rep_a, 1) < 0);
    // Verify `dx_compact_cmts` actually evicts & bounds Cold arena on 4 KiB comment burst!
    var b4k: u8[>..] = []; for _ in 0..4096 { b4k.push('c'); }
    for _ in 0..1200 {
        let cid = G_NEXT_CMT; G_NEXT_CMT += 1;
        let _ = ConduitComment_insert(G_CMTS, cid, 1, 1, b4k[..], "2026-01-01T00:00:00.000Z");
        dx_compact_cmts();
    }
    assert(G_CMTS.cold_arena.buf.len <= 4194304 && G_CMT_HEAD > 0);
    var cat: u8[>..] = []; render_catalog(cat);
    assert(cat.len == 8700 && goose_web_route_count() >= 13 && AuthSession_verb_id("register") == 0);
    print("conduit_dx selftest: PASS (articles=", ArticleCountView_get(G_ART_CNT), " routes=", goose_web_route_count(), " cat_bytes=", cat.len, " calm_local=true)");
    return 0;
}

fn main() {
    let av = args(); var selftest = false; var port: i64 = 8080; var i: i64 = 1;
    while i < av.len {
        if av[i] == "--selftest" { selftest = true; }
        else if av[i] == "--port" && i + 1 < av.len { let p, ok = parse_int(av[i + 1]); if ok && p > 0 { port = p; } i += 1; }
        i += 1;
    }
    if selftest { if run_selftest() != 0 { exit(1); } return; }
    seed_store();
    web_rt::serve_worker_loop(0, -1, "127.0.0.1", port, -1, "", false, true, false, 0, web_rt::DB_GFORK) { c => __web_dispatch(c); };
}
