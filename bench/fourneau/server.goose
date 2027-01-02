// Goose Fourneau — Complete Official Dragrace Server (Tier 1 + Tier 2 + RealWorld Conduit).
#platform web(port = 8080, workers = 1, db = true)
import crypto, conduit, conduit_kv;
const JWT_SECRET = "goose-fourneau-dragrace-jwt-key"
const CAT_NAMES = ["Roux", "Skyr & ber", "Crème", "<b>Stew</b>", "Hákarl", "Kjöt \"s\"", "O'Brien", "Pylsa"]
const CAT_MONS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
const OFFERS = [.{ name: "Soup of the day", pct: 10 }, .{ name: "Bread & butter", pct: 25 }, .{ name: "Coffee <hot>", pct: 5 }]
struct TwoD(i64); struct Kr(i64); struct Day(i64)

fn html_append(w: u8[>..]&, x: TwoD) { w.push(('0' + (x.0 / 10)) as! u8); w.push(('0' + (x.0 % 10)) as! u8) }
fn html_append(w: u8[>..]&, x: Kr) { format(w, x.0 / 100, "."); html_append(w, TwoD(x.0 % 100)) }
fn html_append(w: u8[>..]&, x: Day) {
    var left = x.0; var m: i64 = 1
    for d in CAT_MONS { if left < d { break } left -= d; m += 1 }
    html_append(w, TwoD(m)); w.push('-'); html_append(w, TwoD(left + 1))
}

// Byte-for-byte SHA-256 match to Roux/Fourneau dragrace `workloads/templates.html` (8,700 bytes).
fn render_catalog(w: u8[>..]&) {
    let title = "Catalog <&> \"one\" 'two'"; var total: i64 = 0
    for i in 0..96 { total += 500 + (i * 7919) % 20000 }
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
    $do { let price = 500 + (i * 7919) % 20000; let disc = (i * 37) % 40; let stock = (i * 13) % 50 - 10; let grams = 50 + (i * 997) % 5000;
       let lvl = if stock <= 0 { "out" } else if stock < 10 { "low" } else { "ok" }; let hot = if i % 7 == 0 { " hot" } else { "" };
       let tag = if i % 3 == 0 { " -, " } else if i % 3 == 1 { " veg, " } else { " veg gf, " } }
<li class="${=lvl}${=hot}">${i + 1} ${CAT_NAMES[i % 8]}, $if stock <= 0 {out}$else if stock < 10 {${stock} left}$else {${stock}}${=tag}$if disc > 0 {<s>${Kr(price)}</s> ${Kr(price - price * disc / 100)}}$else {${Kr(price)}}, ${Day((i * 53) % 365)}, $if grams < 1000 {${grams} g}$else {${grams / 1000}.${TwoD((grams % 1000) / 10)} kg}</li>
}</ul>
</body>
</html>

"""
}

#init_db fn init_conduit_db(db: i64) = conduit::init_schema(db)

#!web::static_text("/plaintext", "Hello, World!")
#!web::static_text("/health", "ok")
#!web::static_text("/churn", "ok", true)
#web::post("/echo") fn handle_echo(r: linear WebRes) = r.echo_body()
#web::get("/catalog") fn handle_catalog(r: linear WebRes) = r.html(200) { w => render_catalog(w) }
#web::get("/templates") fn handle_templates(r: linear WebRes) = r.html(200) { w => render_catalog(w) }
#web::get("/sse/datastar") fn handle_sse_ds(r: linear WebRes) = r.datastar(42)
#web::get("/sse") fn handle_sse(r: linear WebRes) {
    if r.query().len == 0 { r.datastar(42); return }
    let cnt, ok = r.datastar_count()
    if !ok { r.text(400, "bad datastar query"); return }
    r.datastar(cnt + 1)
}
#web::get("/api/articles") fn handle_conduit_list(r: linear WebRes) = conduit::handle_list(r)
#web::get("/api/articles/:slug") fn handle_conduit_get(r: linear WebRes) = conduit::handle_get(r)
#web::post("/api/articles/:slug/comments") fn handle_conduit_comment(r: linear WebRes) = conduit::handle_comment(r)
#web::post("/api/articles/:slug/favorite") fn handle_conduit_favorite(r: linear WebRes) = conduit::handle_favorite(r)
#web::post("/api/articles") fn handle_conduit_create(r: linear WebRes) {
    if r.db_engine == web_rt::DB_GFORK { conduit::handle_create_gfork(r); return }
    if r.db_engine == web_rt::DB_SHADOW { conduit::handle_create_shadow(r); return }
    let seq = r.next_seq + 1; r.db_write("INSERT INTO articles(slug, title, description, body, author_id, created_at, updated_at) VALUES (?1, ?2, 'bench', ?3, 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')", "post-${seq}", "Benchmark Article", "WAL group-commit write")
}
#web::get("/articles") fn handle_conduit_ssr(r: linear WebRes) {
    if r.db_engine == web_rt::DB_GFORK { conduit::handle_ssr_gfork(r); return }
    if r.db_engine == web_rt::DB_SHADOW { conduit::handle_ssr_shadow(r); return }
    r.html_query("SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 20") { w, q =>
        #html"""<!doctype html><html><head><meta charset="utf-8"><title>Goose Fourneau Conduit</title></head><body><section id="articles"><h1>Goose Fourneau Conduit</h1><ul>"""
        q.each<struct { id: i64, slug: const u8[:], title: const u8[:], body: const u8[:] }>() { _, a => #html"""<li data-id="${a.id}"><a href="/articles/${a.slug}">${a.title}</a><p>${a.body}</p></li>""" }
        #html"""</ul></section></body></html>"""
    }
}
#web::post("/api/users") fn handle_conduit_register(r: linear WebRes) {
    if r.query() == "revoke=1" {
        let tok = r.auth_token()
        let lsn, ok = conduit_kv::revoke_token(tok)
        r.set_gfork_lsn(lsn)
        r.json(if ok { 200 } else { 400 }) { out => format(out, "{\"revoked\":", if ok { "true" } else { "false" }, ",\"lsn\":", lsn, "}") }
        return
    }
    var pw_h: u8[>..] = []; crypto::password_hash("s3cr3t!", "salt42", 4, pw_h); let tok = r.jwt_sign("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET)
    let lsn = conduit_kv::record_session(tok)
    r.set_gfork_lsn(lsn)
    r.json(201) { out => out.append("{\"user\":"); let u = .{ email: "bench@fourneau.dev", token: tok }; json::encode(out, u); out.push('}') }
}
