// Goose Fourneau — Complete 12-Route Roux/Fourneau Dragrace Server (Tier 1 + Tier 2).
#platform web(port = 8080, workers = 1, db = true)
const JWT_SECRET = "goose-fourneau-dragrace-jwt-key"
const CAT_NAMES = ["Roux", "Skyr & ber", "Crème", "<b>Stew</b>", "Hákarl", "Kjöt \"s\"", "O'Brien", "Pylsa"]
const CAT_MONS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
struct Offer { name: const u8[:], pct: i64 }
struct ArticleSummary { id: i64, slug: const u8[:], title: const u8[:] }
struct UserInfo { email: const u8[:], token: const u8[:] }
struct TwoD { v: i64 }
struct Kr { v: i64 }
struct Day { v: i64 }
const OFFERS = [Offer { name: "Soup of the day", pct: 10 }, Offer { name: "Bread & butter", pct: 25 }, Offer { name: "Coffee <hot>", pct: 5 }]

fn html_append(w: u8[>..]&, x: TwoD) { w.push(('0' + (x.v / 10)) as! u8); w.push(('0' + (x.v % 10)) as! u8) }
fn html_append(w: u8[>..]&, x: Kr) { format(w, x.v / 100, "."); html_append(w, TwoD { v: x.v % 100 }) }
fn html_append(w: u8[>..]&, x: Day) {
    var left = x.v; var m: i64 = 1
    for d in CAT_MONS { if left < d { break } left -= d; m += 1 }
    html_append(w, TwoD { v: m }); w.push('-'); html_append(w, TwoD { v: left + 1 })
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
@for o in OFFERS {<li>${o.name}: ${o.pct}% off</li>
}</ul>
<p>6 groups, 96 rows, ${Kr { v: total }} kr in stock</p>
@for k in 0..6 {<h2>Group ${k + 1}</h2><p>@for j in 0..3 {${CAT_NAMES[(k + j) % 8]};}</p>
}<ul>
@for i in 0..96 {
    @let price = 500 + (i * 7919) % 20000; let disc = (i * 37) % 40; let stock = (i * 13) % 50 - 10; let grams = 50 + (i * 997) % 5000
    @let lvl = if stock <= 0 { "out" } else if stock < 10 { "low" } else { "ok" }; let hot = if i % 7 == 0 { " hot" } else { "" }
    @let tag = if i % 3 == 0 { " -, " } else if i % 3 == 1 { " veg, " } else { " veg gf, " }
<li class="${lvl}${hot}">${i + 1} ${CAT_NAMES[i % 8]}, @if stock <= 0 {out}@else if stock < 10 {${stock} left}@else {${stock}}${tag}@if disc > 0 {<s>${Kr { v: price }}</s> ${Kr { v: price - price * disc / 100 }}}@else {${Kr { v: price }}}, ${Day { v: (i * 53) % 365 }}, @if grams < 1000 {${grams} g}@else {${grams / 1000}.${TwoD { v: (grams % 1000) / 10 }} kg}</li>
}</ul>
</body>
</html>

"""
}

@init_db fn init_conduit_db(db: i64) {
    sqlite::exec_ok(db, "CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;")
    sqlite::tx(db) { for k in 1..21 { sqlite::exec_ok(db, "INSERT INTO articles(slug, title, body) VALUES ('article-${k}', 'Goose Fourneau #${k}', 'Zero-alloc HTML & SQLite WAL article body #${k}');") } }
}

@static_route("GET /plaintext", "text/plain", "Hello, World!")
@static_route("GET /health", "text/plain", "ok")
@static_route("GET /churn", "text/plain", "ok", close = true)
@route("POST /echo") fn handle_echo(r: linear WebRes) = r.echo_body()
@route("GET /catalog") fn handle_catalog(r: linear WebRes) = r.html(200) { w => render_catalog(w) }
@route("GET /templates") fn handle_templates(r: linear WebRes) = r.html(200) { w => render_catalog(w) }
@route("GET /sse/datastar") fn handle_sse_ds(r: linear WebRes) = r.datastar(42)
@route("GET /sse") fn handle_sse(r: linear WebRes) {
    if r.query().len == 0 { r.datastar(42); return }
    let cnt, ok = r.datastar_count()
    if !ok { r.text(400, "bad datastar query"); return }
    r.datastar(cnt + 1)
}
@route("GET /api/articles") fn handle_conduit_list(r: linear WebRes) = r.json_query("SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20") { out, q =>
    out.append("{\"articles\":[")
    q.each_is2() { idx, id, slug, title => if idx > 0 { out.push(',') }; json::write_obj(out, ArticleSummary { id, slug, title }) }
    out.append("]}")
}
@route("POST /api/articles") fn handle_conduit_create(r: linear WebRes) { let seq = r.next_seq + 1; r.db_write("INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)", "post-${seq}", "Benchmark Article", "WAL group-commit write") }
@route("GET /articles") fn handle_conduit_ssr(r: linear WebRes) = r.html_query("SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 20") { w, q =>
    #html"""<!doctype html><html><head><meta charset="utf-8"><title>Goose Fourneau Conduit</title></head><body><section id="articles"><h1>Goose Fourneau Conduit</h1><ul>"""
    q.each_is3() { _, id, slug, title, body => #html"""<li data-id="${id}"><a href="/articles/${slug}">${title}</a><p>${body}</p></li>""" }
    #html"""</ul></section></body></html>"""
}
@route("POST /api/users") fn handle_conduit_register(r: linear WebRes) {
    _ = r.hash_password("s3cr3t!", "salt42", 4); let tok = r.jwt_sign("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET)
    r.json(201) { out => out.append("{\"user\":"); json::write_obj(out, UserInfo { email: "bench@fourneau.dev", token: tok[..] }); out.push('}') }
}
