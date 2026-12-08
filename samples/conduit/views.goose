// Pure compiled `#html"""..."""` view templates for the Conduit reference app.
// Kept separate from native I/O packages so `#html` comptime expansion stays 100% pure.
#import html;
import html;

namespace views;

struct ArticleRow {
    id:    i64,
    slug:  u8[],
    title: u8[],
    body:  u8[],
}

fn render_catalog(w: u8[>..]&, heading: const u8[:], rows: const ArticleRow[:]) {
    #html"""<section id="catalog"><h1>${heading}</h1><ul>@for r in rows { <li data-id="${r.id}"><a href="/articles/${r.slug}">${r.title}</a><p>${r.body}</p></li> }</ul></section>""";
}

fn render_latest_badge(w: u8[>..]&, latest_title: const u8[:]) {
    #html"""<div id="latest">${latest_title}</div>""";
}
