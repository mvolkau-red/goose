// Pure compiled `#html"""..."""` streaming views for the Goose Fourneau dragrace suite.
// Kept free of native I/O imports so Stage 1 `#html` comptime expansion stays 100% pure.
#import html;
import html;

namespace views;

struct CatalogItem {
    id:    i64,
    sku:   u8[],
    title: u8[],
    desc:  u8[],
    price: i64,
}

// 96-row ~23.7 KiB HTML catalog benchmark (Roux/Fourneau Templates variant).
fn render_catalog(w: u8[>..]&, heading: const u8[:], items: const CatalogItem[:]) {
    #html"""<!doctype html><html><head><meta charset="utf-8"><title>${heading}</title></head><body><main id="catalog"><h1>${heading}</h1><table><thead><tr><th>#</th><th>SKU</th><th>Title</th><th>Description</th><th>Price</th></tr></thead><tbody>@for it in items { <tr data-id="${it.id}"><td>${it.id}</td><td>${it.sku}</td><td><a href="/items/${it.sku}">${it.title}</a></td><td>${it.desc}</td><td>${it.price}</td></tr> }</tbody></table></main></body></html>""";
}

// Conduit SSR article row & page.
struct ArticleRow {
    id:    i64,
    slug:  u8[],
    title: u8[],
    body:  u8[],
}

fn render_conduit_page(w: u8[>..]&, heading: const u8[:], rows: const ArticleRow[:]) {
    #html"""<!doctype html><html><head><meta charset="utf-8"><title>${heading}</title></head><body><section id="articles"><h1>${heading}</h1><ul>@for r in rows { <li data-id="${r.id}"><a href="/articles/${r.slug}">${r.title}</a><p>${r.body}</p></li> }</ul></section></body></html>""";
}

// Datastar/dmax SSE fragment.
fn render_sse_tick(w: u8[>..]&, seq: i64, msg: const u8[:]) {
    #html"""<div id="tick-${seq}" class="tick"><span>#${seq}</span> <strong>${msg}</strong></div>""";
}
