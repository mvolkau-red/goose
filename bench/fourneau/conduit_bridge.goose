// Stage 35C External Zig Dogfood: Coarse-Grained Zero-SQL `GforkRecords` Conduit C-ABI Bridge.
//
// Build as a static library for `fourneau-zig + libgfork` (`@cImport(@cInclude("conduit_gfork.h"))`):
//   goose build --release --cpu=x86-64-v3 --static-lib --header conduit_gfork.h \
//       bench/fourneau/conduit_bridge.goose -o libconduit_gfork.a
//
// Every Zig shard thread calls `goose_thread_attach()` once, then `gfork_conduit_load_sqlite(path)`
// to hydrate its thread-local Hot/Cold `soa` `GforkRecords` shard, and serves each Conduit HTTP
// route in 1 zero-copy C-ABI call!
import std, conduit_gfork;

var G_RESP:   u8[>..] = [];
var G_STATUS: i64     = 200;

fn unloaded_reply() -> const u8[:] {
    G_RESP.clear();
    G_RESP.append("{\"errors\":{\"body\":[\"database not loaded\"]}}");
    G_STATUS = 503;
    return G_RESP[..];
}

export fn gfork_conduit_load_sqlite(db_path: const u8[:]) -> bool {
    return conduit_gfork::import_sqlite(db_path);
}

export fn gfork_conduit_is_loaded() -> bool {
    return conduit_gfork::is_loaded();
}

export fn gfork_conduit_last_status() -> i64 {
    return G_STATUS;
}

export fn gfork_conduit_list_articles(limit: i64, offset: i64, tok: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::render_list(limit, offset, tok, G_RESP);
    return G_RESP[..];
}

export fn gfork_conduit_get_article(slug: const u8[:], tok: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::render_get(slug, tok, G_RESP);
    return G_RESP[..];
}

export fn gfork_conduit_favorite(slug: const u8[:], tok: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::exec_favorite(slug, tok, G_RESP);
    return G_RESP[..];
}

export fn gfork_conduit_add_comment(slug: const u8[:], tok: const u8[:], body: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::exec_comment(slug, tok, body, "", G_RESP);
    return G_RESP[..];
}
