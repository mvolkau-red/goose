// Stage 35C / 53B (`53B-FOURNEAU-GFORK-CABI`): Coarse-Grained Zero-SQL `GforkRecords` Conduit C-ABI Bridge.
//
// Build as a static library for `fourneau-zig + libgfork` & Roc (`roux`):
//   goose build --release --cpu=x86-64-v3 --static-lib --header conduit_gfork.h \
//       bench/fourneau/conduit_bridge.goose -o libconduit_gfork.a
//
// Features:
//   - Single-copy `*_into(out: u8[:]) -> i64` C-ABI (eliminates host-side `@memcpy`; returns `-1` on overflow)
//   - Shared multi-shard durable `GforkCore` `O_DIRECT` WAL actor (`gfork_conduit_open_wal` / `close_wal`)
//     with automatic WAL rotation, commit-before-mutate, and crash recovery replay (delegated to `conduit_gfork`).
import std, conduit_gfork;

var G_RESP:   u8[>..] = [];
var G_STATUS: i64     = 200;

fn main() {
    conduit_gfork::init_wal_queue();
}

export fn gfork_conduit_open_wal(wal_path: const u8[:]) -> bool {
    return conduit_gfork::open_wal(wal_path);
}

export fn gfork_conduit_close_wal() {
    conduit_gfork::close_wal();
}

fn unloaded_reply() -> const u8[:] {
    G_RESP.clear();
    G_RESP.append("{\"errors\":{\"body\":[\"database not loaded\"]}}");
    G_STATUS = 503;
    return G_RESP[..];
}

fn copy_resp_into(out: u8[:]) -> i64 {
    if G_RESP.len > out.len {
        G_STATUS = 500;
        return -1;
    }
    if G_RESP.len > 0 { copy_from(out[..G_RESP.len], G_RESP[..]); }
    return G_RESP.len;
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

fn do_list_articles(limit: i64, offset: i64, tok: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::render_list(limit, offset, tok, G_RESP);
    return G_RESP[..];
}

fn do_get_article(slug: const u8[:], tok: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::render_get(slug, tok, G_RESP);
    return G_RESP[..];
}

fn do_favorite(slug: const u8[:], tok: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::exec_favorite(slug, tok, G_RESP, true);
    return G_RESP[..];
}

fn do_add_comment(slug: const u8[:], tok: const u8[:], body: const u8[:]) -> const u8[:] {
    if !conduit_gfork::is_loaded() { return unloaded_reply(); }
    G_RESP.clear();
    G_STATUS = conduit_gfork::exec_comment(slug, tok, body, "", G_RESP, true);
    return G_RESP[..];
}

export fn gfork_conduit_list_articles(limit: i64, offset: i64, tok: const u8[:]) -> const u8[:] {
    return do_list_articles(limit, offset, tok);
}

export fn gfork_conduit_get_article(slug: const u8[:], tok: const u8[:]) -> const u8[:] {
    return do_get_article(slug, tok);
}

export fn gfork_conduit_favorite(slug: const u8[:], tok: const u8[:]) -> const u8[:] {
    return do_favorite(slug, tok);
}

export fn gfork_conduit_add_comment(slug: const u8[:], tok: const u8[:], body: const u8[:]) -> const u8[:] {
    return do_add_comment(slug, tok, body);
}

export fn gfork_conduit_list_articles_into(limit: i64, offset: i64, tok: const u8[:], out: u8[:]) -> i64 {
    let _ = do_list_articles(limit, offset, tok);
    return copy_resp_into(out);
}

export fn gfork_conduit_get_article_into(slug: const u8[:], tok: const u8[:], out: u8[:]) -> i64 {
    let _ = do_get_article(slug, tok);
    return copy_resp_into(out);
}

export fn gfork_conduit_favorite_into(slug: const u8[:], tok: const u8[:], out: u8[:]) -> i64 {
    let _ = do_favorite(slug, tok);
    return copy_resp_into(out);
}

export fn gfork_conduit_add_comment_into(slug: const u8[:], tok: const u8[:], body: const u8[:], out: u8[:]) -> i64 {
    let _ = do_add_comment(slug, tok, body);
    return copy_resp_into(out);
}
