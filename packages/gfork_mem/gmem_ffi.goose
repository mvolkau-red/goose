// Stage 49C (`47A-47C` Zero-Spawn Embedding): Hosted `--shared --symbol-prefix=gmem_` C ABI Bridge
// Build via:
//   goose build --release --shared --symbol-prefix=gmem_ --header gmem.h packages/gfork_mem/gmem_ffi.goose -o gmem.dll/.so
// Enables ~13 ns/call zero-spawn embedding from C#, Python, TypeScript, Go, Rust, and Neovim!
// Threading contract: single-threaded / externally-synchronized host access to the handle-free
// in-process store (`g_store`); loads `.gfork/mem/store.gfmem` when present in `gmem_open(root)`.
import std, os, fs, blake3;
import gfork_mem;

var g_store: gfork_mem::MemStore = gfork_mem::MemStore { .. };
var g_inited: bool = false;

fn main() {
    gfork_mem::mem_store_init(g_store, "");
    g_inited = true;
}

export fn gmem_version() -> i64 {
    return 4903; // 49.3 (Stage 49C)
}

export fn gmem_open(root: const u8[:]) -> i64 {
    gfork_mem::mem_store_init(g_store, root);
    if root.len > 0 {
        var bp: u8[>..] = [];
        fs::join(bp, root, ".gfork/mem/store.gfmem");
        if file_exists(bp[..]) {
            var raw: u8[>..] = [];
            if !read_file(bp[..], raw) { return 0; }
            var seed: u8[>..] = [];
            format(seed, "gmem-local-v1|", root);
            let key = blake3::hash(seed[..]);
            let t = time_ns() / 1000000;
            let now_ms: u64 = if t > 0 { t as! u64 } else { 1700000000000 };
            let _, ok = gfork_mem::gfmem_import(raw[..], key, g_store, now_ms);
            if !ok { return 0; }
        }
    }
    g_inited = true;
    return 1;
}

export fn gmem_note(tenant_id: u32, title: const u8[:], summary: const u8[:], now_ms: u64) -> i64 {
    if !g_inited {
        gfork_mem::mem_store_init(g_store, "");
        g_inited = true;
    }
    let nid, ok = gfork_mem::mem_put_node(g_store, tenant_id, gfork_mem::TrustTier.UserAuthored,
                                          0, title, summary, summary, 0, 0, now_ms, false);
    return if ok { nid } else { -1 };
}

export fn gmem_recall_count(tenant_id: u32, query: const u8[:], top_k: i64) -> i64 {
    if !g_inited { return 0; }
    var hits: gfork_mem::MemRecallHit[>..] = [];
    return gfork_mem::mem_lexical_recall(g_store, tenant_id, query,
                                         gfork_mem::TrustTier.SessionDraft, top_k, hits);
}

export fn gmem_node_count() -> i64 {
    return if g_inited { g_store.spans.len } else { 0 };
}

export fn gmem_close() -> i64 {
    gfork_mem::mem_store_init(g_store, "");
    g_inited = false;
    return 0;
}
