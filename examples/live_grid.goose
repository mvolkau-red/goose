// Stage 34C Track 3 — Showcase #2: 10,000-User Multiplayer Pixel / Conway Grid (`examples/live_grid.goose`):
//   - Head-to-head showcase vs Datastar Go+NATS JetStream:
//       * `1 ZstdStream + 1 BrotliStream` (+ legacy `GzipStream`) in O(1) compressor RAM for 10,000 mixed tabs!
//       * Fat-morph full HTML grid broadcast (`150:1–250:1+` compression ratio over persistent 64 KiB windows!)
//       * `sealed struct sse::SubRing` slow-client eviction isolating stalled tabs with zero backpressure leak!
//       * Compile-time `#record` + `#policy(read = "public", shared_view = true)` gate (`GridBoard_SHARED_VIEW_SAFE`)!
import std, os, app, comptime, http, sse, zstd, brotli, gzip, sim, gfork_core, gfork_records, gfork_views, gfork_query, spec;

const GRID_W: i64 = 32;
const GRID_H: i64 = 32;
const GRID_N: i64 = 1024;

#record
#policy(read = "public", write = "owner", shared_view = true)
struct GridBoard {
    #pk id:         i64,
        owner_id:   i64,
        tick_count: i64,
}

#view(table = "GridBoard", op = "count")
struct ActiveBoardsView {}

#query(tables = "GridBoard", fields = "tick_count", table_ids = "0", key_eq = "grid/1")
pure fn get_board_tick(boards: const GridBoardTable&, id: i64) -> i64 {
    let br = GridBoard_by_pk(boards, id);
    if br < 0 { return 0; }
    return boards.hot[br].tick_count;
}

#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p(), gfork_query::p(), spec::p()], BUILD_MODE);

@spec::scenario("live_grid_slow_client_isolation", "sim", 4)
fn scen_live_grid_slow_client(ctx: spec::ScenarioCtx&) {
    var stream = sse::SharedStream {};
    let _, e0 = sse::shared_subscribe(stream, "zstd, gzip", 16);
    let _, e1 = sse::shared_subscribe(stream, "zstd, gzip", 65536);
    spec::scenario_given(ctx, "hub", "slow_and_fast_tabs");
    let n_ticks: i64 = 3 + ((ctx.seed % 3) as! i64);
    spec::scenario_when(ctx, "broadcaster", "hub", "push_fat_morph");
    for t in 1..n_ticks + 1 {
        var payload: u8[>..] = [];
        format(payload, "event: grid\ndata: tick=", t, " seed=", ctx.seed, " payload=0123456789abcdef\n\n");
        let _ = sse::shared_broadcast(stream, sse::prove_shared_view(GridBoard_SHARED_VIEW_SAFE), payload[..], t as! u64);
        sse::shared_ack(stream, 1, 65536);
    }
    let _ = spec::scenario_always(ctx, "slow_tab_evicted_fast_healthy", e0 == http::ENC_ZSTD && e1 == http::ENC_ZSTD && stream.evicted == 1 && sse::shared_active_count(stream) == 1);
    spec::scenario_sometimes(ctx, "longer_burst", n_ticks >= 5);
}

fn grid_init_gliders(cells: u8[>..]&) {
    cells.clear();
    cells.resize(GRID_N, 0);
    // Seed 2 gliders so each tick mutates a crisp sparse diff across the 32x32 HTML fat-morph board!
    for g in 0..2 {
        let bx = (g * 16) % GRID_W;
        let by = (g * 16) % GRID_H;
        cells[((by + 0) % GRID_H) * GRID_W + ((bx + 1) % GRID_W)] = 1;
        cells[((by + 1) % GRID_H) * GRID_W + ((bx + 2) % GRID_W)] = 1;
        cells[((by + 2) % GRID_H) * GRID_W + ((bx + 0) % GRID_W)] = 1;
        cells[((by + 2) % GRID_H) * GRID_W + ((bx + 1) % GRID_W)] = 1;
        cells[((by + 2) % GRID_H) * GRID_W + ((bx + 2) % GRID_W)] = 1;
    }
}

fn grid_step(src: const u8[:], dst: u8[>..]&) {
    dst.resize(GRID_N, 0);
    for y in 0..GRID_H {
        let ym = (y + GRID_H - 1) % GRID_H;
        let yp = (y + 1) % GRID_H;
        for x in 0..GRID_W {
            let xm = (x + GRID_W - 1) % GRID_W;
            let xp = (x + 1) % GRID_W;
            let nb: i64 = (src[ym * GRID_W + xm] as i64) + src[ym * GRID_W + x] + src[ym * GRID_W + xp] +
                          src[y * GRID_W + xm] + src[y * GRID_W + xp] +
                          src[yp * GRID_W + xm] + src[yp * GRID_W + x] + src[yp * GRID_W + xp];
            let alive = src[y * GRID_W + x] != 0;
            dst[y * GRID_W + x] = if (alive && (nb == 2 || nb == 3)) || (!alive && nb == 3) { 1 } else { 0 };
        }
    }
}

// Renders the full 32x32 HTML fat-morph fragment (~18 KiB raw HTML per tick -> >150:1 persistent Zstd/Brotli!).
fn render_grid_html(cells: const u8[:], tick: i64, out: u8[>..]&) {
    out.clear();
    format(out, "<div id=\"grid\" data-tick=\"", tick, "\">");
    for i in 0..GRID_N {
        if cells[i] != 0 {
            out.append("<i class=\"c on\"></i>");
        } else {
            out.append("<i class=\"c\"></i>");
        }
    }
    out.append("</div>");
}

fn main() {
    let av = args();
    var n_tabs: i64 = 10000;
    var n_ticks: i64 = 24;
    for i in 1..av.len {
        if av[i] == "--tabs" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v >= 4 { n_tabs = v; }
        } else if av[i] == "--ticks" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v >= 1 { n_ticks = v; }
        }
    }

    var boards = GridBoardTable { .. };
    var bview = ActiveBoardsViewState {};
    let b_row = GridBoard_insert(boards, 1, 1, 0);
    ActiveBoardsView_on_insert(bview, 0);
    assert(b_row == 0 && GridBoard_SHARED_VIEW_SAFE && ActiveBoardsView_SHARED_VIEW_SAFE && get_board_tick_SHARED_VIEW_SAFE);
    assert(ActiveBoardsView_get(bview) == 1 && get_board_tick(boards, 1) == 0);

    var stream = sse::SharedStream {};
    // Register mixed browser tabs: 60% Chrome (`zstd`, at least 1), 35% Safari (`br`), remainder legacy (`gzip`).
    // Tab 0 gets a tiny 256 B `SubRing` cap and never acks -> proves bounded slow-client eviction!
    let n_chrome = max(2, (n_tabs * 60) / 100);
    let n_safari = max(1, (n_tabs * 35) / 100);
    let n_legacy = max(0, n_tabs - n_chrome - n_safari);
    let total_tabs = n_chrome + n_safari + n_legacy;
    for i in 0..n_chrome {
        let cap: i64 = if i == 0 { 256 } else { 65536 };
        let _, enc = sse::shared_subscribe(stream, "zstd, br, gzip", cap);
        assert(enc == http::ENC_ZSTD);
    }
    for _ in 0..n_safari {
        let _, enc = sse::shared_subscribe(stream, "br, gzip", 65536);
        assert(enc == http::ENC_BR);
    }
    for _ in 0..n_legacy {
        let _, enc = sse::shared_subscribe(stream, "gzip", 65536);
        assert(enc == http::ENC_GZIP);
    }

    var cur: u8[>..] = [];
    var nxt: u8[>..] = [];
    grid_init_gliders(cur);
    var html_buf: u8[>..] = [];
    var sse_buf: u8[>..] = [];
    var raw_all: u8[>..] = [];
    var zst_wire: u8[>..] = [];
    zst_wire.append(stream.zst_hdr[..]);

    let t0 = clock_ns();
    for tick in 1..n_ticks + 1 {
        grid_step(cur[..], nxt);
        cur.clear();
        cur.append(nxt[..]);
        boards.hot[b_row].tick_count = tick;
        render_grid_html(cur[..], tick, html_buf);
        sse_buf.clear();
        sse::datastar_patch_elements_lsn(sse_buf, html_buf[..], "#grid", "outer", tick as! u64);
        raw_all.append(sse_buf[..]);
        let _ = sse::shared_broadcast(stream, sse::prove_shared_view(GridBoard_SHARED_VIEW_SAFE), sse_buf[..], tick as! u64);
        zst_wire.append(stream.zst_frame[..]);
        // Fast tabs flush their socket buffers; slow tab #0 never acks and gets evicted!
        for s_idx in 1..total_tabs {
            sse::shared_ack(stream, s_idx, 65536);
        }
    }
    var ztail: u8[>..] = [];
    var btail: u8[>..] = [];
    var gtail: u8[>..] = [];
    sse::shared_finish(stream, ztail, btail, gtail);
    zst_wire.append(ztail[..]);
    let elapsed_ns = max(1, clock_ns() - t0);

    // Verify full persistent Zstd stream decompresses bit-exact to all concatenated SSE ticks!
    var dec: u8[>..] = [];
    let ok_dec = zstd::decompress(zst_wire[..], dec);
    assert(ok_dec && dec[..] == raw_all[..]);
    assert(get_board_tick(boards, 1) == n_ticks);
    var bview_ref = ActiveBoardsViewState {};
    ActiveBoardsView_rebuild(bview_ref, boards);
    assert(ActiveBoardsView_get(bview) == ActiveBoardsView_get(bview_ref));

    // Stage 53B (Pack 4 Reactive): KeyedDeltaRing late-join catchup + ZSetSubHub additive coalescing!
    var dring = sse::KeyedDeltaRing {};
    sse::delta_ring_init(dring, 16);
    var tw: u8[>..] = []; var cu: u8[>..] = []; var cu_lsn: u64 = 0;
    sse::delta_ring_push(dring, n_ticks as! u64, raw_all[0..min(raw_all.len, 256)], tw);
    assert(sse::delta_ring_catchup(dring, 0, cu, cu_lsn, true) && cu_lsn == (n_ticks as! u64) && cu.len > 0);
    var zhub = sse::ZSetSubHub {};
    let _f = sse::zset_hub_subscribe(zhub, 64, 0);
    let _s = sse::zset_hub_subscribe(zhub, 1, 0);
    assert(sse::zset_hub_publish(zhub, 1, 1, n_ticks, n_ticks as! u64, 0) == 2);
    assert(sse::zset_hub_publish(zhub, 1, 1, 1, (n_ticks + 1) as! u64, 0) == 1 && zhub.evictions == 0);
    if n_ticks >= 4 {
        assert(stream.evicted == 1);
        assert(sse::shared_active_count(stream) == total_tabs - 1);
    }

    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    let zst_ratio = if stream.zst_bytes > 0 { (stream.raw_bytes as f64) / stream.zst_bytes } else { 0.0 };
    let br_ratio = if stream.br_bytes > 0 { (stream.raw_bytes as f64) / stream.br_bytes } else { 0.0 };
    let gz_bytes = if n_legacy > 0 { sizeof<gzip::GzipStream> + stream.gz.win.len } else { 0 };
    let comp_kib = ((sizeof<zstd::ZstdStream> + sizeof<brotli::BrotliStream> + stream.zst.win.len + stream.br.win.len + gz_bytes) as f64) / 1024.0;
    let ms = (elapsed_ns as f64) / 1000000.0;
    print("live_grid: PASS tabs=", total_tabs, " ticks=", n_ticks,
          " raw=", stream.raw_bytes, "B zst=", stream.zst_bytes, "B (", zst_ratio, "x)",
          " br=", stream.br_bytes, "B (", br_ratio, "x)",
          " evicted=", stream.evicted, " delivered=", stream.delivered,
          " comp_ram=", comp_kib, "KiB elapsed=", ms, "ms");
}
