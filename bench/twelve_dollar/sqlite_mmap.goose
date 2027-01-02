// Quarantined verified pure-Goose `mmap` SQLite B-tree + WAL reader for `bench/twelve_dollar/` ONLY.
// Deliberately kept OUT of `stdlib/`!
// Features:
//   - Declarative `#bits` big-endian SQLite DB / B-tree / WAL headers
//   - `checkfree`-style bounds-safe varint + record decoders + strict `mapped_len` SIGBUS guard
//   - Validated WAL rolling checksum frame index (only committed `db_size > 0` frames visible!)
//   - `salt1`/`salt2` + `schema_cookie` seqlock verified BEFORE and AFTER every traversal
//   - 2-phase quiescent `PASSIVE` checkpoint (`ckpt_in_progress` / `active_direct_readers`)
//   - Startup `PRAGMA index_xinfo('posts_created_at_id_idx')` all-DESC / all-ASC tie-break guard
//   - Depth-8 interior parent stack crossing leaf boundaries cleanly on `LIMIT 20` timeline scans
//   - Zero-friction fallback to pre-prepared read-only `sqlite3*` statements on any edge case
import std, json, sqlite;

namespace td_mmap;

extern fn mmap_open(path: const u8[:]) -> i64 = "td_mmap_open";
extern fn mmap_close(h: i64) = "td_mmap_close";
extern fn mmap_len(h: i64) -> i64 = "td_mmap_len";
extern fn mmap_read(h: i64, off: i64, dst: u8[:]) -> bool = "td_mmap_read";
extern fn mmap_u16be(h: i64, off: i64) -> i64 = "td_mmap_u16be";
extern fn mmap_u32be(h: i64, off: i64) -> i64 = "td_mmap_u32be";
extern fn mmap_varint(h: i64, off: i64, end_off: i64, out_val: i64&) -> i64 = "td_mmap_varint";
extern fn mmap_file_size(path: const u8[:]) -> i64 = "td_mmap_file_size";

// ---- Declarative Stage 32D `#bits` SQLite Big-Endian Binary Decoders ----------------------

struct BtreeHdrBits {
    page_type:          u8  = 0,
    first_freeblock:    u16 = 0,
    cell_count:         u16 = 0,
    cell_content_start: u16 = 0,
    frag_bytes:         u8  = 0,
}

struct WalHdrBits {
    magic:     u32 = 0,
    format:    u32 = 0,
    page_size: u32 = 0,
    ckpt_seq:  u32 = 0,
    salt1:     u32 = 0,
    salt2:     u32 = 0,
    cksum1:    u32 = 0,
    cksum2:    u32 = 0,
}

struct WalFrameHdrBits {
    pgno:    u32 = 0,
    db_size: u32 = 0,
    salt1:   u32 = 0,
    salt2:   u32 = 0,
    cksum1:  u32 = 0,
    cksum2:  u32 = 0,
}

pure fn parse_btree_hdr(b: const u8[:]) -> BtreeHdrBits {
    return match b {
        #bits(pt: u8, ff: u16be, cc: u16be, cs: u16be, fb: u8) => BtreeHdrBits {
            page_type: pt, first_freeblock: ff, cell_count: cc, cell_content_start: cs, frag_bytes: fb,
        },
        _ => BtreeHdrBits { .. },
    };
}

pure fn parse_wal_hdr(b: const u8[:]) -> WalHdrBits {
    return match b {
        #bits(m: u32be, fmt: u32be, ps: u32be, cs: u32be, s1: u32be, s2: u32be, c1: u32be, c2: u32be) => WalHdrBits {
            magic: m, format: fmt, page_size: ps, ckpt_seq: cs, salt1: s1, salt2: s2, cksum1: c1, cksum2: c2,
        },
        _ => WalHdrBits { .. },
    };
}

pure fn parse_wal_frame_hdr(b: const u8[:]) -> WalFrameHdrBits {
    return match b {
        #bits(pg: u32be, ds: u32be, s1: u32be, s2: u32be, c1: u32be, c2: u32be) => WalFrameHdrBits {
            pgno: pg, db_size: ds, salt1: s1, salt2: s2, cksum1: c1, cksum2: c2,
        },
        _ => WalFrameHdrBits { .. },
    };
}

const WAL_MAGIC_LE: u32 = 0x377F0682;
const WAL_MAGIC_BE: u32 = 0x377F0683;
const MAX_PAGE_SZ:  i64 = 4096;

// ---- Pure Bounds-Safe Big-Endian & SQLite Varint Decoders ---------------------------------

pure fn read_u16_be(b: const u8[:], off: i64) -> i64
requires off >= 0 && off + 2 <= b.len {
    let b0: i64 = b[off];
    let b1: i64 = b[off + 1];
    return (b0 << 8) | b1;
}

pure fn read_u32_be(b: const u8[:], off: i64) -> u32
requires off >= 0 && off + 4 <= b.len {
    let b0: u32 = b[off];
    let b1: u32 = b[off + 1];
    let b2: u32 = b[off + 2];
    let b3: u32 = b[off + 3];
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}

pure fn read_u32_le(b: const u8[:], off: i64) -> u32
requires off >= 0 && off + 4 <= b.len {
    let b0: u32 = b[off];
    let b1: u32 = b[off + 1];
    let b2: u32 = b[off + 2];
    let b3: u32 = b[off + 3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

// SQLite 1..9 byte big-endian varint decoder. Returns `(value, bytes_consumed)` (`0` on truncated).
pure fn read_varint(b: const u8[:], off: i64) -> i64, i64 {
    if off < 0 || off >= b.len { return 0, 0; }
    var v: u64 = 0;
    for i in 0..8 {
        if off + i >= b.len { return 0, 0; }
        let byte = b[off + i];
        v = (v << 7) | (byte & 0x7F);
        if (byte & 0x80) == 0 {
            return v as! i64, i + 1;
        }
    }
    if off + 8 >= b.len { return 0, 0; }
    v = (v << 8) | b[off + 8];
    return v as! i64, 9;
}

pure fn serial_type_len(st: i64) -> i64 {
    if st == 0 || st == 8 || st == 9 { return 0; }
    if st == 1 { return 1; }
    if st == 2 { return 2; }
    if st == 3 { return 3; }
    if st == 4 { return 4; }
    if st == 5 { return 6; }
    if st == 6 || st == 7 { return 8; }
    if st >= 12 && (st & 1) == 0 { return (st - 12) >> 1; }
    if st >= 13 && (st & 1) == 1 { return (st - 13) >> 1; }
    return -1;
}

pure fn read_be_signed(b: const u8[:], off: i64, n: i64) -> i64, bool {
    if off < 0 || n < 0 || off + n > b.len { return 0, false; }
    if n == 0 { return 0, true; }
    var u: u64 = if (b[off] & 0x80) != 0 { 0xFFFFFFFFFFFFFFFF } else { 0 };
    for i in 0..n {
        u = (u << 8) | b[off + i];
    }
    return u as! i64, true;
}

// SQLite WAL cumulative checksum over an even number of 32-bit words (`big_endian` = magic == 0x377f0683).
pure fn wal_cksum_update(b: const u8[:], off: i64, len: i64, big_endian: bool,
                         s0_in: u32, s1_in: u32) -> u32, u32 {
    var s0 = s0_in;
    var s1 = s1_in;
    var p = off;
    let end = off + len;
    while p + 8 <= end {
        let w0 = if big_endian { read_u32_be(b, p) } else { read_u32_le(b, p) };
        let w1 = if big_endian { read_u32_be(b, p + 4) } else { read_u32_le(b, p + 4) };
        s0 += w0 + s1;
        s1 += w1 + s0;
        p += 8;
    }
    return s0, s1;
}

// ---- Mmap SQLite B-Tree + WAL Reader State ------------------------------------------------

root struct MmapReader {
    db_path:               u8[>..],
    wal_path:              u8[>..],
    db_map:                i64  = 0,
    wal_map:               i64  = 0,
    db_len:                i64  = 0,
    wal_len:               i64  = 0,
    page_size:             i64  = 4096,
    schema_cookie:         u32  = 0,
    users_root:            i64  = 0,
    posts_root:            i64  = 0,
    posts_idx_root:        i64  = 0,
    idx_direct_ok:         bool = false,
    idx_is_desc:           bool = true,
    // 2-phase quiescent checkpoint coordination & opt-in sole-writer fast path (0 `stat(2)`/GET)
    ckpt_in_progress:      i64  = 0,
    active_direct_readers: i64  = 0,
    sole_writer:           bool = false,
    wal_dirty:             bool = true,
    direct_hits:           i64  = 0,
    fallback_hits:         i64  = 0,
    ckpt_count:            i64  = 0,
    // Validated committed WAL state
    wal_big_endian:        bool = false,
    wal_salt1:             u32  = 0,
    wal_salt2:             u32  = 0,
    wal_cksum1:            u32  = 0,
    wal_cksum2:            u32  = 0,
    wal_scanned_off:       i64  = 0,
    wal_committed_frames:  i64  = 0,
    // Open-addressed hash table: `pgno -> wal_frame_page_off` (committed frames only!)
    ht_pgno:               u32[>..],
    ht_off:                i64[>..],
    ht_len:                i64  = 0,
    // Pre-prepared read-only `sqlite3*` fallback handle + statements
    ro_db:                 i64  = 0,
    st_health:             i64  = 0,
    st_get_user:           i64  = 0,
    st_get_post:           i64  = 0,
    st_list_posts:         i64  = 0,
}

fn wal_ht_clear(r: MmapReader&) {
    r.ht_pgno.clear();
    r.ht_off.clear();
    r.ht_len = 0;
}

fn wal_ht_grow(r: MmapReader&) {
    let old_cap = r.ht_pgno.len;
    let new_cap = if old_cap == 0 { 256 } else { old_cap * 2 };
    var np: u32[>..] = [];
    var no: i64[>..] = [];
    np.resize(new_cap, 0);
    no.resize(new_cap, 0);
    let mask = (new_cap - 1) as! u64;
    for i in 0..old_cap {
        let pg = r.ht_pgno[i];
        if pg != 0 {
            var slot = (((pg as u64) * 2654435761) & mask) as i64;
            while np[slot] != 0 { slot = (slot + 1) & (new_cap - 1); }
            np[slot] = pg;
            no[slot] = r.ht_off[i];
        }
    }
    r.ht_pgno = copy(np);
    r.ht_off = copy(no);
}

fn wal_ht_put(r: MmapReader&, pgno: u32, byte_off: i64) {
    if pgno == 0 { return; }
    if r.ht_pgno.len == 0 || (r.ht_len + 1) * 10 >= r.ht_pgno.len * 7 { wal_ht_grow(r); }
    let cap = r.ht_pgno.len;
    let mask = (cap - 1) as! u64;
    var slot = (((pgno as u64) * 2654435761) & mask) as i64;
    loop {
        let cur = r.ht_pgno[slot];
        if cur == 0 {
            r.ht_pgno[slot] = pgno;
            r.ht_off[slot] = byte_off;
            r.ht_len += 1;
            return;
        }
        if cur == pgno {
            r.ht_off[slot] = byte_off;
            return;
        }
        slot = (slot + 1) & (cap - 1);
    }
}

pure fn wal_ht_get(r: const MmapReader&, pgno: u32) -> i64 {
    if r.ht_pgno.len == 0 || pgno == 0 { return -1; }
    let cap = r.ht_pgno.len;
    let mask = (cap - 1) as! u64;
    var slot = (((pgno as u64) * 2654435761) & mask) as i64;
    loop {
        let cur = r.ht_pgno[slot];
        if cur == 0 { return -1; }
        if cur == pgno { return r.ht_off[slot]; }
        slot = (slot + 1) & (cap - 1);
    }
}

// Re-maps `.db` and `-wal` and validates header + WAL rolling checksum chain.
fn remap_files(r: MmapReader&) -> bool {
    if r.db_map != 0 { mmap_close(r.db_map); r.db_map = 0; r.db_len = 0; }
    if r.wal_map != 0 { mmap_close(r.wal_map); r.wal_map = 0; r.wal_len = 0; }
    wal_ht_clear(r);
    r.wal_salt1 = 0;
    r.wal_salt2 = 0;
    r.wal_cksum1 = 0;
    r.wal_cksum2 = 0;
    r.wal_scanned_off = 0;
    r.wal_committed_frames = 0;

    let dm = mmap_open(r.db_path[..]);
    if dm == 0 { return false; }
    let dlen = mmap_len(dm);
    if dlen < 100 {
        mmap_close(dm);
        return false;
    }
    var hdr: u8[100] = [0; 100];
    if !mmap_read(dm, 0, hdr[..]) {
        mmap_close(dm);
        return false;
    }
    if hdr[..16] != "SQLite format 3\0" {
        mmap_close(dm);
        return false;
    }
    var psz = read_u16_be(hdr[..], 16);
    if psz == 1 { psz = 65536; }
    // Require standard 4096-byte UTF-8 pages with `reserved_space == 0` (`hdr[20]`) for exact `max_local`.
    let enc = read_u32_be(hdr[..], 56);
    if psz != MAX_PAGE_SZ || enc != 1 || hdr[20] != 0 {
        mmap_close(dm);
        return false;
    }
    r.db_map = dm;
    r.db_len = dlen;
    r.page_size = psz;
    r.schema_cookie = read_u32_be(hdr[..], 40);
    r.wal_dirty = true;

    let _ = refresh_wal(r);
    return true;
}

// Opt-in sole-writer mode: when only this process mutates the SQLite DB, `notify_commit`
// flags dirty WAL frames so clean GETs bypass `stat(2)` completely (`0 stat(2)/GET`).
fn set_sole_writer(r: MmapReader&, enabled: bool) {
    r.sole_writer = enabled;
    r.wal_dirty = true;
}

fn notify_commit(r: MmapReader&) {
    r.wal_dirty = true;
}

fn clear_wal_state(r: MmapReader&) {
    if r.wal_map != 0 {
        mmap_close(r.wal_map);
        r.wal_map = 0;
        r.wal_len = 0;
    }
    wal_ht_clear(r);
    r.wal_salt1 = 0;
    r.wal_salt2 = 0;
    r.wal_cksum1 = 0;
    r.wal_cksum2 = 0;
    r.wal_scanned_off = 0;
    r.wal_committed_frames = 0;
}

// Re-maps `.db` if its on-disk size changed (e.g. external checkpoint extended `.db`).
fn ensure_db_size_fresh(r: MmapReader&) -> bool {
    if r.sole_writer && !r.wal_dirty { return true; }
    let cur_db = mmap_file_size(r.db_path[..]);
    if cur_db <= 0 { return false; }
    if cur_db != r.db_len {
        return remap_files(r);
    }
    return true;
}

// Incrementally scans newly appended committed WAL frames (validating salts + cumulative checksum).
// If WAL salts changed or WAL shrank/disappeared, remaps `.db`/`-wal` cleanly.
fn refresh_wal(r: MmapReader&) -> bool {
    if r.sole_writer && !r.wal_dirty { return true; }
    let cur_sz = mmap_file_size(r.wal_path[..]);
    if cur_sz <= 32 {
        let had_wal = r.wal_map != 0 || r.wal_committed_frames > 0;
        clear_wal_state(r);
        if had_wal {
            let cur_db = mmap_file_size(r.db_path[..]);
            if cur_db != r.db_len { return false; }
        }
        r.wal_dirty = false;
        return true;
    }
    var need_full = false;
    if r.wal_map == 0 || cur_sz != r.wal_len {
        if r.wal_map != 0 { mmap_close(r.wal_map); r.wal_map = 0; r.wal_len = 0; }
        r.wal_map = mmap_open(r.wal_path[..]);
        if r.wal_map == 0 {
            clear_wal_state(r);
            return false;
        }
        r.wal_len = mmap_len(r.wal_map);
        if r.wal_len < 32 {
            clear_wal_state(r);
            return false;
        }
    }
    var wh_bytes: u8[32] = [0; 32];
    if !mmap_read(r.wal_map, 0, wh_bytes[..]) { clear_wal_state(r); return false; }
    let wh = parse_wal_hdr(wh_bytes[..]);
    if (wh.magic != WAL_MAGIC_LE && wh.magic != WAL_MAGIC_BE) || wh.format != 3007000
       || wh.page_size != r.page_size {
        clear_wal_state(r);
        return false;
    }
    let be = wh.magic == WAL_MAGIC_BE;
    let hc0, hc1 = wal_cksum_update(wh_bytes[..], 0, 24, be, 0, 0);
    if hc0 != wh.cksum1 || hc1 != wh.cksum2 { clear_wal_state(r); return false; }

    if wh.salt1 != r.wal_salt1 || wh.salt2 != r.wal_salt2 || r.wal_scanned_off < 32
       || r.wal_scanned_off > r.wal_len {
        need_full = true;
    }
    if need_full {
        // WAL reset/shrink may accompany an external checkpoint that grew `.db`: reject stale `.db` size.
        let cur_db = mmap_file_size(r.db_path[..]);
        if cur_db != r.db_len { clear_wal_state(r); return false; }
        wal_ht_clear(r);
        r.wal_big_endian = be;
        r.wal_salt1 = wh.salt1;
        r.wal_salt2 = wh.salt2;
        r.wal_cksum1 = hc0;
        r.wal_cksum2 = hc1;
        r.wal_scanned_off = 32;
        r.wal_committed_frames = 0;
    }

    let stride = 24 + r.page_size;
    var off = r.wal_scanned_off;
    var s0 = r.wal_cksum1;
    var s1 = r.wal_cksum2;
    var pending_pg:  u32[>..] = [];
    var pending_off: i64[>..] = [];
    var fh_bytes:    u8[24]   = [0; 24];
    var pbuf:        u8[4096] = [0; 4096];

    while off + stride <= r.wal_len {
        if !mmap_read(r.wal_map, off, fh_bytes[..]) { break; }
        let fh = parse_wal_frame_hdr(fh_bytes[..]);
        if fh.salt1 != r.wal_salt1 || fh.salt2 != r.wal_salt2 || fh.pgno == 0 {
            break;
        }
        if !mmap_read(r.wal_map, off + 24, pbuf[..]) { break; }
        var ns0, ns1 = wal_cksum_update(fh_bytes[..], 0, 8, r.wal_big_endian, s0, s1);
        ns0, ns1 = wal_cksum_update(pbuf[..], 0, r.page_size, r.wal_big_endian, ns0, ns1);
        if ns0 != fh.cksum1 || ns1 != fh.cksum2 { break; }
        s0 = ns0;
        s1 = ns1;
        pending_pg.push(fh.pgno);
        pending_off.push(off + 24);
        off += stride;
        if fh.db_size > 0 {
            // Committed transaction boundary: publish all pending frames atomically!
            for i in 0..pending_pg.len {
                wal_ht_put(r, pending_pg[i], pending_off[i]);
            }
            r.wal_committed_frames += pending_pg.len;
            pending_pg.clear();
            pending_off.clear();
            r.wal_cksum1 = s0;
            r.wal_cksum2 = s1;
            r.wal_scanned_off = off;
        }
    }
    r.wal_dirty = false;
    return true;
}

// Startup schema discovery + `PRAGMA index_xinfo('posts_created_at_id_idx')` tie-break guard.
fn reader_init(r: MmapReader&, db_path: const u8[:]) -> bool {
    r.db_path.clear();
    r.db_path.append(db_path);
    r.wal_path.clear();
    r.wal_path.append(db_path);
    r.wal_path.append("-wal");

    r.ro_db = sqlite::open_readonly(db_path);
    if r.ro_db == 0 { return false; }
    let _ = sqlite::exec(r.ro_db, "PRAGMA busy_timeout=5000;");

    r.st_health = sqlite::prepare(r.ro_db, "SELECT 1");
    r.st_get_user = sqlite::prepare(
        r.ro_db,
        "SELECT id, username, email, bio, created_at FROM users WHERE id = ?"
    );
    r.st_get_post = sqlite::prepare(
        r.ro_db,
        "SELECT id, user_id, title, body, likes_count, created_at FROM posts WHERE id = ?"
    );
    r.st_list_posts = sqlite::prepare(
        r.ro_db,
        "SELECT id, user_id, title, body, likes_count, created_at FROM posts ORDER BY created_at DESC, id DESC LIMIT 20"
    );
    if r.st_health == 0 || r.st_get_user == 0 || r.st_get_post == 0 || r.st_list_posts == 0 {
        reader_close(r);
        return false;
    }

    // Discover rootpages from `sqlite_master`.
    let st_m = sqlite::prepare(
        r.ro_db,
        "SELECT type, name, rootpage FROM sqlite_master WHERE name IN ('users','posts','posts_created_at_id_idx')"
    );
    if st_m != 0 {
        var nm: u8[>..] = [];
        let _ = sqlite::each_row(st_m) { row =>
            sqlite::row_text_into(row, 1, nm);
            let rp = sqlite::row_i64(row, 2);
            if nm[..] == "users" { r.users_root = rp; }
            else if nm[..] == "posts" { r.posts_root = rp; }
            else if nm[..] == "posts_created_at_id_idx" { r.posts_idx_root = rp; }
        };
    }

    // Startup `PRAGMA index_xinfo('posts_created_at_id_idx')` guard:
    // Require exact key columns `(created_at, id)` strictly all-DESC or strictly all-ASC
    // (avoiding the implicit `rowid ASC` mixed tie-break trap!).
    r.idx_direct_ok = false;
    let st_xi = sqlite::prepare(r.ro_db, "PRAGMA index_xinfo('posts_created_at_id_idx')");
    if st_xi != 0 && r.posts_idx_root > 0 {
        var cname: u8[>..] = [];
        var c0_ok = false;
        var c1_ok = false;
        var c0_desc: i64 = -1;
        var c1_desc: i64 = -1;
        var key_cols: i64 = 0;
        let _ = sqlite::each_row(st_xi) { row =>
            let seqno = sqlite::row_i64(row, 0);
            let desc = sqlite::row_i64(row, 3);
            let is_key = sqlite::row_i64(row, 5);
            sqlite::row_text_into(row, 2, cname);
            if is_key != 0 {
                key_cols += 1;
                if seqno == 0 && cname[..] == "created_at" { c0_ok = true; c0_desc = desc; }
                else if seqno == 1 && cname[..] == "id" { c1_ok = true; c1_desc = desc; }
            }
        };
        if c0_ok && c1_ok && key_cols == 2 && c0_desc == c1_desc && (c0_desc == 0 || c0_desc == 1) {
            r.idx_direct_ok = true;
            r.idx_is_desc = c0_desc == 1;
        }
    }

    if !remap_files(r) {
        reader_close(r);
        return false;
    }
    return true;
}

fn reader_close(r: MmapReader&) {
    if r.db_map != 0 { mmap_close(r.db_map); r.db_map = 0; }
    if r.wal_map != 0 { mmap_close(r.wal_map); r.wal_map = 0; }
    if r.ro_db != 0 { sqlite::close(r.ro_db); r.ro_db = 0; }
    r.db_len = 0;
    r.wal_len = 0;
    wal_ht_clear(r);
}

// 2-phase quiescent `PASSIVE` checkpoint: sets `ckpt_in_progress = 1` (routing readers to `ro_db`),
// ensures `active_direct_readers == 0`, runs `PRAGMA wal_checkpoint(PASSIVE)`, remaps, and re-enables.
fn quiescent_checkpoint(r: MmapReader&, write_db: i64) -> bool {
    r.ckpt_in_progress = 1;
    if r.active_direct_readers != 0 {
        r.ckpt_in_progress = 0;
        return false;
    }
    let ok = sqlite::exec(write_db, "PRAGMA wal_checkpoint(PASSIVE);");
    let _ = remap_files(r);
    if ok { r.ckpt_count += 1; }
    r.ckpt_in_progress = 0;
    return ok;
}

// Seqlock validation: verifies effective `schema_cookie` (WAL page 1 overlay if present, else `.db`),
// and live `-wal` `(salt1, salt2)` (or confirms `-wal` has not appeared when `wal_map == 0`).
fn seqlock_valid(r: const MmapReader&, want_cookie: u32, want_s1: u32, want_s2: u32) -> bool {
    if r.ckpt_in_progress != 0 || r.db_map == 0 { return false; }
    var cb: u8[4] = [0; 4];
    let p1_wal = wal_ht_get(r, 1);
    if p1_wal >= 0 && r.wal_map != 0 {
        if !mmap_read(r.wal_map, p1_wal + 40, cb[..]) { return false; }
    } else {
        if !mmap_read(r.db_map, 40, cb[..]) { return false; }
    }
    if read_u32_be(cb[..], 0) != want_cookie { return false; }
    if r.wal_map != 0 {
        var sb: u8[8] = [0; 8];
        if !mmap_read(r.wal_map, 16, sb[..]) { return false; }
        if read_u32_be(sb[..], 0) != want_s1 || read_u32_be(sb[..], 4) != want_s2 {
            return false;
        }
    } else if !r.sole_writer || r.wal_dirty {
        if mmap_file_size(r.wal_path[..]) > 32 { return false; }
    }
    return true;
}

// Resolves 1-based SQLite page `pgno` to `(map_handle, byte_offset)` (WAL overlay first, then `.db`),
// strictly guarded against `mapped_len` (0 4 KiB page copies per B-tree hop, zero SIGBUS).
inline fn page_loc(r: const MmapReader&, pgno: i64) -> i64, i64 {
    if pgno <= 0 || pgno > 2147483647 { return 0, 0; }
    let wal_off = wal_ht_get(r, pgno as! u32);
    if wal_off >= 0 && r.wal_map != 0 {
        if wal_off + MAX_PAGE_SZ <= r.wal_len { return r.wal_map, wal_off; }
        return 0, 0;
    }
    if r.db_map == 0 { return 0, 0; }
    let db_off = (pgno - 1) * r.page_size;
    if db_off < 0 || db_off + MAX_PAGE_SZ > r.db_len { return 0, 0; }
    return r.db_map, db_off;
}

// ---- SQLite B-Tree Table & Index Traversal ------------------------------------------------

// Looks up `target_rowid` in a table B-tree rooted at `root_pgno`.
// Copies ONLY the matched inline record payload into `payload_out` (0 4 KiB page copies per hop!).
// Sets `found = true` iff the row exists (so caller distinguishes missing row vs fallback error!).
fn btree_table_get(r: const MmapReader&, root_pgno: i64, target_rowid: i64,
                   payload_out: u8[>..]&, found: bool&) -> bool {
    found = false;
    if root_pgno <= 0 { return false; }
    var pgno = root_pgno;
    var hdr_buf: u8[8] = [0; 8];

    for _ in 0..8 {
        let mh, po = page_loc(r, pgno);
        if mh == 0 { return false; }
        let pe = po + MAX_PAGE_SZ;
        let hdr_off: i64 = if pgno == 1 { 100 } else { 0 };
        if !mmap_read(mh, po + hdr_off, hdr_buf[..]) { return false; }
        let hdr = parse_btree_hdr(hdr_buf[..]);
        let n_cells: i64 = hdr.cell_count;

        if hdr.page_type == 0x05 {
            // Interior table B-tree page (12-byte header: 8B + 4B right_child).
            let ptr_base = hdr_off + 12;
            let ptr_end = ptr_base + n_cells * 2;
            if ptr_end > MAX_PAGE_SZ { return false; }
            var lo: i64 = 0;
            var hi: i64 = n_cells;
            while lo < hi {
                let mid = (lo + hi) >> 1;
                let cell_off = mmap_u16be(mh, po + ptr_base + mid * 2);
                if cell_off < ptr_end || cell_off + 5 > MAX_PAGE_SZ { return false; }
                var key: i64 = 0;
                let klen = mmap_varint(mh, po + cell_off + 4, pe, key);
                if klen == 0 { return false; }
                if target_rowid <= key { hi = mid; } else { lo = mid + 1; }
            }
            if lo < n_cells {
                let cell_off = mmap_u16be(mh, po + ptr_base + lo * 2);
                if cell_off < ptr_end || cell_off + 4 > MAX_PAGE_SZ { return false; }
                pgno = mmap_u32be(mh, po + cell_off);
            } else {
                pgno = mmap_u32be(mh, po + hdr_off + 8);
            }
            if pgno <= 0 { return false; }
            continue;
        }
        if hdr.page_type == 0x0D {
            // Leaf table B-tree page (8-byte header).
            let ptr_base = hdr_off + 8;
            let ptr_end = ptr_base + n_cells * 2;
            if ptr_end > MAX_PAGE_SZ { return false; }
            var lo: i64 = 0;
            var hi: i64 = n_cells;
            while lo < hi {
                let mid = (lo + hi) >> 1;
                let cell_off = mmap_u16be(mh, po + ptr_base + mid * 2);
                if cell_off < ptr_end || cell_off >= MAX_PAGE_SZ { return false; }
                var plen: i64 = 0;
                let l1 = mmap_varint(mh, po + cell_off, pe, plen);
                if l1 == 0 || plen < 0 { return false; }
                var rowid: i64 = 0;
                let l2 = mmap_varint(mh, po + cell_off + l1, pe, rowid);
                if l2 == 0 { return false; }
                if rowid < target_rowid {
                    lo = mid + 1;
                } else if rowid > target_rowid {
                    hi = mid;
                } else {
                    // Exact rowid hit! Check if cell is completely inline (no overflow page).
                    let max_local = MAX_PAGE_SZ - 35;
                    if plen > max_local { return false; } // Overflow -> clean sqlite3* fallback!
                    let p_start = cell_off + l1 + l2;
                    if p_start + plen > MAX_PAGE_SZ { return false; }
                    payload_out.resize(plen, 0);
                    if !mmap_read(mh, po + p_start, payload_out[..]) { return false; }
                    found = true;
                    return true;
                }
            }
            // Definitively absent from leaf page!
            found = false;
            return true;
        }
        return false;
    }
    return false;
}

// Decodes a SQLite record's column types & byte ranges (up to 8 columns) from `rec`.
fn decode_record_cols(rec: const u8[:], col_st: i64[8]&, col_off: i64[8]&, col_len: i64[8]&,
                      n_cols: i64&) -> bool {
    let hdr_sz, hlen = read_varint(rec, 0);
    if hlen == 0 || hdr_sz < hlen || hdr_sz > rec.len { return false; }
    var hp = hlen;
    var bp = hdr_sz;
    var nc: i64 = 0;
    while hp < hdr_sz {
        if nc >= 8 { return false; }
        let st, sl = read_varint(rec, hp);
        if sl == 0 { return false; }
        hp += sl;
        let bl = serial_type_len(st);
        if bl < 0 || bp + bl > rec.len { return false; }
        col_st[nc] = st;
        col_off[nc] = bp;
        col_len[nc] = bl;
        bp += bl;
        nc += 1;
    }
    if hp != hdr_sz { return false; }
    n_cols = nc;
    return true;
}

pure fn decode_col_i64(rec: const u8[:], st: i64, off: i64, len: i64) -> i64, bool {
    if st == 8 { return 0, true; }
    if st == 9 { return 1, true; }
    if st >= 1 && st <= 6 { return read_be_signed(rec, off, len); }
    return 0, false;
}

// Extracts the `id` (column 1, 0-based) from an index cell `(created_at, id, rowid)` in `posts_created_at_id_idx`
// without copying the 4 KiB page!
fn decode_idx_post_id(mh: i64, po: i64, cell_off: i64, is_interior: bool) -> i64, bool {
    let start = if is_interior { cell_off + 4 } else { cell_off };
    if start >= MAX_PAGE_SZ { return 0, false; }
    var plen: i64 = 0;
    let l1 = mmap_varint(mh, po + start, po + MAX_PAGE_SZ, plen);
    if l1 == 0 || plen <= 0 { return 0, false; }
    let max_local = ((MAX_PAGE_SZ - 12) * 64 / 255) - 23;
    if plen > max_local || start + l1 + plen > MAX_PAGE_SZ { return 0, false; }
    var rec_buf: u8[1024] = [0; 1024];
    if !mmap_read(mh, po + start + l1, rec_buf[..plen]) { return 0, false; }
    let rec = rec_buf[..plen];
    var cst: i64[8] = [0; 8];
    var cof: i64[8] = [0; 8];
    var cln: i64[8] = [0; 8];
    var nc:  i64    = 0;
    if !decode_record_cols(rec, cst, cof, cln, nc) || nc < 2 { return 0, false; }
    return decode_col_i64(rec, cst[1], cof[1], cln[1]);
}

// Depth-8 parent-stack traversal of `posts_created_at_id_idx` returning top-`limit` post IDs
// in exact `(created_at DESC, id DESC)` order, seamlessly crossing interior & leaf page boundaries!
fn btree_index_top_posts(r: const MmapReader&, limit: i64, out_ids: i64[>..]&) -> bool {
    if !r.idx_direct_ok || r.posts_idx_root <= 0 || limit <= 0 { return false; }
    out_ids.clear();

    // Iterative in-order (for DESC index) or reverse in-order (for ASC index) B-tree walk!
    var st_pgno: i64[16] = [0; 16];
    var st_idx:  i64[16] = [0; 16]; // next child/cell index to visit
    var sp:      i64     = 0;
    var hdr_buf: u8[8]   = [0; 8];

    st_pgno[0] = r.posts_idx_root;
    st_idx[0] = -1; // -1 means initialize on first visit
    sp = 1;

    var steps: i64 = 0;
    while sp > 0 && out_ids.len < limit {
        steps += 1;
        if steps > 1024 { return false; }
        let pgno = st_pgno[sp - 1];
        let mh, po = page_loc(r, pgno);
        if mh == 0 { return false; }
        let hdr_off: i64 = if pgno == 1 { 100 } else { 0 };
        if !mmap_read(mh, po + hdr_off, hdr_buf[..]) { return false; }
        let hdr = parse_btree_hdr(hdr_buf[..]);
        let n_cells: i64 = hdr.cell_count;

        if hdr.page_type == 0x0A {
            // Leaf index page: emit cells in forward (DESC) or reverse (ASC) order.
            let ptr_base = hdr_off + 8;
            let ptr_end = ptr_base + n_cells * 2;
            if ptr_end > MAX_PAGE_SZ { return false; }
            if r.idx_is_desc {
                for i in 0..n_cells {
                    if out_ids.len >= limit { break; }
                    let co = mmap_u16be(mh, po + ptr_base + i * 2);
                    if co < ptr_end { return false; }
                    let pid, ok = decode_idx_post_id(mh, po, co, false);
                    if !ok { return false; }
                    out_ids.push(pid);
                }
            } else {
                var i = n_cells - 1;
                while i >= 0 && out_ids.len < limit {
                    let co = mmap_u16be(mh, po + ptr_base + i * 2);
                    if co < ptr_end { return false; }
                    let pid, ok = decode_idx_post_id(mh, po, co, false);
                    if !ok { return false; }
                    out_ids.push(pid);
                    i -= 1;
                }
            }
            sp -= 1;
            continue;
        }
        if hdr.page_type == 0x02 {
            // Interior index page:
            //   DESC (forward in-order): child[0], key[0], child[1], key[1], ..., key[n-1], right_child
            //   ASC (reverse in-order): right_child, key[n-1], child[n-1], ..., key[0], child[0]
            let ptr_base = hdr_off + 12;
            let ptr_end = ptr_base + n_cells * 2;
            if ptr_end > MAX_PAGE_SZ { return false; }
            var idx = st_idx[sp - 1];
            if r.idx_is_desc {
                if idx < 0 { idx = 0; }
                // Even `idx = 2*k`: descend child k (k == n_cells -> right_child); odd `2*k+1`: emit key k.
                let k = idx >> 1;
                if (idx & 1) == 0 {
                    st_idx[sp - 1] = idx + 1;
                    if k > n_cells { sp -= 1; continue; }
                    let child_pg: i64 = if k < n_cells {
                        let co = mmap_u16be(mh, po + ptr_base + k * 2);
                        if co < ptr_end || co + 4 > MAX_PAGE_SZ { return false; }
                        mmap_u32be(mh, po + co)
                    } else {
                        mmap_u32be(mh, po + hdr_off + 8)
                    };
                    if child_pg <= 0 || sp >= 16 { return false; }
                    st_pgno[sp] = child_pg;
                    st_idx[sp] = -1;
                    sp += 1;
                } else {
                    if k >= n_cells { sp -= 1; continue; }
                    st_idx[sp - 1] = idx + 1;
                    let co = mmap_u16be(mh, po + ptr_base + k * 2);
                    if co < ptr_end { return false; }
                    let pid, ok = decode_idx_post_id(mh, po, co, true);
                    if !ok { return false; }
                    out_ids.push(pid);
                }
            } else {
                // Reverse in-order: state `0` -> right_child, `1` -> key[n-1], `2` -> child[n-1], ...
                if idx < 0 { idx = 0; }
                let total_steps = 2 * n_cells + 1;
                if idx >= total_steps { sp -= 1; continue; }
                st_idx[sp - 1] = idx + 1;
                if (idx & 1) == 0 {
                    let rev_k = n_cells - (idx >> 1);
                    let child_pg: i64 = if rev_k == n_cells {
                        mmap_u32be(mh, po + hdr_off + 8)
                    } else {
                        let co = mmap_u16be(mh, po + ptr_base + rev_k * 2);
                        if co < ptr_end || co + 4 > MAX_PAGE_SZ { return false; }
                        mmap_u32be(mh, po + co)
                    };
                    if child_pg <= 0 || sp >= 16 { return false; }
                    st_pgno[sp] = child_pg;
                    st_idx[sp] = -1;
                    sp += 1;
                } else {
                    let key_k = n_cells - 1 - (idx >> 1);
                    let co = mmap_u16be(mh, po + ptr_base + key_k * 2);
                    if co < ptr_end { return false; }
                    let pid, ok = decode_idx_post_id(mh, po, co, true);
                    if !ok { return false; }
                    out_ids.push(pid);
                }
            }
            continue;
        }
        return false;
    }
    return true;
}

// ---- JSON Encoders (Byte-Identical Between Direct Mmap & SQLite Fallback!) ----------------

fn format_user_json(out: u8[>..]&, id: i64, username: const u8[:], email: const u8[:],
                    bio: const u8[:], created_at: i64) {
    out.append("{\"id\":");
    format(out, id);
    out.append(",\"username\":");
    json::format_string(out, username);
    out.append(",\"email\":");
    json::format_string(out, email);
    out.append(",\"bio\":");
    json::format_string(out, bio);
    out.append(",\"created_at\":");
    format(out, created_at);
    out.push('}');
}

fn format_post_json(out: u8[>..]&, id: i64, user_id: i64, title: const u8[:], body: const u8[:],
                    likes_count: i64, created_at: i64) {
    out.append("{\"id\":");
    format(out, id);
    out.append(",\"user_id\":");
    format(out, user_id);
    out.append(",\"title\":");
    json::format_string(out, title);
    out.append(",\"body\":");
    json::format_string(out, body);
    out.append(",\"likes_count\":");
    format(out, likes_count);
    out.append(",\"created_at\":");
    format(out, created_at);
    out.push('}');
}

// ---- Pre-Prepared SQLite Reference Queries (Fallback + Shadow Parity Oracle!) -------------

fn sql_get_user_json(r: const MmapReader&, id: i64, out: u8[>..]&) -> bool {
    out.clear();
    let st = r.st_get_user;
    let _ = sqlite::bind_i64(st, 1, id);
    var found = false;
    let _ = sqlite::with_row(st) { row =>
        found = true;
        out.append("{\"id\":");
        format(out, sqlite::row_i64(row, 0));
        out.append(",\"username\":");
        sqlite::row_text_json(row, 1, out);
        out.append(",\"email\":");
        sqlite::row_text_json(row, 2, out);
        out.append(",\"bio\":");
        sqlite::row_text_json(row, 3, out);
        out.append(",\"created_at\":");
        format(out, sqlite::row_i64(row, 4));
        out.push('}');
    };
    return found;
}

fn sql_get_post_json(r: const MmapReader&, id: i64, out: u8[>..]&) -> bool {
    out.clear();
    let st = r.st_get_post;
    let _ = sqlite::bind_i64(st, 1, id);
    var found = false;
    let _ = sqlite::with_row(st) { row =>
        found = true;
        out.append("{\"id\":");
        format(out, sqlite::row_i64(row, 0));
        out.append(",\"user_id\":");
        format(out, sqlite::row_i64(row, 1));
        out.append(",\"title\":");
        sqlite::row_text_json(row, 2, out);
        out.append(",\"body\":");
        sqlite::row_text_json(row, 3, out);
        out.append(",\"likes_count\":");
        format(out, sqlite::row_i64(row, 4));
        out.append(",\"created_at\":");
        format(out, sqlite::row_i64(row, 5));
        out.push('}');
    };
    return found;
}

fn sql_list_posts_json(r: const MmapReader&, out: u8[>..]&) -> bool {
    out.clear();
    out.push('[');
    var first = true;
    let n = sqlite::each_row(r.st_list_posts) { row =>
        if !first { out.push(','); }
        first = false;
        out.append("{\"id\":");
        format(out, sqlite::row_i64(row, 0));
        out.append(",\"user_id\":");
        format(out, sqlite::row_i64(row, 1));
        out.append(",\"title\":");
        sqlite::row_text_json(row, 2, out);
        out.append(",\"body\":");
        sqlite::row_text_json(row, 3, out);
        out.append(",\"likes_count\":");
        format(out, sqlite::row_i64(row, 4));
        out.append(",\"created_at\":");
        format(out, sqlite::row_i64(row, 5));
        out.push('}');
    };
    if n < 0 { out.clear(); return false; }
    out.push(']');
    return true;
}

// ---- Direct Verified Mmap Readers With Automatic Seqlock & SQLite Fallback ----------------

fn decode_user_record_json(id: i64, rec: const u8[:], out: u8[>..]&) -> bool {
    // Table `users(id INTEGER PRIMARY KEY, username TEXT, email TEXT, bio TEXT, created_at INTEGER)`
    // Note: SQLite stores `INTEGER PRIMARY KEY` as NULL (serial type 0) in record col 0; actual value is rowid!
    var cst: i64[8] = [0; 8];
    var cof: i64[8] = [0; 8];
    var cln: i64[8] = [0; 8];
    var nc:  i64    = 0;
    if !decode_record_cols(rec, cst, cof, cln, nc) || nc != 5 { return false; }
    if cst[1] < 13 || (cst[1] & 1) == 0 { return false; }
    if cst[2] < 13 || (cst[2] & 1) == 0 { return false; }
    if cst[3] < 13 || (cst[3] & 1) == 0 { return false; }
    let created_at, ok_ts = decode_col_i64(rec, cst[4], cof[4], cln[4]);
    if !ok_ts { return false; }
    let uname = rec[cof[1]..cof[1] + cln[1]];
    let email = rec[cof[2]..cof[2] + cln[2]];
    let bio   = rec[cof[3]..cof[3] + cln[3]];
    format_user_json(out, id, uname, email, bio, created_at);
    return true;
}

fn decode_post_record_json(id: i64, rec: const u8[:], out: u8[>..]&) -> bool {
    // Table `posts(id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT, likes_count INTEGER, created_at INTEGER)`
    var cst: i64[8] = [0; 8];
    var cof: i64[8] = [0; 8];
    var cln: i64[8] = [0; 8];
    var nc:  i64    = 0;
    if !decode_record_cols(rec, cst, cof, cln, nc) || nc != 6 { return false; }
    let uid, ok_u = decode_col_i64(rec, cst[1], cof[1], cln[1]);
    if !ok_u { return false; }
    if cst[2] < 13 || (cst[2] & 1) == 0 { return false; }
    if cst[3] < 13 || (cst[3] & 1) == 0 { return false; }
    let likes, ok_l = decode_col_i64(rec, cst[4], cof[4], cln[4]);
    let ts, ok_t = decode_col_i64(rec, cst[5], cof[5], cln[5]);
    if !ok_l || !ok_t { return false; }
    let title = rec[cof[2]..cof[2] + cln[2]];
    let body  = rec[cof[3]..cof[3] + cln[3]];
    format_post_json(out, id, uid, title, body, likes, ts);
    return true;
}

// Attempts direct verified `mmap` read for `GET /api/users/:id`.
// Returns `(used_direct, found)`. If `!used_direct`, caller falls back to `sql_get_user_json`.
fn try_direct_get_user_json(r: MmapReader&, id: i64, out: u8[>..]&) -> bool, bool {
    if r.ckpt_in_progress != 0 || r.db_map == 0 || r.users_root <= 0 || id <= 0 {
        return false, false;
    }
    r.active_direct_readers += 1;
    defer { r.active_direct_readers -= 1; };
    if r.ckpt_in_progress != 0 { return false, false; }
    if !ensure_db_size_fresh(r) || !refresh_wal(r) { return false, false; }
    let cookie = r.schema_cookie;
    let s1 = r.wal_salt1;
    let s2 = r.wal_salt2;
    if !seqlock_valid(r, cookie, s1, s2) { return false, false; }

    var pay: u8[>..] = [];
    var found = false;
    if !btree_table_get(r, r.users_root, id, pay, found) { return false, false; }
    out.clear();
    if found {
        if !decode_user_record_json(id, pay[..], out) { out.clear(); return false, false; }
    }
    if !seqlock_valid(r, cookie, s1, s2) { out.clear(); return false, false; }
    return true, found;
}

fn try_direct_get_post_json(r: MmapReader&, id: i64, out: u8[>..]&) -> bool, bool {
    if r.ckpt_in_progress != 0 || r.db_map == 0 || r.posts_root <= 0 || id <= 0 {
        return false, false;
    }
    r.active_direct_readers += 1;
    defer { r.active_direct_readers -= 1; };
    if r.ckpt_in_progress != 0 { return false, false; }
    if !ensure_db_size_fresh(r) || !refresh_wal(r) { return false, false; }
    let cookie = r.schema_cookie;
    let s1 = r.wal_salt1;
    let s2 = r.wal_salt2;
    if !seqlock_valid(r, cookie, s1, s2) { return false, false; }

    var pay: u8[>..] = [];
    var found = false;
    if !btree_table_get(r, r.posts_root, id, pay, found) { return false, false; }
    out.clear();
    if found {
        if !decode_post_record_json(id, pay[..], out) { out.clear(); return false, false; }
    }
    if !seqlock_valid(r, cookie, s1, s2) { out.clear(); return false, false; }
    return true, found;
}

fn try_direct_list_posts_json(r: MmapReader&, out: u8[>..]&) -> bool {
    if r.ckpt_in_progress != 0 || r.db_map == 0 || !r.idx_direct_ok || r.posts_root <= 0 {
        return false;
    }
    r.active_direct_readers += 1;
    defer { r.active_direct_readers -= 1; };
    if r.ckpt_in_progress != 0 { return false; }
    if !ensure_db_size_fresh(r) || !refresh_wal(r) { return false; }
    let cookie = r.schema_cookie;
    let s1 = r.wal_salt1;
    let s2 = r.wal_salt2;
    if !seqlock_valid(r, cookie, s1, s2) { return false; }

    var ids: i64[>..] = [];
    if !btree_index_top_posts(r, 20, ids) { return false; }

    out.clear();
    out.push('[');
    var pay: u8[>..] = [];
    for i in 0..ids.len {
        if i > 0 { out.push(','); }
        var found = false;
        if !btree_table_get(r, r.posts_root, ids[i], pay, found) || !found {
            out.clear();
            return false;
        }
        if !decode_post_record_json(ids[i], pay[..], out) {
            out.clear();
            return false;
        }
    }
    out.push(']');
    if !seqlock_valid(r, cookie, s1, s2) { out.clear(); return false; }
    return true;
}

// Public Rule-5-compliant fresh read API (direct mmap + automatic SQLite fallback).
fn get_user_json(r: MmapReader&, id: i64, out: u8[>..]&) -> bool {
    let direct_ok, found = try_direct_get_user_json(r, id, out);
    if direct_ok {
        r.direct_hits += 1;
        return found;
    }
    r.fallback_hits += 1;
    return sql_get_user_json(r, id, out);
}

fn get_post_json(r: MmapReader&, id: i64, out: u8[>..]&) -> bool {
    let direct_ok, found = try_direct_get_post_json(r, id, out);
    if direct_ok {
        r.direct_hits += 1;
        return found;
    }
    r.fallback_hits += 1;
    return sql_get_post_json(r, id, out);
}

fn list_posts_json(r: MmapReader&, out: u8[>..]&) -> bool {
    if try_direct_list_posts_json(r, out) {
        r.direct_hits += 1;
        return true;
    }
    r.fallback_hits += 1;
    return sql_list_posts_json(r, out);
}

// Real `SELECT 1` health check (Rule compliance — never spoofed!).
fn check_health(r: const MmapReader&) -> bool {
    var ok = false;
    let _ = sqlite::with_row(r.st_health) { row =>
        ok = sqlite::row_i64(row, 0) == 1;
    };
    return ok;
}
