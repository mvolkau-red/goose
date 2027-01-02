// Stage 50C (`CP-197a`): `SimPosixFs` Multi-File Crash Consistency Oracle
// (`packages/gfork_cluster/fs_oracle.goose`, 0 C++, flat SoA arena — zero nested resizable structs!).
// Models realistic ext4/XFS/NTFS multi-file crash semantics:
//   - Separate `durable` vs `volatile` inode data slices + committed `dur_size`
//   - `fsync(ino)` vs `fdatasync(ino)` (where size-extending metadata can be dropped on crash unless full `fsync`!)
//   - Separate `durable_dir` vs `volatile_dir` directory entries (`dir_fsync()` required to persist `create`/`rename`/`unlink`!)
//   - Cross-file dirty-buffer reordering (`MANIFEST` written/fsynced before `SST` `fsync` -> dangling `MANIFEST`!)
// Includes built-in 4-mutant oracle verification proving 4/4 real filesystem crash mutants are killed!
namespace fs_oracle;

import std, sim, storage_sim;

struct SimInode {
    id:         i64  = 0,
    alive:      bool = false,
    dur_off:    i64  = 0,
    dur_len:    i64  = 0,
    dur_size:   i64  = 0, // Committed metadata size (`fdatasync` may lag `dur_len` on size extend!)
    vol_off:    i64  = 0,
    vol_len:    i64  = 0,
    dirty_data: bool = false,
    dirty_size: bool = false,
}

struct DirEntry {
    name_off: i64 = 0,
    name_len: i64 = 0,
    inode:    i64 = -1,
}

root struct SimPosixFs {
    inodes:      SimInode[>..] = [],
    dur_dir:     DirEntry[>..] = [],
    vol_dir:     DirEntry[>..] = [],
    name_pool:   u8[>..]       = [],
    data_pool:   u8[>..]       = [],
    dir_dirty:   bool          = false,
    next_id:     i64           = 1,
    // Stage 53B: Direct `GforkCore<SimPosixFs>` `BlockIo` fields (0 wrapper struct!).
    bio_ino:            i64                 = -1,
    bio_cap:            i64                 = 524288,
    bio_writes:         i64                 = 0,
    bio_reads:          i64                 = 0,
    bio_fsyncs:         i64                 = 0,
    bio_dfsyncs:        i64                 = 0,
    // 54A-SIMPLEX-RV-DRIFT: Opt-in `sim::HostileProfile` fault wiring (default OFF = 0% hot tax!).
    hostile:            sim::HostileProfile = sim::hostile_profile_off(),
    hostile_crashes:    i64                 = 0,
    hostile_eio_writes: i64                 = 0,
    hostile_eio_fsyncs: i64                 = 0,
    hostile_clock_jumps: i64                = 0,
}

fn fs_init(fs: SimPosixFs&) {
    fs.inodes.clear();
    fs.dur_dir.clear();
    fs.vol_dir.clear();
    fs.name_pool.clear();
    fs.data_pool.clear();
    fs.dir_dirty = false;
    fs.next_id = 1;
    fs.bio_ino = -1;
    fs.hostile = sim::hostile_profile_off();
    fs.hostile_crashes = 0;
    fs.hostile_eio_writes = 0;
    fs.hostile_eio_fsyncs = 0;
    fs.hostile_clock_jumps = 0;
}

fn dir_find(pool: const u8[:], entries: const DirEntry[:], name: const u8[:]) -> i64 {
    for i in 0..entries.len {
        let e = entries[i];
        if e.name_len == name.len && pool[e.name_off..e.name_off + e.name_len] == name {
            return i;
        }
    }
    return -1;
}

fn dir_set(pool: u8[>..]&, entries: DirEntry[>..]&, name: const u8[:], ino: i64) {
    let idx = dir_find(pool[..], entries[..], name);
    if idx >= 0 {
        entries[idx].inode = ino;
        return;
    }
    let off = pool.len;
    pool.append(name);
    entries.push(DirEntry { name_off: off, name_len: name.len, inode: ino });
}

fn dir_del(pool: const u8[:], entries: DirEntry[>..]&, name: const u8[:]) -> bool {
    let idx = dir_find(pool, entries[..], name);
    if idx < 0 { return false; }
    let last = entries.len - 1;
    if idx < last { entries[idx] = entries[last]; }
    entries.pop();
    return true;
}

// Creates or truncates a file in the volatile directory namespace (NOT durable until `fs_dir_fsync`!).
fn fs_create(fs: SimPosixFs&, name: const u8[:]) -> i64 {
    let ino = fs.inodes.len;
    fs.inodes.push(SimInode { id: fs.next_id, alive: true });
    fs.next_id += 1;
    dir_set(fs.name_pool, fs.vol_dir, name, ino);
    fs.dir_dirty = true;
    return ino;
}

fn fs_open(fs: const SimPosixFs&, name: const u8[:]) -> i64 {
    let idx = dir_find(fs.name_pool[..], fs.vol_dir[..], name);
    if idx < 0 { return -1; }
    return fs.vol_dir[idx].inode;
}

// Writes `data` at `off` into volatile page cache (NOT durable until `fs_fsync`!).
fn fs_pwrite(fs: SimPosixFs&, ino: i64, off: i64, data: const u8[:]) -> bool {
    if ino < 0 || ino >= fs.inodes.len || !fs.inodes[ino].alive || off < 0 ||
       data.len > 0x7fffffffffffffff - off { return false; }
    let cur_len = fs.inodes[ino].vol_len;
    let cur_off = fs.inodes[ino].vol_off;
    let end = off + data.len;
    let new_len = if end > cur_len { end } else { cur_len };
    // P1-7: Reuse existing volatile buffer in-place when detached from durable copy and not growing (avoids O(W * cap) OOM!).
    if cur_off != fs.inodes[ino].dur_off && new_len <= cur_len {
        if data.len > 0 {
            copy_from(fs.data_pool[cur_off + off..cur_off + end], data);
            fs.inodes[ino].dirty_data = true;
        }
        return true;
    }
    let new_off = fs.data_pool.len;
    fs.data_pool.resize(new_off + new_len, 0);
    if cur_len > 0 {
        copy_from(fs.data_pool[new_off..new_off + cur_len], fs.data_pool[cur_off..cur_off + cur_len]);
    }
    if data.len > 0 {
        copy_from(fs.data_pool[new_off + off..new_off + end], data);
        fs.inodes[ino].dirty_data = true;
    }
    if new_len > cur_len {
        fs.inodes[ino].dirty_size = true;
    }
    fs.inodes[ino].vol_off = new_off;
    fs.inodes[ino].vol_len = new_len;
    return true;
}

fn fs_read_all(fs: const SimPosixFs&, name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let ino = fs_open(fs, name);
    if ino < 0 || ino >= fs.inodes.len || !fs.inodes[ino].alive { return false; }
    let n = fs.inodes[ino].vol_len;
    let o = fs.inodes[ino].vol_off;
    if n > 0 { out.append(fs.data_pool[o..o + n]); }
    return true;
}

// Full POSIX `fsync(fd)`: flushes BOTH file data AND inode size/metadata durably!
fn fs_fsync(fs: SimPosixFs&, ino: i64) -> bool {
    if ino < 0 || ino >= fs.inodes.len || !fs.inodes[ino].alive { return false; }
    fs.inodes[ino].dur_off = fs.inodes[ino].vol_off;
    fs.inodes[ino].dur_len = fs.inodes[ino].vol_len;
    fs.inodes[ino].dur_size = fs.inodes[ino].vol_len;
    fs.inodes[ino].dirty_data = false;
    fs.inodes[ino].dirty_size = false;
    return true;
}

// POSIX `fdatasync(fd)`: flushes data blocks, but leaves size-extension metadata potentially dirty
// unless `flush_size_meta == true` (models real Linux ext4/XFS `fdatasync` size-drop crash corner!).
fn fs_fdatasync(fs: SimPosixFs&, ino: i64, flush_size_meta: bool = false) -> bool {
    if ino < 0 || ino >= fs.inodes.len || !fs.inodes[ino].alive { return false; }
    fs.inodes[ino].dur_off = fs.inodes[ino].vol_off;
    fs.inodes[ino].dur_len = fs.inodes[ino].vol_len;
    fs.inodes[ino].dirty_data = false;
    if flush_size_meta {
        fs.inodes[ino].dur_size = fs.inodes[ino].vol_len;
        fs.inodes[ino].dirty_size = false;
    }
    return true;
}

// Atomic POSIX `rename(src, dst)` in volatile directory namespace (requires `fs_dir_fsync` to survive crash!).
fn fs_rename(fs: SimPosixFs&, src: const u8[:], dst: const u8[:]) -> bool {
    let si = dir_find(fs.name_pool[..], fs.vol_dir[..], src);
    if si < 0 { return false; }
    let ino = fs.vol_dir[si].inode;
    let _ = dir_del(fs.name_pool[..], fs.vol_dir, src);
    dir_set(fs.name_pool, fs.vol_dir, dst, ino);
    fs.dir_dirty = true;
    return true;
}

fn fs_unlink(fs: SimPosixFs&, name: const u8[:]) -> bool {
    if !dir_del(fs.name_pool[..], fs.vol_dir, name) { return false; }
    fs.dir_dirty = true;
    return true;
}

// POSIX `fsync(dir_fd)`: commits all pending `create`/`rename`/`unlink` directory mutations durably!
fn fs_dir_fsync(fs: SimPosixFs&) {
    fs.dur_dir.clear();
    for de in fs.vol_dir {
        fs.dur_dir.push(de);
    }
    fs.dir_dirty = false;
}

// Crash recovery oracle: discards ALL un-fsynced page-cache writes, un-dir-fsynced directory entries,
// and (when `drop_dirty_size` is set) truncates each inode back to `dur_size` (catching `fdatasync` bugs!).
fn fs_crash_recover(src: const SimPosixFs&, out: SimPosixFs&, drop_dirty_size: bool = true) {
    fs_init(out);
    out.next_id = src.next_id;
    out.name_pool.append(src.name_pool[..]);
    for ino in src.inodes {
        let eff_len = if drop_dirty_size { min(ino.dur_len, ino.dur_size) } else { ino.dur_len };
        let doff = out.data_pool.len;
        if eff_len > 0 {
            out.data_pool.append(src.data_pool[ino.dur_off..ino.dur_off + eff_len]);
        }
        out.inodes.push(SimInode {
            id: ino.id, alive: ino.alive,
            dur_off: doff, dur_len: eff_len, dur_size: eff_len,
            vol_off: doff, vol_len: eff_len,
            dirty_data: false, dirty_size: false,
        });
    }
    for de in src.dur_dir {
        out.dur_dir.push(de);
        out.vol_dir.push(de);
    }
    out.dir_dirty = false;
}

fn fs_crash_random(src: const SimPosixFs&, s: sim::Sim&, out: SimPosixFs&) {
    let drop_size = (sim::next_u64(s) & 1) == 0;
    fs_crash_recover(src, out, drop_size);
}

// Verifies that `SimPosixFs` kills all 4 canonical ext4/XFS/NTFS crash mutants while passing the
// exact durable POSIX sequence (`create -> write -> fsync -> rename -> dir_fsync`)!
fn verify_4_crash_mutants() -> i64 {
    var killed: i64 = 0;
    var raw: u8[>..] = [];

    // Control: proper POSIX atomic publish (`write(tmp) -> fsync(tmp) -> rename(tmp, dst) -> dir_fsync`) survives!
    var ok_fs = SimPosixFs {};
    fs_init(ok_fs);
    let f0 = fs_create(ok_fs, "data.tmp");
    let _ = fs_pwrite(ok_fs, f0, 0, "GOOD_PAYLOAD");
    let _ = fs_fsync(ok_fs, f0);
    let _ = fs_rename(ok_fs, "data.tmp", "data.bin");
    fs_dir_fsync(ok_fs);
    var rec0 = SimPosixFs {};
    fs_crash_recover(ok_fs, rec0, true);
    if !fs_read_all(rec0, "data.bin", raw) || raw[..] != "GOOD_PAYLOAD" { return 0; }

    // Mutant 1: `rename` WITHOUT `fsync(tmp)` -> destination exists after crash but is empty (0 bytes)!
    var m1 = SimPosixFs {};
    fs_init(m1);
    let f1 = fs_create(m1, "data.tmp");
    let _ = fs_pwrite(m1, f1, 0, "MUTANT_1");
    let _ = fs_rename(m1, "data.tmp", "data.bin");
    fs_dir_fsync(m1);
    var r1 = SimPosixFs {};
    fs_crash_recover(m1, r1, true);
    if !fs_read_all(r1, "data.bin", raw) || raw[..] != "MUTANT_1" { killed += 1; }

    // Mutant 2: `rename` WITHOUT `dir_fsync(dir)` -> destination missing after crash!
    var m2 = SimPosixFs {};
    fs_init(m2);
    let f2 = fs_create(m2, "data.tmp");
    let _ = fs_pwrite(m2, f2, 0, "MUTANT_2");
    let _ = fs_fsync(m2, f2);
    let _ = fs_rename(m2, "data.tmp", "data.bin");
    var r2 = SimPosixFs {};
    fs_crash_recover(m2, r2, true);
    if !fs_read_all(r2, "data.bin", raw) || raw[..] != "MUTANT_2" { killed += 1; }

    // Mutant 3: `MANIFEST` published & fsynced BEFORE `SST` `fsync` -> dangling `MANIFEST` pointing to empty `SST`!
    var m3 = SimPosixFs {};
    fs_init(m3);
    let sst = fs_create(m3, "0001.sst");
    let _ = fs_pwrite(m3, sst, 0, "SST_ROWS");
    let man = fs_create(m3, "MANIFEST");
    let _ = fs_pwrite(m3, man, 0, "0001.sst");
    let _ = fs_fsync(m3, man);
    fs_dir_fsync(m3);
    var r3 = SimPosixFs {};
    fs_crash_recover(m3, r3, true);
    var m_txt: u8[>..] = [];
    var s_txt: u8[>..] = [];
    let has_m = fs_read_all(r3, "MANIFEST", m_txt);
    let has_s = has_m && fs_read_all(r3, m_txt[..], s_txt);
    if has_m && (!has_s || s_txt[..] != "SST_ROWS") { killed += 1; }

    // Mutant 4: `fdatasync` on size-extending append without full `fsync` -> size truncated to 0 after crash!
    var m4 = SimPosixFs {};
    fs_init(m4);
    let f4 = fs_create(m4, "wal.log");
    fs_dir_fsync(m4);
    let _ = fs_pwrite(m4, f4, 0, "WAL_EXTEND_FRAME");
    let _ = fs_fdatasync(m4, f4, false);
    var r4 = SimPosixFs {};
    fs_crash_recover(m4, r4, true);
    if !fs_read_all(r4, "wal.log", raw) || raw[..] != "WAL_EXTEND_FRAME" { killed += 1; }

    return killed;
}

// ---- Stage 53B: `GforkCore` Generic `<D>` BlockIo Overloads Directly on `SimPosixFs` (0 `stdlib -> packages` imports!) ----
fn sim_posix_dev_open(dev: SimPosixFs&, cap_bytes: i64 = 524288) -> bool {
    fs_init(dev);
    dev.bio_cap = if cap_bytes > 0 { cap_bytes } else { 524288 };
    dev.bio_ino = fs_create(dev, "gfork.db");
    var zeros: u8[>..] = [];
    zeros.resize(dev.bio_cap, 0);
    if !fs_pwrite(dev, dev.bio_ino, 0, zeros[..]) { return false; }
    if !fs_fsync(dev, dev.bio_ino) { return false; }
    fs_dir_fsync(dev);
    dev.bio_writes = 0; dev.bio_reads = 0; dev.bio_fsyncs = 0; dev.bio_dfsyncs = 0;
    return true;
}

fn sim_posix_dev_crash_recover(src: const SimPosixFs&, dst: SimPosixFs&, drop_unfsynced_size: bool = true) -> bool {
    fs_crash_recover(src, dst, drop_unfsynced_size);
    dst.bio_cap = src.bio_cap;
    dst.bio_ino = fs_open(dst, "gfork.db");
    dst.bio_writes = 0; dst.bio_reads = 0; dst.bio_fsyncs = 0; dst.bio_dfsyncs = 0;
    return dst.bio_ino >= 0;
}

fn ::bio_write(dev: fs_oracle::SimPosixFs&, s: sim::Sim&, off: i64, data: const u8[:]) -> storage_sim::IoResult {
    if dev.hostile.enabled && sim::hostile_fault(s, dev.hostile, "hostile:eio_write", dev.hostile.eio_write_ppm) {
        dev.hostile_eio_writes += 1;
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    if dev.bio_ino < 0 || off < 0 || off > dev.bio_cap || data.len > dev.bio_cap - off {
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    if !fs_oracle::fs_pwrite(dev, dev.bio_ino, off, data) {
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    dev.bio_writes += 1;
    return storage_sim::IoResult { status: storage_sim::IoStatus.Ok, bytes: data.len };
}

fn ::bio_read(dev: fs_oracle::SimPosixFs&, s: sim::Sim&, off: i64, len: i64, out: u8[>..]&) -> storage_sim::IoResult {
    let _ = s;
    out.clear();
    if dev.bio_ino < 0 || dev.bio_ino >= dev.inodes.len || off < 0 || len < 0 || off > dev.bio_cap || len > dev.bio_cap - off {
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    let ino = dev.inodes[dev.bio_ino];
    if !ino.alive || off > ino.vol_len || len > ino.vol_len - off {
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    if len > 0 { out.append(dev.data_pool[ino.vol_off + off..ino.vol_off + off + len]); }
    dev.bio_reads += 1;
    return storage_sim::IoResult { status: storage_sim::IoStatus.Ok, bytes: len };
}

fn ::bio_fsync(dev: fs_oracle::SimPosixFs&, s: sim::Sim&) -> storage_sim::IoResult {
    if dev.hostile.enabled && sim::hostile_fault(s, dev.hostile, "hostile:eio_fsync", dev.hostile.eio_fsync_ppm) {
        dev.hostile_eio_fsyncs += 1;
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    if dev.bio_ino < 0 || !fs_oracle::fs_fsync(dev, dev.bio_ino) {
        return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: 0 };
    }
    dev.bio_fsyncs += 1;
    return storage_sim::IoResult { status: storage_sim::IoStatus.Ok, bytes: 0 };
}

fn ::bio_write_sync(dev: fs_oracle::SimPosixFs&, s: sim::Sim&, off: i64, data: const u8[:]) -> storage_sim::IoResult {
    let wr = ::bio_write(dev, s, off, data);
    if !storage_sim::io_ok(wr) { return wr; }
    return ::bio_fsync(dev, s);
}

fn ::bio_dir_fsync(dev: fs_oracle::SimPosixFs&, s: sim::Sim&, dir_path: const u8[:]) -> bool {
    let _ = s; let _ = dir_path;
    fs_oracle::fs_dir_fsync(dev);
    dev.bio_dfsyncs += 1;
    return true;
}

fn ::bio_clear_lse(dev: fs_oracle::SimPosixFs&, sector: i64) {
    let _ = dev.bio_ino; let _ = sector;
}

// ---- 54A-SIMPLEX-RV-DRIFT: `sim::HostileProfile` Wiring Over `SimPosixFs` ----
// Enables deterministic SIGKILL/fdatasync-drop/EIO/clock-jump fault injection and reuses
// `sim::hostile_verify` (`sim::verify_faults`) so 0 unfired fault classes slip through!
fn fs_enable_hostile(fs: SimPosixFs&, s: sim::Sim&, prof: sim::HostileProfile = sim::hostile_profile_default()) {
    fs.hostile = prof;
    fs.hostile_crashes = 0;
    fs.hostile_eio_writes = 0;
    fs.hostile_eio_fsyncs = 0;
    fs.hostile_clock_jumps = 0;
    sim::hostile_register_sites(s, prof);
}

// Evaluates one hostile crash/SIGKILL + fdatasync size-drop + clock-jump step on `SimPosixFs`.
// Preserves `hostile` profile, cumulative counters, and `bio_cap`/`bio_ino` across recovery.
fn fs_hostile_crash_step(src: SimPosixFs&, s: sim::Sim&, dst: SimPosixFs&, force: bool = false) -> bool {
    let rolled = sim::hostile_fault(s, src.hostile, "hostile:crash", src.hostile.crash_ppm);
    if !rolled && !force { return false; }
    let drop_size = sim::hostile_fault(s, src.hostile, "hostile:drop_size", src.hostile.drop_size_ppm);
    let jmp = sim::hostile_maybe_clock_jump(s, src.hostile);
    let _ = sim_posix_dev_crash_recover(src, dst, drop_size);
    dst.hostile = src.hostile;
    dst.hostile_crashes = src.hostile_crashes + 1;
    dst.hostile_eio_writes = src.hostile_eio_writes;
    dst.hostile_eio_fsyncs = src.hostile_eio_fsyncs;
    dst.hostile_clock_jumps = src.hostile_clock_jumps + (if jmp > 0 { 1 } else { 0 });
    return true;
}

// In-place hostile crash+recover step on `fs` (avoids root-struct whole-assignment in caller loops!).
fn fs_hostile_crash_in_place(fs: SimPosixFs&, s: sim::Sim&, force: bool = false) -> bool {
    var rec = SimPosixFs {};
    if !fs_hostile_crash_step(fs, s, rec, force) { return false; }
    fs.inodes.clear();
    for ino in rec.inodes { fs.inodes.push(ino); }
    fs.dur_dir.clear();
    for de in rec.dur_dir { fs.dur_dir.push(de); }
    fs.vol_dir.clear();
    for de in rec.vol_dir { fs.vol_dir.push(de); }
    fs.name_pool.clear(); fs.name_pool.append(rec.name_pool[..]);
    fs.data_pool.clear(); fs.data_pool.append(rec.data_pool[..]);
    fs.dir_dirty = rec.dir_dirty;
    fs.next_id = rec.next_id;
    fs.bio_ino = rec.bio_ino;
    fs.bio_cap = rec.bio_cap;
    fs.bio_writes = 0; fs.bio_reads = 0; fs.bio_fsyncs = 0; fs.bio_dfsyncs = 0;
    fs.hostile = rec.hostile;
    fs.hostile_crashes = rec.hostile_crashes;
    fs.hostile_eio_writes = rec.hostile_eio_writes;
    fs.hostile_eio_fsyncs = rec.hostile_eio_fsyncs;
    fs.hostile_clock_jumps = rec.hostile_clock_jumps;
    return true;
}

fn fs_verify_hostile(fs: const SimPosixFs&, s: const sim::Sim&) -> bool {
    return sim::hostile_verify(s, fs.hostile, fs.hostile_crashes);
}
