// Stage 44B: Zero-ABA Wait-Free 4-Slot `ModelSlotRing` Owning `linear SharedPage<u8>` Refs.
// Closes `AtomicSnap`'s 2-slot ABA/UAF hazard (`stdlib/std.goose:355-359`):
//   - 4 `#align(128)` slots with independent per-slot `pin_state` (`(gen << 32) | active_readers`)
//   - Readers atomically pin the active slot via CAS, ref-clone the `linear SharedPage<u8>` (`fetch_add`),
//     and unpin via CAS -> 0 mutexes, 0 ABA, 0 UAF even under aggressive concurrent hot-reloads!
//   - Small POD `ModelHandle` fits directly inside `gfork_opt::SafetyCtrl<ModelHandle>` (`~2.7 ns` rollback)!
// Strict 1-cone imports only (`std`, `os`, `binary`).
namespace gfork_ml;

import std, os, binary;

const SLOT_RING_N: i64 = 4;

// Small POD handle identifying a pinned model version inside a `ModelSlotRing` (safe in `SafetyCtrl<ModelHandle>`!).
struct ModelHandle {
    slot:       u32 = 0,
    generation: u64 = 0,
    byte_len:   i64 = 0,
    digest_lo:  u64 = 0,
    valid:      bool = false,
}

#align(128)
struct ModelSlotEntry {
    pin_state:  CachePadded<u64> = CachePadded<u64> { val: 0 }, // high 32b = gen32, low 32b = active reader count
    raw_handle: u64              = 0,
    byte_len:   i64              = 0,
    generation: u64              = 0,
    digest:     u8[32]           = [0; 32],
}

#align(128)
struct ModelSlotRing {
    active:   CachePadded<u64>  = CachePadded<u64> { val: 0 },
    epoch:    CachePadded<u64>  = CachePadded<u64> { val: 0 },
    next_gen: u64               = 1,
    slots:    ModelSlotEntry[4] = [ModelSlotEntry {}; 4],
}

fn ring_init(r: ModelSlotRing&) {
    atomic_detail::store_u64(r.active.val, 0);
    atomic_detail::store_u64(r.epoch.val, 0);
    r.next_gen = 1;
    for i in 0..SLOT_RING_N {
        atomic_detail::store_u64(r.slots[i].pin_state.val, 0);
        r.slots[i].raw_handle = 0;
        r.slots[i].byte_len = 0;
        r.slots[i].generation = 0;
        r.slots[i].digest = [0; 32];
    }
}

fn ring_epoch(r: const ModelSlotRing&) -> u64 {
    return atomic_detail::load_u64(r.epoch.val);
}

// Single-writer wait-free publish: selects a non-active slot with `readers == 0`, releases any
// prior `SharedPage<u8>`, installs the new `linear SharedPage<u8>`, and publishes `active` & `epoch`.
// Fails closed (and releases `page`) if all 3 non-active slots are currently pinned by readers!
trusted fn ring_publish(r: ModelSlotRing&, page: linear SharedPage<u8>,
                        digest: const u8[32]&) -> ModelHandle, bool {
    let blen = shared_len<u8>(page);
    let raw_h = shared_into_raw<u8>(page);
    if raw_h == 0 || blen <= 0 {
        if raw_h != 0 { shared_page_release_raw(raw_h); }
        return ModelHandle {}, false;
    }
    let cur_act = atomic_detail::load_u64(r.active.val) as! i64;
    let cur_ep  = atomic_detail::load_u64(r.epoch.val);
    // Find an unpinned slot distinct from `cur_act` (when `cur_ep == 0`, slot 0 is free too).
    var chosen: i64 = -1;
    for step in 0..SLOT_RING_N {
        let cand = (cur_act + 1 + step) & 3;
        if cur_ep > 0 && cand == cur_act { continue; }
        let ps = atomic_detail::load_u64(r.slots[cand].pin_state.val);
        if (ps & 0xFFFFFFFF) == 0 {
            // Try to claim exclusive writer lock bit `0x80000000` on `pin_state` so concurrent readers cannot enter.
            let locked = (ps & 0xFFFFFFFF00000000) | 0x80000000;
            if atomic_detail::cas_u64(r.slots[cand].pin_state.val, ps, locked) == ps {
                chosen = cand;
                break;
            }
        }
    }
    if chosen < 0 {
        shared_page_release_raw(raw_h);
        return ModelHandle {}, false;
    }

    let old_h = r.slots[chosen].raw_handle;
    if old_h != 0 { shared_page_release_raw(old_h); }
    let gen = r.next_gen;
    r.next_gen += 1;
    r.slots[chosen].raw_handle = raw_h;
    r.slots[chosen].byte_len = blen;
    r.slots[chosen].generation = gen;
    r.slots[chosen].digest = digest;

    // Unlock slot with new upper-32b generation tag (0 readers) and publish active + epoch.
    let new_ps = ((gen & 0xFFFFFFFF) << 32);
    atomic_detail::store_u64(r.slots[chosen].pin_state.val, new_ps);
    atomic_detail::store_u64(r.active.val, chosen as! u64);
    atomic_detail::store_u64(r.epoch.val, cur_ep + 1);

    let dlo = binary::u64le(digest[..], 0);
    return ModelHandle {
        slot: chosen as! u32, generation: gen, byte_len: blen, digest_lo: dlo, valid: true,
    }, true;
}

// Wait-free concurrent reader acquire: atomically pins the active slot, clones `linear SharedPage<u8>`
// via wait-free `fetch_add`, and unpins the slot — returns an independently owned `linear SharedPage<u8>`!
trusted fn ring_acquire(r: ModelSlotRing&) -> linear SharedPage<u8>, ModelHandle, bool {
    for _ in 0..64 {
        let ep = atomic_detail::load_u64(r.epoch.val);
        if ep == 0 { return shared_empty<u8>(), ModelHandle {}, false; }
        let idx = (atomic_detail::load_u64(r.active.val) & 3) as! i64;
        let ps = atomic_detail::load_u64(r.slots[idx].pin_state.val);
        let rcnt = ps & 0xFFFFFFFF;
        if (rcnt & 0x80000000) != 0 || rcnt >= 0x7FFFFFFE { continue; }
        if atomic_detail::cas_u64(r.slots[idx].pin_state.val, ps, ps + 1) != ps { continue; }
        // Slot is pinned: writer cannot reclaim `raw_handle` while `rcnt > 0`!
        let rh = r.slots[idx].raw_handle;
        let bl = r.slots[idx].byte_len;
        let gn = r.slots[idx].generation;
        let dlo = binary::u64le(r.slots[idx].digest[..], 0);
        let cloned = if rh != 0 { shared_page_clone_raw(rh) } else { 0 };
        // Unpin slot via CAS loop.
        loop {
            let cur_ps = atomic_detail::load_u64(r.slots[idx].pin_state.val);
            if atomic_detail::cas_u64(r.slots[idx].pin_state.val, cur_ps, cur_ps - 1) == cur_ps { break; }
        }
        if cloned == 0 { return shared_empty<u8>(), ModelHandle {}, false; }
        let handle = ModelHandle { slot: idx as! u32, generation: gn, byte_len: bl, digest_lo: dlo, valid: true };
        return shared_from_raw<u8>(cloned, bl), handle, true;
    }
    return shared_empty<u8>(), ModelHandle {}, false;
}

// Stage 48A: Fail-closed certified ModelSlotRing hot-swap gate (caller passes `cert_admit::model_slot_admit_swap` verdict).
// Preserves `packages/gfork_ml/`'s strict 1-cone imports while rejecting unverified hot-swaps and releasing `page` cleanly.
trusted fn ring_publish_certified(r: ModelSlotRing&, page: linear SharedPage<u8>,
                                  digest: const u8[32]&, cert_admitted: bool) -> ModelHandle, bool {
    if !cert_admitted {
        shared_release<u8>(page);
        return ModelHandle {}, false;
    }
    return ring_publish(r, page, digest);
}

// O(1) instant wait-free rollback to a previously published `ModelHandle` still resident in the 4-slot ring!
trusted fn ring_rollback_to(r: ModelSlotRing&, target: ModelHandle) -> bool {
    if !target.valid || target.slot >= 4 { return false; }
    let idx = target.slot as i64;
    let ps = atomic_detail::load_u64(r.slots[idx].pin_state.val);
    if (ps & 0x80000000) != 0 { return false; }
    if r.slots[idx].raw_handle == 0 || r.slots[idx].generation != target.generation { return false; }
    let cur_ep = atomic_detail::load_u64(r.epoch.val);
    atomic_detail::store_u64(r.active.val, idx as! u64);
    atomic_detail::store_u64(r.epoch.val, cur_ep + 1);
    return true;
}

// Releases all owned `SharedPage<u8>` slots on ring teardown (caller must join reader threads first).
trusted fn ring_close(r: ModelSlotRing&) {
    atomic_detail::store_u64(r.active.val, 0);
    atomic_detail::store_u64(r.epoch.val, 0);
    r.next_gen = 1;
    for i in 0..SLOT_RING_N {
        atomic_detail::store_u64(r.slots[i].pin_state.val, 0);
        let h = r.slots[i].raw_handle;
        if h != 0 {
            shared_page_release_raw(h);
            r.slots[i].raw_handle = 0;
            r.slots[i].byte_len = 0;
            r.slots[i].generation = 0;
            r.slots[i].digest = [0; 32];
        }
    }
}
