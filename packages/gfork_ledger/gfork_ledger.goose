// Phase 39 Stage 39A: `GforkLedger` — TigerBeetle-Class Verified Financial Ledger (`packages/gfork_ledger/`).
//   - Exact `#align(64)` 128 B `Account` & `Transfer` ABI over `std::U128` (`#assert sizeof == 128`)
//   - Boot-allocated hot account/transfer open-addressed tables + inline 16-ahead `PREFETCHW`/`prefetch_read` MLP
//   - 8,190-transfer single-Prepare wire/WAL batching (`8,190 * 128 B = 1,048,320 B` over Stage 39A 4 MiB WAL)
//   - Exact TigerBeetle semantics:
//       * Pre-batch pending expiry min-heap (`batch_ts >= expires_ts`, deferred push on `FLAG_LINKED` chains)
//       * `POST_PENDING` (`amount == 0` voids full remainder, `amount == U128_MAX` posts full, partial posts+voids)
//       * `VOID_PENDING` (full release of pending debit/credit)
//       * Atomic `FLAG_LINKED` undo stack (`LinkedEventFailed` rollback + `LinkedEventChainOpen` guard)
//   - Z3 `QF_BV` inductive conservation & cap proofs + exact `U256` global double-entry conservation audit
//   - Opt-in BLAKE3 MMR (`merkle_log`) + Ed25519 `Signer` checkpointing
//   - Native `@spec::model("gfork_ledger")` finite-state formal model + `TEMP_LEADSTO` liveness
namespace gfork_ledger;

import std, os, sim, binary, blake3, bits, ilp, storage_sim, gfork_core, merkle_log, spec, gfork_cluster.s3_dr;

// ============================================================================
// 1. Constants, Flag Bitmasks, Error Codes, & Exact 128 B `#align(64)` ABI
// ============================================================================

const MAX_LEDGER_BATCH:  i64 = 8190; // 8,190 x 128 B = 1,048,320 B (fits inside 1 MiB / 4 MiB WAL span)
const MAX_TABLE_RECORDS: i64 = 536870912; // 2^29 cap preventing `i32` slot index truncation
const LEDGER_TABLE_ID:   u8  = 40;
const BATCH_TAG_ACCTS:   u8  = 1;
const BATCH_TAG_XFRS:    u8  = 2;
const BATCH_TAG_CKPT:      u8  = 3; // Account-balance + active-pending-transfer checkpoint frame
const BATCH_TAG_CKPT_PART: u8  = 4; // Stage 43C: Multi-frame account checkpoint (`>32k` accounts!)
const CKPT_WIRE_HDR:       i64 = 37; // [tag=3:1][ckpt_lsn:8][last_ts:8][batches_ok:8][n_accts:4][n_pend:4][crc32c:4]
const CKPT_PART_HDR:       i64 = 53; // [tag=4:1][ckpt_id:8][part:4][n_parts:4][ckpt_lsn:8][last_ts:8][batches_ok:8][n_accts:4][n_pend:4][crc32c:4]
const U64_MAX:             u64 = 18446744073709551615;

// Account flags (canonical TigerBeetle bit positions; fail-closed on unimplemented bits!)
const ACCT_FLAG_LINKED:                         u16 = 1;
const ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS: u16 = 2;
const ACCT_FLAG_CREDITS_MUST_NOT_EXCEED_DEBITS: u16 = 4;
const ACCT_FLAG_HISTORY:                        u16 = 8;  // Stage 43C: record balance history snapshot per transfer
const ACCT_FLAG_CLOSED:                         u16 = 32; // Stage 43C: closed account rejects all further transfers
const ACCT_FLAGS_VALID_MASK:                    u16 = 1 | 2 | 4 | 8 | 32;

// Transfer flags (canonical TigerBeetle bit positions; fail-closed on unimplemented bits!)
const XFR_FLAG_LINKED:                 u16 = 1;
const XFR_FLAG_PENDING:                u16 = 2;
const XFR_FLAG_POST_PENDING_TRANSFER:  u16 = 4;
const XFR_FLAG_VOID_PENDING_TRANSFER:  u16 = 8;
const XFR_FLAG_BALANCING_DEBIT:        u16 = 16;  // Stage 43C: clamp amount to debit account's available credit
const XFR_FLAG_BALANCING_CREDIT:       u16 = 32;  // Stage 43C: clamp amount to credit account's available debit
const XFR_FLAG_CLOSING_DEBIT:          u16 = 64;  // Stage 43C: close debit account atomically on commit
const XFR_FLAG_CLOSING_CREDIT:         u16 = 128; // Stage 43C: close credit account atomically on commit
const XFR_FLAGS_VALID_MASK:            u16 = 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128;

// Transfer lifecycle states
const XFR_ST_POSTED:          u8 = 1;
const XFR_ST_PENDING:         u8 = 2;
const XFR_ST_PENDING_POSTED:  u8 = 3;
const XFR_ST_PENDING_VOIDED:  u8 = 4;
const XFR_ST_PENDING_EXPIRED: u8 = 5;

pure fn u128_max() -> U128 { return U128 { lo: U64_MAX, hi: U64_MAX }; }
pure fn u128_is_zero(v: U128) -> bool { return v.lo == 0 && v.hi == 0; }
pure fn u128_is_max(v: U128) -> bool { return v.lo == U64_MAX && v.hi == U64_MAX; }

// Exact `#align(64)` 128-byte TigerBeetle-compatible Account record (2 cache lines).
#align(64)
struct Account {
    id:              U128 = U128 { lo: 0, hi: 0 }, // off 0
    debits_pending:  U128 = U128 { lo: 0, hi: 0 }, // off 16
    debits_posted:   U128 = U128 { lo: 0, hi: 0 }, // off 32
    credits_pending: U128 = U128 { lo: 0, hi: 0 }, // off 48
    credits_posted:  U128 = U128 { lo: 0, hi: 0 }, // off 64
    user_data_128:   U128 = U128 { lo: 0, hi: 0 }, // off 80
    user_data_64:    u64  = 0,                     // off 96
    user_data_32:    u32  = 0,                     // off 104
    reserved:        u32  = 0,                     // off 108
    ledger:          u32  = 0,                     // off 112
    code:            u16  = 0,                     // off 116
    flags:           u16  = 0,                     // off 118
    timestamp:       u64  = 0,                     // off 120
}
#assert sizeof<Account> == 128;

// Exact `#align(64)` 128-byte TigerBeetle-compatible Transfer record (2 cache lines).
#align(64)
struct Transfer {
    id:               U128 = U128 { lo: 0, hi: 0 }, // off 0
    debit_account_id: U128 = U128 { lo: 0, hi: 0 }, // off 16
    credit_account_id: U128 = U128 { lo: 0, hi: 0 }, // off 32
    amount:           U128 = U128 { lo: 0, hi: 0 }, // off 48
    pending_id:       U128 = U128 { lo: 0, hi: 0 }, // off 64
    user_data_128:    U128 = U128 { lo: 0, hi: 0 }, // off 80
    user_data_64:     u64  = 0,                     // off 96
    user_data_32:     u32  = 0,                     // off 104
    timeout:          u32  = 0,                     // off 108 (timeout in seconds; 0 = no expiry)
    ledger:           u32  = 0,                     // off 112
    code:             u16  = 0,                     // off 116
    flags:            u16  = 0,                     // off 118
    timestamp:        u64  = 0,                     // off 120
}
#assert sizeof<Transfer> == 128;

enum LedgerErr {
    Ok,
    LinkedEventFailed,
    LinkedEventChainOpen,
    IdMustNotBeZero,
    IdMustNotBeIntMax,
    ExistsWithDifferentFlags,
    ExistsWithDifferentFields,
    Exists,
    FlagsAreMutuallyExclusive,
    InvalidFlags,
    LedgerMustNotBeZero,
    CodeMustNotBeZero,
    DebitsMustBeZero,
    CreditsMustBeZero,
    AccountsMustBeDifferent,
    AccountsMustHaveSameLedger,
    DebitAccountNotFound,
    CreditAccountNotFound,
    LedgerMismatch,
    ExceedsCredits,
    ExceedsDebits,
    OverflowDebitsPending,
    OverflowDebitsPosted,
    OverflowCreditsPending,
    OverflowCreditsPosted,
    PendingIdMustBeZero,
    PendingIdMustNotBeZero,
    PendingIdDifferent,
    PendingTransferNotFound,
    PendingTransferNotPending,
    PendingTransferAlreadyPosted,
    PendingTransferAlreadyVoided,
    PendingTransferExpired,
    ExceedsPendingTransferAmount,
    TimeoutReservedForPendingTransfer,
    TableFull,
    AccountClosed,
}

struct BatchResult {
    index: i32       = 0,
    err:   LedgerErr = LedgerErr.Ok,
}

// ============================================================================
// 2. Exact `U256` Global Conservation Arithmetic (Zero False U128 Overflow)
// ============================================================================

struct U256 {
    l0: u64 = 0,
    l1: u64 = 0,
    l2: u64 = 0,
    l3: u64 = 0,
}

pure fn u256_zero() -> U256 { return U256 { l0: 0, l1: 0, l2: 0, l3: 0 }; }

pure fn u256_add_u128(a: U256, b: U128) -> U256 {
    let s0 = a.l0 + b.lo;
    let c0: u64 = if s0 < a.l0 { 1 } else { 0 };
    let t1 = a.l1 + b.hi;
    let c1a: u64 = if t1 < a.l1 { 1 } else { 0 };
    let s1 = t1 + c0;
    let c1b: u64 = if s1 < t1 { 1 } else { 0 };
    let c1 = c1a + c1b;
    let s2 = a.l2 + c1;
    let c2: u64 = if s2 < a.l2 { 1 } else { 0 };
    let s3 = a.l3 + c2;
    return U256 { l0: s0, l1: s1, l2: s2, l3: s3 };
}

pure fn u256_eq(a: U256, b: U256) -> bool {
    return a.l0 == b.l0 && a.l1 == b.l1 && a.l2 == b.l2 && a.l3 == b.l3;
}

// ============================================================================
// 3. Z3 `QF_BV` Inductive Double-Entry Conservation & Balance-Cap Proofs (5/5, Real U128/U256)
// ============================================================================

// Invariant 1 (Z3 QF_BV proved over real U128 + U256): Checked posted transfer preserves global debit == credit!
#cold pure fn z3_prove_posted_delta_conservation(sum_d: U256, sum_c: U256, d_post: U128, c_post: U128, amt: U128) -> bool
    requires u256_eq(sum_d, sum_c) &&
             u128_le(d_post, u128_add(d_post, amt)) &&
             u128_le(c_post, u128_add(c_post, amt))
    ensures result
{
    let nd = u128_add(d_post, amt);
    let nc = u128_add(c_post, amt);
    let new_sum_d = u256_add_u128(sum_d, amt);
    let new_sum_c = u256_add_u128(sum_c, amt);
    return u128_le(d_post, nd) && u128_le(c_post, nc) &&
           u128_eq(u128_sub(nd, d_post), amt) &&
           u128_eq(u128_sub(nc, c_post), amt) &&
           u256_eq(new_sum_d, new_sum_c);
}

// Invariant 2 (Z3 QF_BV proved over real U128 + U256): Checked pending transfer preserves global pending debit == credit!
#cold pure fn z3_prove_pending_delta_conservation(sum_dp: U256, sum_cp: U256, d_pend: U128, c_pend: U128, amt: U128) -> bool
    requires u256_eq(sum_dp, sum_cp) &&
             u128_le(d_pend, u128_add(d_pend, amt)) &&
             u128_le(c_pend, u128_add(c_pend, amt))
    ensures result
{
    let ndp = u128_add(d_pend, amt);
    let ncp = u128_add(c_pend, amt);
    let new_sum_dp = u256_add_u128(sum_dp, amt);
    let new_sum_cp = u256_add_u128(sum_cp, amt);
    return u128_le(d_pend, ndp) && u128_le(c_pend, ncp) &&
           u128_eq(u128_sub(ndp, d_pend), amt) &&
           u128_eq(u128_sub(ncp, c_pend), amt) &&
           u256_eq(new_sum_dp, new_sum_cp);
}

// Invariant 3 (Z3 QF_BV proved over real U128): Partial/full/zero POST_PENDING & VOID_PENDING preserve BOTH posted & pending sums!
// `post_amt <= pend_amt` releases full `pend_amt` from pending and adds `post_amt` to posted (`void_amt = pend_amt - post_amt`).
#cold pure fn z3_prove_post_pending_conservation(d_post: U128, c_post: U128, d_pend: U128, c_pend: U128,
                                                 pend_amt: U128, post_amt: U128) -> bool
    requires u128_le(post_amt, pend_amt) &&
             u128_le(pend_amt, d_pend) && u128_le(pend_amt, c_pend) &&
             u128_le(d_post, u128_add(d_post, post_amt)) &&
             u128_le(c_post, u128_add(c_post, post_amt))
    ensures result
{
    let nd_post = u128_add(d_post, post_amt);
    let nc_post = u128_add(c_post, post_amt);
    let nd_pend = u128_sub(d_pend, pend_amt);
    let nc_pend = u128_sub(c_pend, pend_amt);
    return u128_eq(u128_sub(nd_post, d_post), u128_sub(nc_post, c_post)) &&
           u128_eq(u128_sub(d_pend, nd_pend), u128_sub(c_pend, nc_pend)) &&
           u128_eq(u128_sub(d_pend, nd_pend), pend_amt) &&
           u128_eq(u128_sub(nd_post, d_post), post_amt);
}

// Invariant 4 (Z3 QF_BV proved over real U128): `FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS` inductive preservation
// across partial/full/zero `POST_PENDING` & `VOID_PENDING` (with 0 overflow)!
#cold pure fn z3_prove_debits_cap_sound(d_post: U128, d_pend: U128, c_post: U128, pend_amt: U128, post_amt: U128) -> bool
    requires u128_le(d_post, u128_add(d_post, d_pend)) &&
             u128_le(u128_add(d_post, d_pend), c_post) &&
             u128_le(post_amt, pend_amt) && u128_le(pend_amt, d_pend)
    ensures result
{
    let nd_post = u128_add(d_post, post_amt);
    let nd_pend = u128_sub(d_pend, pend_amt);
    return u128_le(d_post, nd_post) &&
           u128_le(nd_post, u128_add(nd_post, nd_pend)) &&
           u128_le(u128_add(nd_post, nd_pend), c_post);
}

// Invariant 5 (Z3 QF_BV proved over real U128): `FLAG_CREDITS_MUST_NOT_EXCEED_DEBITS` inductive preservation
// across partial/full/zero `POST_PENDING` & `VOID_PENDING` (with 0 overflow)!
#cold pure fn z3_prove_credits_cap_sound(c_post: U128, c_pend: U128, d_post: U128, pend_amt: U128, post_amt: U128) -> bool
    requires u128_le(c_post, u128_add(c_post, c_pend)) &&
             u128_le(u128_add(c_post, c_pend), d_post) &&
             u128_le(post_amt, pend_amt) && u128_le(pend_amt, c_pend)
    ensures result
{
    let nc_post = u128_add(c_post, post_amt);
    let nc_pend = u128_sub(c_pend, pend_amt);
    return u128_le(c_post, nc_post) &&
           u128_le(nc_post, u128_add(nc_post, nc_pend)) &&
           u128_le(u128_add(nc_post, nc_pend), d_post);
}

// Proof 6 (Stage 43C): `XFR_FLAG_BALANCING_DEBIT` clamped transfer preserves `debits_posted + debits_pending <= credits_posted`!
#cold
pure fn z3_prove_balancing_debit_cap_sound(d_post: U128, d_pend: U128, c_post: U128, req_amt: U128) -> bool
    requires u128_le(d_post, u128_add(d_post, d_pend)) &&
             u128_le(u128_add(d_post, d_pend), c_post)
    ensures result {
    let used = u128_add(d_post, d_pend);
    let avail = u128_sub(c_post, used);
    let eff = if u128_lt(avail, req_amt) { avail } else { req_amt };
    let nd = u128_add(d_post, eff);
    return u128_le(d_post, nd) && u128_le(nd, u128_add(nd, d_pend)) && u128_le(u128_add(nd, d_pend), c_post);
}

// Proof 7 (Stage 43C): `XFR_FLAG_BALANCING_CREDIT` clamped transfer preserves `credits_posted + credits_pending <= debits_posted`!
#cold
pure fn z3_prove_balancing_credit_cap_sound(c_post: U128, c_pend: U128, d_post: U128, req_amt: U128) -> bool
    requires u128_le(c_post, u128_add(c_post, c_pend)) &&
             u128_le(u128_add(c_post, c_pend), d_post)
    ensures result {
    let used = u128_add(c_post, c_pend);
    let avail = u128_sub(d_post, used);
    let eff = if u128_lt(avail, req_amt) { avail } else { req_amt };
    let nc = u128_add(c_post, eff);
    return u128_le(c_post, nc) && u128_le(nc, u128_add(nc, c_pend)) && u128_le(u128_add(nc, c_pend), d_post);
}

// ============================================================================
// 4. Boot-Allocated Ledger Engine, Min-Heap Expiry & Atomic Undo Stack
// ============================================================================

const UNDO_ACCT_INSERT:   u8 = 1;
const UNDO_XFR_INSERT:    u8 = 2;
const UNDO_ACCT_BAL:      u8 = 3;
const UNDO_XFR_STATE:     u8 = 4;

struct UndoEntry {
    kind:        u8   = 0,
    prev_state:  u8   = 0,
    prev_flags:  u16  = 0,
    slot_idx:    i32  = -1,
    ht_slot:     i32  = -1,
    prev_dp:     U128 = U128 { lo: 0, hi: 0 },
    prev_dpost:  U128 = U128 { lo: 0, hi: 0 },
    prev_cp:     U128 = U128 { lo: 0, hi: 0 },
    prev_cpost:  U128 = U128 { lo: 0, hi: 0 },
}

struct AccountBalanceHist {
    account_id:      U128 = U128 { lo: 0, hi: 0 },
    debits_pending:  U128 = U128 { lo: 0, hi: 0 },
    debits_posted:   U128 = U128 { lo: 0, hi: 0 },
    credits_pending: U128 = U128 { lo: 0, hi: 0 },
    credits_posted:  U128 = U128 { lo: 0, hi: 0 },
    timestamp:       u64  = 0,
}

struct ExpiryNode {
    expires_ts: u64 = 0,
    xfr_ts:     u64 = 0,
    xfr_idx:    i32 = 0,
}

// Stage 43D (`CP-210c`): Single-cache-line 64 B hot account projection for L1-resident lookups & prefetching!
#align(64)
struct AccountHot {
    id:             U128 = U128 { lo: 0, hi: 0 },
    debits_posted:  U128 = U128 { lo: 0, hi: 0 },
    credits_posted: U128 = U128 { lo: 0, hi: 0 },
    ledger:         u32  = 0,
    flags:          u16  = 0,
    _pad16:         u16  = 0,
    _pad64:         u64  = 0,
}
#assert sizeof<AccountHot> == 64;

root struct LedgerEngine {
    max_accounts:  i64               = 65536,
    max_transfers: i64               = 131072,
    accounts:      Account[>..]      = [],
    acct_hot:      AccountHot[>..]   = [], // 64 B CL0 hot projection synced 1:1 with `accounts` (`CP-210c`)
    acct_ht:       i32[>..]          = [], // open-addressed: index + 1 (0 = empty)
    acct_h2:       u8[>..]           = [], // 1 B H2 hash tag per slot (`CP-210c` — skips 128 B miss on collision!)
    transfers:     Transfer[>..]     = [],
    xfr_states:    u8[>..]           = [],
    xfr_ht:        i32[>..]          = [], // open-addressed: index + 1 (0 = empty)
    xfr_h2:        u8[>..]           = [], // 1 B H2 hash tag per slot (`CP-210c`)
    exp_heap:      ExpiryNode[>..]   = [], // min-heap by `expires_ts`
    pending_exp:   ExpiryNode[>..]   = [], // chain-local deferred expiry pushes (0 zombies on rollback!)
    undo_stack:    UndoEntry[>..]    = [],
    wal_buf:       u8[>..]           = [], // boot-allocated reusable WAL batch serialization buffer
    last_ts:       u64               = 0,
    // Metrics
    batches_ok:       u64                    = 0,
    expired_count:    u64                    = 0,
    rollbacks:        u64                    = 0,
    // Stage 43C: Balance history (`ACCT_FLAG_HISTORY`) & flat-slab `bits::BinaryFuse16` Cold `xfr_ht` (18 bits/key, 0 raw keys)!
    bal_history:      AccountBalanceHist[>..]    = [],
    cold_xfr_descs:   bits::BinaryFuseDesc[>..]  = [],
    cold_xfr_fp:      u16[>..]                   = [],
    cold_xfr_evicted: i64                        = 0,
    // CP-203: Cold-verified false-positive clearance list + exact cold hit counter (0% tax on 99.9985% negative path!).
    cold_fp_cleared:  U128[>..]                  = [],
    cold_fp_rescued:  i64                        = 0,
    // 53B-STORAGE-HARDEN: O(1) intrusive per-account transfer doubly-linked lists (0 realloc on hot path!).
    acct_xfr_head:    i32[>..]                   = [],
    acct_xfr_tail:    i32[>..]                   = [],
    xfr_prev_d:       i32[>..]                   = [],
    xfr_next_d:       i32[>..]                   = [],
    xfr_prev_c:       i32[>..]                   = [],
    xfr_next_c:       i32[>..]                   = [],
}

pure fn next_pow2(n: i64) -> i64 {
    var p: i64 = 16;
    while p < n { p = p * 2; }
    return p;
}

pure fn hash_u128(id: U128) -> u64 {
    var x = id.lo ^ (id.hi * 0x9E3779B97F4A7C15);
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCD;
    x ^= x >> 33;
    x *= 0xC4CEB9FE1A85EC53;
    x ^= x >> 33;
    return x;
}

pure inline fn ledger_h2(h: u64) -> u8 {
    let t = (h >> 56) as! u8;
    return if t == 0 { 1 } else { t };
}

inline fn acct_sync_hot(eng: LedgerEngine&, idx: i64) {
    let a = eng.accounts[idx];
    let ah = AccountHot {
        id: a.id, debits_posted: a.debits_posted, credits_posted: a.credits_posted,
        ledger: a.ledger, flags: a.flags, ..
    };
    if idx < eng.acct_hot.len { eng.acct_hot[idx] = ah; } else { eng.acct_hot.push(ah); }
}

fn ledger_init(eng: LedgerEngine&, max_accounts: i64 = 65536, max_transfers: i64 = 131072) {
    let ma = if max_accounts < 16 { 16 } else if max_accounts > MAX_TABLE_RECORDS { MAX_TABLE_RECORDS } else { max_accounts };
    let mt = if max_transfers < 16 { 16 } else if max_transfers > MAX_TABLE_RECORDS { MAX_TABLE_RECORDS } else { max_transfers };
    eng.max_accounts = ma;
    eng.max_transfers = mt;
    // Pre-allocate backing arrays once at boot so hot transfer batches never realloc!
    eng.accounts.resize(ma, Account { .. });
    eng.accounts.clear();
    eng.acct_hot.resize(ma, AccountHot { .. });
    eng.acct_hot.clear();
    eng.acct_xfr_head.resize(ma, -1);
    eng.acct_xfr_head.clear();
    eng.acct_xfr_tail.resize(ma, -1);
    eng.acct_xfr_tail.clear();
    eng.transfers.resize(mt, Transfer { .. });
    eng.transfers.clear();
    eng.xfr_states.resize(mt, 0);
    eng.xfr_states.clear();
    eng.xfr_prev_d.resize(mt, -1);
    eng.xfr_prev_d.clear();
    eng.xfr_next_d.resize(mt, -1);
    eng.xfr_next_d.clear();
    eng.xfr_prev_c.resize(mt, -1);
    eng.xfr_prev_c.clear();
    eng.xfr_next_c.resize(mt, -1);
    eng.xfr_next_c.clear();
    eng.exp_heap.clear();
    eng.pending_exp.clear();
    eng.undo_stack.clear();
    eng.wal_buf.clear();
    let ah_cap = next_pow2(ma * 2);
    eng.acct_ht.clear();
    eng.acct_ht.resize(ah_cap, 0);
    eng.acct_h2.clear();
    eng.acct_h2.resize(ah_cap, 0);
    let xh_cap = next_pow2(mt * 2);
    eng.xfr_ht.clear();
    eng.xfr_ht.resize(xh_cap, 0);
    eng.xfr_h2.clear();
    eng.xfr_h2.resize(xh_cap, 0);
    eng.last_ts = 0;
    eng.batches_ok = 0;
    eng.expired_count = 0;
    eng.rollbacks = 0;
    eng.bal_history.clear();
    eng.cold_xfr_descs.clear();
    eng.cold_xfr_fp.clear();
    eng.cold_xfr_evicted = 0;
    eng.cold_fp_cleared.clear();
    eng.cold_fp_rescued = 0;
}

inline fn acct_push_links(eng: LedgerEngine&) {
    eng.acct_xfr_head.push(-1);
    eng.acct_xfr_tail.push(-1);
}

// Appends transfer `xi` to the tail of debit (`di`) & credit (`ci`) intrusive transfer chains in O(1).
fn xfr_link_accounts(eng: LedgerEngine&, xi: i32, di: i32, ci: i32) {
    var pd: i32 = -1;
    if di >= 0 && di < eng.acct_xfr_tail.len {
        pd = eng.acct_xfr_tail[di];
        if pd >= 0 {
            if u128_eq(eng.transfers[pd].debit_account_id, eng.accounts[di].id) {
                eng.xfr_next_d[pd] = xi;
            } else {
                eng.xfr_next_c[pd] = xi;
            }
        } else {
            eng.acct_xfr_head[di] = xi;
        }
        eng.acct_xfr_tail[di] = xi;
    }
    eng.xfr_prev_d.push(pd);
    eng.xfr_next_d.push(-1);
    var pc: i32 = -1;
    if ci >= 0 && ci != di && ci < eng.acct_xfr_tail.len {
        pc = eng.acct_xfr_tail[ci];
        if pc >= 0 {
            if u128_eq(eng.transfers[pc].debit_account_id, eng.accounts[ci].id) {
                eng.xfr_next_d[pc] = xi;
            } else {
                eng.xfr_next_c[pc] = xi;
            }
        } else {
            eng.acct_xfr_head[ci] = xi;
        }
        eng.acct_xfr_tail[ci] = xi;
    }
    eng.xfr_prev_c.push(pc);
    eng.xfr_next_c.push(-1);
}

// Strict LIFO unlink used exclusively by `UNDO_XFR_INSERT` rollback after popping `xf = eng.transfers.pop()`.
fn xfr_unlink_last(eng: LedgerEngine&, xf: const Transfer&) {
    let pd = eng.xfr_prev_d.pop();
    let _ = eng.xfr_next_d.pop();
    let pc = eng.xfr_prev_c.pop();
    let _ = eng.xfr_next_c.pop();
    let di, _ = acct_lookup(eng, xf.debit_account_id);
    if di >= 0 && di < eng.acct_xfr_tail.len {
        eng.acct_xfr_tail[di] = pd;
        if pd >= 0 {
            if u128_eq(eng.transfers[pd].debit_account_id, xf.debit_account_id) {
                eng.xfr_next_d[pd] = -1;
            } else {
                eng.xfr_next_c[pd] = -1;
            }
        } else {
            eng.acct_xfr_head[di] = -1;
        }
    }
    let ci, _ = acct_lookup(eng, xf.credit_account_id);
    if ci >= 0 && ci != di && ci < eng.acct_xfr_tail.len {
        eng.acct_xfr_tail[ci] = pc;
        if pc >= 0 {
            if u128_eq(eng.transfers[pc].debit_account_id, xf.credit_account_id) {
                eng.xfr_next_d[pc] = -1;
            } else {
                eng.xfr_next_c[pc] = -1;
            }
        } else {
            eng.acct_xfr_head[ci] = -1;
        }
    }
}

// Finds account index (`>= 0`) and hash-table slot (`sl`), or `(-1, empty_ht_slot)` if absent.
// Uses 1 B `acct_h2` tags + 64 B `acct_hot` to skip 128 B `Account` cache misses on hash collisions!
fn acct_lookup(eng: const LedgerEngine&, id: U128) -> i32, i32 {
    let cap = eng.acct_ht.len;
    let mask = (cap - 1) as! u64;
    let h = hash_u128(id);
    let tag = ledger_h2(h);
    var sl = (h & mask) as! i64;
    for _ in 0..cap {
        let t = eng.acct_h2[sl];
        if t == 0 { return -1, sl as! i32; }
        if t == tag {
            let idx = eng.acct_ht[sl] - 1;
            if idx >= 0 && u128_eq(eng.acct_hot[idx].id, id) { return idx, sl as! i32; }
        }
        sl = (sl + 1) & (cap - 1);
    }
    return -1, -1;
}

fn xfr_lookup(eng: const LedgerEngine&, id: U128) -> i32, i32 {
    let cap = eng.xfr_ht.len;
    let mask = (cap - 1) as! u64;
    let h = hash_u128(id);
    let tag = ledger_h2(h);
    var sl = (h & mask) as! i64;
    for _ in 0..cap {
        let t = eng.xfr_h2[sl];
        if t == 0 { return -1, sl as! i32; }
        if t == tag {
            let idx = eng.xfr_ht[sl] - 1;
            if idx >= 0 && u128_eq(eng.transfers[idx].id, id) { return idx, sl as! i32; }
        }
        sl = (sl + 1) & (cap - 1);
    }
    return -1, -1;
}

// ---- Pending Expiry Min-Heap (Pre-Batch Drain) ----

fn heap_push(eng: LedgerEngine&, node: ExpiryNode) {
    eng.exp_heap.push(node);
    var i = eng.exp_heap.len - 1;
    while i > 0 {
        let p = (i - 1) / 2;
        if eng.exp_heap[p].expires_ts <= eng.exp_heap[i].expires_ts { break; }
        let tmp = eng.exp_heap[p];
        eng.exp_heap[p] = eng.exp_heap[i];
        eng.exp_heap[i] = tmp;
        i = p;
    }
}

fn heap_pop(eng: LedgerEngine&) -> ExpiryNode {
    let top = eng.exp_heap[0];
    let last = eng.exp_heap.pop();
    if eng.exp_heap.len == 0 { return top; }
    eng.exp_heap[0] = last;
    var i: i64 = 0;
    let n = eng.exp_heap.len;
    while true {
        let l = 2 * i + 1;
        let r = 2 * i + 2;
        var sm = i;
        if l < n && eng.exp_heap[l].expires_ts < eng.exp_heap[sm].expires_ts { sm = l; }
        if r < n && eng.exp_heap[r].expires_ts < eng.exp_heap[sm].expires_ts { sm = r; }
        if sm == i { break; }
        let tmp = eng.exp_heap[i];
        eng.exp_heap[i] = eng.exp_heap[sm];
        eng.exp_heap[sm] = tmp;
        i = sm;
    }
    return top;
}

// Releases all pending transfers whose `expires_ts <= batch_ts` BEFORE evaluating the next batch.
fn expire_pending(eng: LedgerEngine&, batch_ts: u64) -> i64 {
    var expired: i64 = 0;
    while eng.exp_heap.len > 0 && eng.exp_heap[0].expires_ts <= batch_ts {
        let nd = heap_pop(eng);
        let xi = nd.xfr_idx as i64;
        if xi < 0 || xi >= eng.xfr_states.len { continue; }
        if eng.xfr_states[xi] != XFR_ST_PENDING { continue; }
        let tr = eng.transfers[xi];
        // Ignore stale heap entries left behind by rolled-back `FLAG_LINKED` pending transfers!
        if tr.timestamp != nd.xfr_ts { continue; }
        let di, _ = acct_lookup(eng, tr.debit_account_id);
        let ci, _ = acct_lookup(eng, tr.credit_account_id);
        if di >= 0 && ci >= 0 {
            let ndp, ok_d = u128_sub_checked(eng.accounts[di].debits_pending, tr.amount);
            let ncp, ok_c = u128_sub_checked(eng.accounts[ci].credits_pending, tr.amount);
            assert(ok_d && ok_c);
            eng.accounts[di].debits_pending = ndp;
            eng.accounts[ci].credits_pending = ncp;
            eng.xfr_states[xi] = XFR_ST_PENDING_EXPIRED;
            eng.expired_count += 1;
            expired += 1;
        }
    }
    return expired;
}

// ---- Atomic `FLAG_LINKED` Rollback ----

fn rollback_undo_to(eng: LedgerEngine&, mark: i64) {
    eng.pending_exp.clear();
    while eng.undo_stack.len > mark {
        let u = eng.undo_stack.pop();
        if u.kind == UNDO_ACCT_BAL {
            let ai = u.slot_idx as i64;
            eng.accounts[ai].debits_pending = u.prev_dp;
            eng.accounts[ai].debits_posted = u.prev_dpost;
            eng.accounts[ai].credits_pending = u.prev_cp;
            eng.accounts[ai].credits_posted = u.prev_cpost;
            eng.accounts[ai].flags = u.prev_flags;
            acct_sync_hot(eng, ai);
            while u.ht_slot >= 0 && eng.bal_history.len > u.ht_slot {
                let _ = eng.bal_history.pop();
            }
        } else if u.kind == UNDO_XFR_STATE {
            eng.xfr_states[u.slot_idx as i64] = u.prev_state;
        } else if u.kind == UNDO_XFR_INSERT {
            let xf = eng.transfers.pop();
            let _ = eng.xfr_states.pop();
            xfr_unlink_last(eng, xf);
            if u.ht_slot >= 0 { eng.xfr_ht[u.ht_slot as i64] = 0; eng.xfr_h2[u.ht_slot as i64] = 0; }
        } else if u.kind == UNDO_ACCT_INSERT {
            let _ = eng.accounts.pop();
            let _ = eng.acct_hot.pop();
            let _ = eng.acct_xfr_head.pop();
            let _ = eng.acct_xfr_tail.pop();
            if u.ht_slot >= 0 { eng.acct_ht[u.ht_slot as i64] = 0; eng.acct_h2[u.ht_slot as i64] = 0; }
        }
    }
    eng.rollbacks += 1;
}

fn push_acct_bal_undo(eng: LedgerEngine&, ai: i32) {
    let a = eng.accounts[ai];
    eng.undo_stack.push(UndoEntry {
        kind:       UNDO_ACCT_BAL,
        prev_flags: a.flags,
        slot_idx:   ai,
        ht_slot:    eng.bal_history.len as! i32,
        prev_dp:    a.debits_pending,
        prev_dpost: a.debits_posted,
        prev_cp:    a.credits_pending,
        prev_cpost: a.credits_posted,
        ..
    });
}

fn record_acct_history(eng: LedgerEngine&, ai: i32, ts: u64) {
    let a = eng.accounts[ai];
    if (a.flags & ACCT_FLAG_HISTORY) != 0 {
        eng.bal_history.push(AccountBalanceHist {
            account_id:      a.id,
            debits_pending:  a.debits_pending,
            debits_posted:   a.debits_posted,
            credits_pending: a.credits_pending,
            credits_posted:  a.credits_posted,
            timestamp:       ts,
        });
    }
}

// ============================================================================
// 5. Account Creation & Transfer Execution (Exact TigerBeetle Semantics)
// ============================================================================

pure fn acct_matches_idempotent(a: const Account&, b: const Account&) -> bool {
    return a.ledger == b.ledger && a.code == b.code &&
           u128_eq(a.user_data_128, b.user_data_128) &&
           a.user_data_64 == b.user_data_64 && a.user_data_32 == b.user_data_32;
}

fn xfr_matches_idempotent(eng: const LedgerEngine&, a: const Transfer&, b: const Transfer&) -> bool {
    let is_post = (a.flags & XFR_FLAG_POST_PENDING_TRANSFER) != 0;
    let is_void = (a.flags & XFR_FLAG_VOID_PENDING_TRANSFER) != 0;
    if is_post || is_void {
        if !u128_eq(a.pending_id, b.pending_id) { return false; }
        if !u128_is_zero(b.debit_account_id) && !u128_eq(a.debit_account_id, b.debit_account_id) { return false; }
        if !u128_is_zero(b.credit_account_id) && !u128_eq(a.credit_account_id, b.credit_account_id) { return false; }
        if b.ledger != 0 && a.ledger != b.ledger { return false; }
        if b.code != 0 && a.code != b.code { return false; }
        if b.timeout != a.timeout { return false; }
        if !u128_eq(a.user_data_128, b.user_data_128) ||
           a.user_data_64 != b.user_data_64 || a.user_data_32 != b.user_data_32 { return false; }
        if is_void {
            if u128_is_zero(b.amount) { return true; }
            let p_xi, _ = xfr_lookup(eng, a.pending_id);
            return p_xi >= 0 && u128_eq(b.amount, eng.transfers[p_xi].amount);
        }
        // `POST_PENDING`: allow `U128_MAX` retry when full pending amount was posted!
        if u128_eq(a.amount, b.amount) { return true; }
        if u128_is_max(b.amount) {
            let p_xi, _ = xfr_lookup(eng, a.pending_id);
            return p_xi >= 0 && u128_eq(a.amount, eng.transfers[p_xi].amount);
        }
        return false;
    }
    return u128_eq(a.debit_account_id, b.debit_account_id) &&
           u128_eq(a.credit_account_id, b.credit_account_id) &&
           u128_eq(a.amount, b.amount) &&
           u128_eq(a.pending_id, b.pending_id) &&
           a.timeout == b.timeout && a.ledger == b.ledger && a.code == b.code &&
           u128_eq(a.user_data_128, b.user_data_128) &&
           a.user_data_64 == b.user_data_64 && a.user_data_32 == b.user_data_32;
}

fn apply_one_account(eng: LedgerEngine&, acct_in: const Account&, ts: u64, record_undo: bool) -> LedgerErr {
    if u128_is_zero(acct_in.id) { return LedgerErr.IdMustNotBeZero; }
    if u128_is_max(acct_in.id) { return LedgerErr.IdMustNotBeIntMax; }
    if (acct_in.flags & (~ACCT_FLAGS_VALID_MASK)) != 0 { return LedgerErr.InvalidFlags; }
    let dcap = (acct_in.flags & ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS) != 0;
    let ccap = (acct_in.flags & ACCT_FLAG_CREDITS_MUST_NOT_EXCEED_DEBITS) != 0;
    if dcap && ccap { return LedgerErr.FlagsAreMutuallyExclusive; }
    if acct_in.ledger == 0 { return LedgerErr.LedgerMustNotBeZero; }
    if acct_in.code == 0 { return LedgerErr.CodeMustNotBeZero; }
    if !u128_is_zero(acct_in.debits_pending) || !u128_is_zero(acct_in.debits_posted) {
        return LedgerErr.DebitsMustBeZero;
    }
    if !u128_is_zero(acct_in.credits_pending) || !u128_is_zero(acct_in.credits_posted) {
        return LedgerErr.CreditsMustBeZero;
    }

    let existing, ht_sl = acct_lookup(eng, acct_in.id);
    if existing >= 0 {
        if (eng.accounts[existing].flags & (~ACCT_FLAG_LINKED)) != (acct_in.flags & (~ACCT_FLAG_LINKED)) {
            return LedgerErr.ExistsWithDifferentFlags;
        }
        if !acct_matches_idempotent(eng.accounts[existing], acct_in) {
            return LedgerErr.ExistsWithDifferentFields;
        }
        return LedgerErr.Exists;
    }
    if eng.accounts.len >= eng.max_accounts || ht_sl < 0 { return LedgerErr.TableFull; }
    var stored = acct_in;
    stored.timestamp = ts;
    let idx = eng.accounts.len as! i32;
    eng.accounts.push(stored);
    acct_sync_hot(eng, idx);
    acct_push_links(eng);
    eng.acct_ht[ht_sl as i64] = idx + 1;
    eng.acct_h2[ht_sl as i64] = ledger_h2(hash_u128(stored.id));
    if record_undo {
        eng.undo_stack.push(UndoEntry { kind: UNDO_ACCT_INSERT, slot_idx: idx, ht_slot: ht_sl, .. });
    }
    return LedgerErr.Ok;
}

fn create_accounts_batch(eng: LedgerEngine&, accts: const Account[:], batch_ts: u64,
                         errs_out: BatchResult[>..]&) -> i64 {
    errs_out.clear();
    let ts_base = if batch_ts > eng.last_ts { batch_ts } else { eng.last_ts + 1 };
    let n = accts.len;
    var chain_start: i64 = -1;
    var chain_undo_mark: i64 = 0;
    var chain_failed = false;
    var applied: i64 = 0;

    for i in 0..n {
        let is_linked = (accts[i].flags & ACCT_FLAG_LINKED) != 0;
        let in_chain = chain_start >= 0;
        if is_linked && !in_chain {
            chain_start = i;
            chain_undo_mark = eng.undo_stack.len;
            chain_failed = false;
        }
        // Trailing unclosed `FLAG_LINKED` at `n - 1` fails atomically with ONE `LinkedEventChainOpen`!
        if is_linked && i == n - 1 {
            if !chain_failed {
                rollback_undo_to(eng, chain_undo_mark);
                for j in chain_start..i {
                    errs_out.push(BatchResult { index: j as! i32, err: LedgerErr.LinkedEventFailed });
                }
            }
            errs_out.push(BatchResult { index: i as! i32, err: LedgerErr.LinkedEventChainOpen });
            chain_start = -1;
            chain_failed = false;
            continue;
        }
        let rec_undo = is_linked || (chain_start >= 0);
        var e = LedgerErr.Ok;
        if chain_failed {
            e = LedgerErr.LinkedEventFailed;
            errs_out.push(BatchResult { index: i as! i32, err: LedgerErr.LinkedEventFailed });
        } else {
            e = apply_one_account(eng, accts[i], ts_base + (i as! u64), rec_undo);
            if e != LedgerErr.Ok {
                if chain_start >= 0 {
                    rollback_undo_to(eng, chain_undo_mark);
                    for j in chain_start..i {
                        errs_out.push(BatchResult { index: j as! i32, err: LedgerErr.LinkedEventFailed });
                    }
                    errs_out.push(BatchResult { index: i as! i32, err: e });
                    chain_failed = true;
                } else {
                    errs_out.push(BatchResult { index: i as! i32, err: e });
                }
            }
        }
        if !is_linked {
            if chain_start >= 0 {
                if !chain_failed {
                    applied += (i - chain_start + 1);
                    eng.undo_stack.pop_n(eng.undo_stack.len - chain_undo_mark);
                }
                chain_start = -1;
                chain_failed = false;
            } else if e == LedgerErr.Ok {
                applied += 1;
            }
        }
    }
    eng.last_ts = if n > 0 { ts_base + ((n - 1) as! u64) } else { ts_base };
    eng.batches_ok += 1;
    return applied;
}

// Validates unconditional `U128` posted+pending overflow AND optional account balance caps.
pure fn check_caps_vals(flags: u16, d_post: U128, d_pend: U128, c_post: U128, c_pend: U128) -> LedgerErr {
    let tot_d, ok_d = u128_add_checked(d_post, d_pend);
    if !ok_d { return LedgerErr.OverflowDebitsPosted; }
    let tot_c, ok_c = u128_add_checked(c_post, c_pend);
    if !ok_c { return LedgerErr.OverflowCreditsPosted; }
    if (flags & ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS) != 0 && u128_lt(c_post, tot_d) {
        return LedgerErr.ExceedsCredits;
    }
    if (flags & ACCT_FLAG_CREDITS_MUST_NOT_EXCEED_DEBITS) != 0 && u128_lt(d_post, tot_c) {
        return LedgerErr.ExceedsDebits;
    }
    return LedgerErr.Ok;
}

pure fn check_acct_caps(a: const Account&) -> LedgerErr {
    return check_caps_vals(a.flags, a.debits_posted, a.debits_pending, a.credits_posted, a.credits_pending);
}

fn apply_one_transfer(eng: LedgerEngine&, xfr_in: const Transfer&, ts: u64, record_undo: bool) -> LedgerErr {
    if u128_is_zero(xfr_in.id) { return LedgerErr.IdMustNotBeZero; }
    if u128_is_max(xfr_in.id) { return LedgerErr.IdMustNotBeIntMax; }
    if (xfr_in.flags & (~XFR_FLAGS_VALID_MASK)) != 0 { return LedgerErr.InvalidFlags; }

    let is_pend = (xfr_in.flags & XFR_FLAG_PENDING) != 0;
    let is_post = (xfr_in.flags & XFR_FLAG_POST_PENDING_TRANSFER) != 0;
    let is_void = (xfr_in.flags & XFR_FLAG_VOID_PENDING_TRANSFER) != 0;
    let is_bal = (xfr_in.flags & (XFR_FLAG_BALANCING_DEBIT | XFR_FLAG_BALANCING_CREDIT)) != 0;
    let is_close = (xfr_in.flags & (XFR_FLAG_CLOSING_DEBIT | XFR_FLAG_CLOSING_CREDIT)) != 0;
    if (is_pend && (is_post || is_void)) || (is_post && is_void) ||
       (is_bal && (is_post || is_void)) || (is_close && (is_pend || is_void)) {
        return LedgerErr.FlagsAreMutuallyExclusive;
    }
    if xfr_in.timeout > 0 && !is_pend { return LedgerErr.TimeoutReservedForPendingTransfer; }
    if (is_post || is_void) && u128_is_zero(xfr_in.pending_id) { return LedgerErr.PendingIdMustNotBeZero; }
    if !is_post && !is_void && !u128_is_zero(xfr_in.pending_id) { return LedgerErr.PendingIdMustBeZero; }

    // Idempotency check on transfer ID (hot RAM + fail-closed Cold BinaryFuse16 guard against double-spend!)
    let ex_xi, xht_sl = xfr_lookup(eng, xfr_in.id);
    if ex_xi >= 0 {
        if (eng.transfers[ex_xi].flags & (~XFR_FLAG_LINKED)) != (xfr_in.flags & (~XFR_FLAG_LINKED)) {
            return LedgerErr.ExistsWithDifferentFlags;
        }
        if !xfr_matches_idempotent(eng, eng.transfers[ex_xi], xfr_in) {
            return LedgerErr.ExistsWithDifferentFields;
        }
        return LedgerErr.Exists;
    }
    if ledger_xfr_may_exist_cold(eng, xfr_in.id) {
        var cleared = false;
        for ci in 0..eng.cold_fp_cleared.len {
            if u128_eq(eng.cold_fp_cleared[ci], xfr_in.id) {
                cleared = true;
                break;
            }
        }
        if !cleared {
            return LedgerErr.Exists;
        }
        eng.cold_fp_rescued += 1;
    }
    if eng.transfers.len >= eng.max_transfers || xht_sl < 0 { return LedgerErr.TableFull; }

    // ---- Case A: `POST_PENDING_TRANSFER` or `VOID_PENDING_TRANSFER` ----
    if is_post || is_void {
        let p_xi, _ = xfr_lookup(eng, xfr_in.pending_id);
        if p_xi < 0 { return LedgerErr.PendingTransferNotFound; }
        let pst = eng.xfr_states[p_xi];
        if pst == XFR_ST_POSTED { return LedgerErr.PendingTransferNotPending; }
        if pst == XFR_ST_PENDING_POSTED { return LedgerErr.PendingTransferAlreadyPosted; }
        if pst == XFR_ST_PENDING_VOIDED { return LedgerErr.PendingTransferAlreadyVoided; }
        if pst == XFR_ST_PENDING_EXPIRED { return LedgerErr.PendingTransferExpired; }
        let pt = eng.transfers[p_xi];
        if !u128_is_zero(xfr_in.debit_account_id) && !u128_eq(xfr_in.debit_account_id, pt.debit_account_id) {
            return LedgerErr.PendingIdDifferent;
        }
        if !u128_is_zero(xfr_in.credit_account_id) && !u128_eq(xfr_in.credit_account_id, pt.credit_account_id) {
            return LedgerErr.PendingIdDifferent;
        }
        if xfr_in.ledger != 0 && xfr_in.ledger != pt.ledger { return LedgerErr.LedgerMismatch; }

        let di, _ = acct_lookup(eng, pt.debit_account_id);
        let ci, _ = acct_lookup(eng, pt.credit_account_id);
        if di < 0 { return LedgerErr.DebitAccountNotFound; }
        if ci < 0 { return LedgerErr.CreditAccountNotFound; }
        if (eng.accounts[di].flags & ACCT_FLAG_CLOSED) != 0 || (eng.accounts[ci].flags & ACCT_FLAG_CLOSED) != 0 {
            return LedgerErr.AccountClosed;
        }

        // Exact TigerBeetle POST_PENDING amount rules:
        //   - VOID_PENDING => post_amt = 0, full pending released
        //   - POST_PENDING with `amount == U128_MAX` => full `pt.amount` posted
        //   - POST_PENDING with `amount == 0` => posts 0, voids full pending remainder!
        //   - POST_PENDING with `0 < amount <= pt.amount` => posts `amount`, voids remainder
        //   - POST_PENDING with `amount > pt.amount` (and != U128_MAX) => `ExceedsPendingTransferAmount`
        var post_amt = u128_zero();
        if is_post {
            if u128_is_max(xfr_in.amount) {
                post_amt = pt.amount;
            } else if u128_lt(pt.amount, xfr_in.amount) {
                return LedgerErr.ExceedsPendingTransferAmount;
            } else {
                post_amt = xfr_in.amount;
            }
        }

        // Compute candidate new balances before mutating (fail closed on any overflow or cap violation).
        let d_acct = eng.accounts[di];
        let c_acct = eng.accounts[ci];
        let new_d_pend, ok_dp = u128_sub_checked(d_acct.debits_pending, pt.amount);
        let new_c_pend, ok_cp = u128_sub_checked(c_acct.credits_pending, pt.amount);
        if !ok_dp || !ok_cp { return LedgerErr.OverflowDebitsPending; }
        let new_d_post, ok_dpo = u128_add_checked(d_acct.debits_posted, post_amt);
        if !ok_dpo { return LedgerErr.OverflowDebitsPosted; }
        let new_c_post, ok_cpo = u128_add_checked(c_acct.credits_posted, post_amt);
        if !ok_cpo { return LedgerErr.OverflowCreditsPosted; }

        var cand_d = d_acct;
        cand_d.debits_pending = new_d_pend;
        cand_d.debits_posted = new_d_post;
        var cand_c = c_acct;
        cand_c.credits_pending = new_c_pend;
        cand_c.credits_posted = new_c_post;

        let err_d = check_acct_caps(cand_d);
        if err_d != LedgerErr.Ok { return err_d; }
        let err_c = check_acct_caps(cand_c);
        if err_c != LedgerErr.Ok { return err_c; }

        if record_undo {
            push_acct_bal_undo(eng, di);
            push_acct_bal_undo(eng, ci);
            eng.undo_stack.push(UndoEntry { kind: UNDO_XFR_STATE, slot_idx: p_xi, prev_state: pst, .. });
        }
        eng.accounts[di] = cand_d;
        eng.accounts[ci] = cand_c;
        if is_post {
            if (xfr_in.flags & XFR_FLAG_CLOSING_DEBIT) != 0 { eng.accounts[di].flags |= ACCT_FLAG_CLOSED; }
            if (xfr_in.flags & XFR_FLAG_CLOSING_CREDIT) != 0 { eng.accounts[ci].flags |= ACCT_FLAG_CLOSED; }
        }
        record_acct_history(eng, di, ts);
        record_acct_history(eng, ci, ts);
        eng.xfr_states[p_xi] = if is_post { XFR_ST_PENDING_POSTED } else { XFR_ST_PENDING_VOIDED };

        var stored = xfr_in;
        stored.debit_account_id = pt.debit_account_id;
        stored.credit_account_id = pt.credit_account_id;
        stored.amount = post_amt;
        stored.ledger = pt.ledger;
        stored.code = if xfr_in.code != 0 { xfr_in.code } else { pt.code };
        stored.timestamp = ts;
        let idx = eng.transfers.len as! i32;
        eng.transfers.push(stored);
        eng.xfr_states.push(XFR_ST_POSTED);
        xfr_link_accounts(eng, idx, di, ci);
        eng.xfr_ht[xht_sl as i64] = idx + 1;
        eng.xfr_h2[xht_sl as i64] = ledger_h2(hash_u128(stored.id));
        acct_sync_hot(eng, di);
        acct_sync_hot(eng, ci);
        if record_undo {
            eng.undo_stack.push(UndoEntry { kind: UNDO_XFR_INSERT, slot_idx: idx, ht_slot: xht_sl, .. });
        }
        return LedgerErr.Ok;
    }

    // ---- Case B: Standard Posted or New Pending Transfer ----
    if u128_eq(xfr_in.debit_account_id, xfr_in.credit_account_id) {
        return LedgerErr.AccountsMustBeDifferent;
    }
    if xfr_in.ledger == 0 { return LedgerErr.LedgerMustNotBeZero; }
    if xfr_in.code == 0 { return LedgerErr.CodeMustNotBeZero; }

    let di, _ = acct_lookup(eng, xfr_in.debit_account_id);
    if di < 0 { return LedgerErr.DebitAccountNotFound; }
    let ci, _ = acct_lookup(eng, xfr_in.credit_account_id);
    if ci < 0 { return LedgerErr.CreditAccountNotFound; }

    let d_ledger = eng.accounts[di].ledger;
    let c_ledger = eng.accounts[ci].ledger;
    if d_ledger != c_ledger { return LedgerErr.AccountsMustHaveSameLedger; }
    if d_ledger != xfr_in.ledger { return LedgerErr.LedgerMismatch; }

    let d_flags = eng.accounts[di].flags;
    let c_flags = eng.accounts[ci].flags;
    if (d_flags & ACCT_FLAG_CLOSED) != 0 || (c_flags & ACCT_FLAG_CLOSED) != 0 {
        return LedgerErr.AccountClosed;
    }
    var eff_amt = xfr_in.amount;
    if (xfr_in.flags & XFR_FLAG_BALANCING_DEBIT) != 0 {
        let d_used, ok_du = u128_add_checked(eng.accounts[di].debits_posted, eng.accounts[di].debits_pending);
        let d_avail = if ok_du && u128_le(d_used, eng.accounts[di].credits_posted) {
            u128_sub(eng.accounts[di].credits_posted, d_used)
        } else { u128_zero() };
        if u128_lt(d_avail, eff_amt) { eff_amt = d_avail; }
    }
    if (xfr_in.flags & XFR_FLAG_BALANCING_CREDIT) != 0 {
        let c_used, ok_cu = u128_add_checked(eng.accounts[ci].credits_posted, eng.accounts[ci].credits_pending);
        let c_avail = if ok_cu && u128_le(c_used, eng.accounts[ci].debits_posted) {
            u128_sub(eng.accounts[ci].debits_posted, c_used)
        } else { u128_zero() };
        if u128_lt(c_avail, eff_amt) { eff_amt = c_avail; }
    }
    var nd_post = eng.accounts[di].debits_posted;
    var nd_pend = eng.accounts[di].debits_pending;
    var nc_post = eng.accounts[ci].credits_posted;
    var nc_pend = eng.accounts[ci].credits_pending;
    if is_pend {
        let nd, ok_d = u128_add_checked(nd_pend, eff_amt);
        if !ok_d { return LedgerErr.OverflowDebitsPending; }
        let nc, ok_c = u128_add_checked(nc_pend, eff_amt);
        if !ok_c { return LedgerErr.OverflowCreditsPending; }
        nd_pend = nd;
        nc_pend = nc;
    } else {
        let nd, ok_d = u128_add_checked(nd_post, eff_amt);
        if !ok_d { return LedgerErr.OverflowDebitsPosted; }
        let nc, ok_c = u128_add_checked(nc_post, eff_amt);
        if !ok_c { return LedgerErr.OverflowCreditsPosted; }
        nd_post = nd;
        nc_post = nc;
    }

    let err_d = check_caps_vals(d_flags, nd_post, nd_pend, eng.accounts[di].credits_posted, eng.accounts[di].credits_pending);
    if err_d != LedgerErr.Ok { return err_d; }
    let err_c = check_caps_vals(c_flags, eng.accounts[ci].debits_posted, eng.accounts[ci].debits_pending, nc_post, nc_pend);
    if err_c != LedgerErr.Ok { return err_c; }

    if record_undo {
        push_acct_bal_undo(eng, di);
        push_acct_bal_undo(eng, ci);
    }
    if is_pend {
        eng.accounts[di].debits_pending = nd_pend;
        eng.accounts[ci].credits_pending = nc_pend;
    } else {
        eng.accounts[di].debits_posted = nd_post;
        eng.accounts[ci].credits_posted = nc_post;
    }
    if (xfr_in.flags & XFR_FLAG_CLOSING_DEBIT) != 0 { eng.accounts[di].flags |= ACCT_FLAG_CLOSED; }
    if (xfr_in.flags & XFR_FLAG_CLOSING_CREDIT) != 0 { eng.accounts[ci].flags |= ACCT_FLAG_CLOSED; }
    record_acct_history(eng, di, ts);
    record_acct_history(eng, ci, ts);

    var stored = xfr_in;
    stored.amount = eff_amt;
    stored.timestamp = ts;
    let idx = eng.transfers.len as! i32;
    eng.transfers.push(stored);
    eng.xfr_states.push(if is_pend { XFR_ST_PENDING } else { XFR_ST_POSTED });
    xfr_link_accounts(eng, idx, di, ci);
    eng.xfr_ht[xht_sl as i64] = idx + 1;
    eng.xfr_h2[xht_sl as i64] = ledger_h2(hash_u128(stored.id));
    acct_sync_hot(eng, di);
    acct_sync_hot(eng, ci);
    if record_undo {
        eng.undo_stack.push(UndoEntry { kind: UNDO_XFR_INSERT, slot_idx: idx, ht_slot: xht_sl, .. });
    }
    if is_pend && stored.timeout > 0 {
        let dur_ns = (stored.timeout as u64) * 1000000000;
        let exp_ts = if dur_ns <= U64_MAX - ts { ts + dur_ns } else { U64_MAX };
        let node = ExpiryNode { expires_ts: exp_ts, xfr_ts: ts, xfr_idx: idx };
        // Inside `FLAG_LINKED`, stage expiry node and push to `exp_heap` ONLY when chain commits (0 zombies!).
        if record_undo {
            eng.pending_exp.push(node);
        } else {
            heap_push(eng, node);
        }
    }
    return LedgerErr.Ok;
}

// Executes a batch of up to 8,190 transfers with:
//   1. Pre-batch pending expiry min-heap drain (`batch_ts >= expires_ts`),
//   2. Inline 16-ahead `PREFETCHW`/`prefetch_read` over debit/credit account & transfer hash buckets (true L1/L2 MLP),
//   3. Atomic `FLAG_LINKED` chains (`LinkedEventFailed` + `LinkedEventChainOpen`).
fn create_transfers_batch(eng: LedgerEngine&, xfrs: const Transfer[:], batch_ts: u64,
                          errs_out: BatchResult[>..]&) -> i64 {
    errs_out.clear();
    let ts_base = if batch_ts > eng.last_ts { batch_ts } else { eng.last_ts + 1 };
    let _ = expire_pending(eng, ts_base);

    let n = xfrs.len;
    let ht_len = eng.acct_ht.len;
    let ht_mask = if ht_len > 0 { (ht_len - 1) as! u64 } else { 0 as u64 };
    let xht_len = eng.xfr_ht.len;
    let xht_mask = if xht_len > 0 { (xht_len - 1) as! u64 } else { 0 as u64 };
    if ht_len > 0 && xht_len > 0 {
        let warm = if n < ilp::PREFETCH_DIST { n } else { ilp::PREFETCH_DIST };
        for w in 0..warm {
            let xs = (hash_u128(xfrs[w].id) & xht_mask) as! i64;
            let ds = (hash_u128(xfrs[w].debit_account_id) & ht_mask) as! i64;
            let cs = (hash_u128(xfrs[w].credit_account_id) & ht_mask) as! i64;
            // 53B-VERIF-UNIFY: 16-ahead PREFETCHW on written transfer buckets (`xfr_h2`/`xfr_ht`, Zen2 1.54-1.65x).
            prefetch_write(eng.xfr_h2[xs], 3);
            prefetch_write(eng.xfr_ht[xs], 3);
            prefetch_read(eng.acct_h2[ds], 2);
            prefetch_read(eng.acct_ht[ds], 2);
            prefetch_read(eng.acct_h2[cs], 2);
            prefetch_read(eng.acct_ht[cs], 2);
        }
    }

    var chain_start: i64 = -1;
    var chain_undo_mark: i64 = 0;
    var chain_failed = false;
    var applied: i64 = 0;

    for i in 0..n {
        if ht_len > 0 && xht_len > 0 {
            // Stage 43B/43D + 53B-VERIF-UNIFY 2-hop AMAC prefetch:
            //   Hop 1 (`i + 16`): `PREFETCHW` written transfer buckets (`xfr_h2`/`xfr_ht`) & `prefetch_read` account buckets
            //   Hop 2 (`i + 8`): `PREFETCHW` 64 B `AccountHot` structs in `eng.acct_hot[idx]`!
            if i + ilp::PREFETCH_DIST < n {
                let pf_i = i + ilp::PREFETCH_DIST;
                let xs = (hash_u128(xfrs[pf_i].id) & xht_mask) as! i64;
                let ds = (hash_u128(xfrs[pf_i].debit_account_id) & ht_mask) as! i64;
                let cs = (hash_u128(xfrs[pf_i].credit_account_id) & ht_mask) as! i64;
                prefetch_write(eng.xfr_h2[xs], 3);
                prefetch_write(eng.xfr_ht[xs], 3);
                prefetch_read(eng.acct_h2[ds], 2);
                prefetch_read(eng.acct_ht[ds], 2);
                prefetch_read(eng.acct_h2[cs], 2);
                prefetch_read(eng.acct_ht[cs], 2);
            }
            let pf2_d = ilp::PREFETCH_DIST >> 1;
            if i + pf2_d < n {
                let pf2 = i + pf2_d;
                let de = eng.acct_ht[(hash_u128(xfrs[pf2].debit_account_id) & ht_mask) as! i64];
                if de > 0 && (de - 1) < eng.acct_hot.len { prefetch_write(eng.acct_hot[(de - 1) as i64], 3); }
                let ce = eng.acct_ht[(hash_u128(xfrs[pf2].credit_account_id) & ht_mask) as! i64];
                if ce > 0 && (ce - 1) < eng.acct_hot.len { prefetch_write(eng.acct_hot[(ce - 1) as i64], 3); }
            }
        }
        let is_linked = (xfrs[i].flags & XFR_FLAG_LINKED) != 0;
        let in_chain = chain_start >= 0;
        if is_linked && !in_chain {
            chain_start = i;
            chain_undo_mark = eng.undo_stack.len;
            chain_failed = false;
            eng.pending_exp.clear();
        }
        // Trailing unclosed `FLAG_LINKED` at `n - 1` fails atomically with ONE `LinkedEventChainOpen`!
        if is_linked && i == n - 1 {
            if !chain_failed {
                rollback_undo_to(eng, chain_undo_mark);
                for j in chain_start..i {
                    errs_out.push(BatchResult { index: j as! i32, err: LedgerErr.LinkedEventFailed });
                }
            }
            errs_out.push(BatchResult { index: i as! i32, err: LedgerErr.LinkedEventChainOpen });
            chain_start = -1;
            chain_failed = false;
            continue;
        }
        let rec_undo = is_linked || (chain_start >= 0);
        var e = LedgerErr.Ok;
        if chain_failed {
            e = LedgerErr.LinkedEventFailed;
            errs_out.push(BatchResult { index: i as! i32, err: LedgerErr.LinkedEventFailed });
        } else {
            e = apply_one_transfer(eng, xfrs[i], ts_base + (i as! u64), rec_undo);
            if e != LedgerErr.Ok {
                if chain_start >= 0 {
                    rollback_undo_to(eng, chain_undo_mark);
                    for j in chain_start..i {
                        errs_out.push(BatchResult { index: j as! i32, err: LedgerErr.LinkedEventFailed });
                    }
                    errs_out.push(BatchResult { index: i as! i32, err: e });
                    chain_failed = true;
                } else {
                    errs_out.push(BatchResult { index: i as! i32, err: e });
                }
            }
        }
        if !is_linked {
            if chain_start >= 0 {
                if !chain_failed {
                    applied += (i - chain_start + 1);
                    eng.undo_stack.pop_n(eng.undo_stack.len - chain_undo_mark);
                    for pe in eng.pending_exp { heap_push(eng, pe); }
                    eng.pending_exp.clear();
                }
                chain_start = -1;
                chain_failed = false;
            } else if e == LedgerErr.Ok {
                applied += 1;
            }
        }
    }
    eng.last_ts = if n > 0 { ts_base + ((n - 1) as! u64) } else { ts_base };
    eng.batches_ok += 1;
    return applied;
}

// ============================================================================
// 6. Exact `U256` Global Conservation Audit & Wire/WAL Durability + MMR
// ============================================================================

// Verifies global double-entry conservation in exact `U256` AND every account's balance cap invariant.
fn audit_global_conservation(eng: const LedgerEngine&) -> bool {
    var sum_dp = u256_zero();
    var sum_cp = u256_zero();
    var sum_dpen = u256_zero();
    var sum_cpen = u256_zero();
    for a in eng.accounts {
        if check_acct_caps(a) != LedgerErr.Ok { return false; }
        sum_dp = u256_add_u128(sum_dp, a.debits_posted);
        sum_cp = u256_add_u128(sum_cp, a.credits_posted);
        sum_dpen = u256_add_u128(sum_dpen, a.debits_pending);
        sum_cpen = u256_add_u128(sum_cpen, a.credits_pending);
    }
    return u256_eq(sum_dp, sum_cp) && u256_eq(sum_dpen, sum_cpen);
}

// Wire/WAL batch serialization: `[tag:1][count:4][batch_ts:8][records: count * 128 B]` (zero padding overhead).
const BATCH_WIRE_HDR: i64 = 13;

fn encode_account_128(a: const Account&, dst: u8[:], off: i64) {
    u128_to_le_bytes(dst, off + 0, a.id);
    u128_to_le_bytes(dst, off + 16, a.debits_pending);
    u128_to_le_bytes(dst, off + 32, a.debits_posted);
    u128_to_le_bytes(dst, off + 48, a.credits_pending);
    u128_to_le_bytes(dst, off + 64, a.credits_posted);
    u128_to_le_bytes(dst, off + 80, a.user_data_128);
    binary::put_u64le(dst, off + 96, a.user_data_64);
    binary::put_u32le(dst, off + 104, a.user_data_32);
    binary::put_u32le(dst, off + 108, a.reserved);
    binary::put_u32le(dst, off + 112, a.ledger);
    binary::put_u16le(dst, off + 116, a.code);
    binary::put_u16le(dst, off + 118, a.flags);
    binary::put_u64le(dst, off + 120, a.timestamp);
}

fn decode_account_128(src: const u8[:], off: i64) -> Account {
    return Account {
        id:              u128_from_le_bytes(src, off + 0),
        debits_pending:  u128_from_le_bytes(src, off + 16),
        debits_posted:   u128_from_le_bytes(src, off + 32),
        credits_pending: u128_from_le_bytes(src, off + 48),
        credits_posted:  u128_from_le_bytes(src, off + 64),
        user_data_128:   u128_from_le_bytes(src, off + 80),
        user_data_64:    binary::u64le(src, off + 96),
        user_data_32:    binary::u32le(src, off + 104),
        reserved:        binary::u32le(src, off + 108),
        ledger:          binary::u32le(src, off + 112),
        code:            binary::u16le(src, off + 116),
        flags:           binary::u16le(src, off + 118),
        timestamp:       binary::u64le(src, off + 120),
    };
}

fn encode_transfer_128(t: const Transfer&, dst: u8[:], off: i64) {
    u128_to_le_bytes(dst, off + 0, t.id);
    u128_to_le_bytes(dst, off + 16, t.debit_account_id);
    u128_to_le_bytes(dst, off + 32, t.credit_account_id);
    u128_to_le_bytes(dst, off + 48, t.amount);
    u128_to_le_bytes(dst, off + 64, t.pending_id);
    u128_to_le_bytes(dst, off + 80, t.user_data_128);
    binary::put_u64le(dst, off + 96, t.user_data_64);
    binary::put_u32le(dst, off + 104, t.user_data_32);
    binary::put_u32le(dst, off + 108, t.timeout);
    binary::put_u32le(dst, off + 112, t.ledger);
    binary::put_u16le(dst, off + 116, t.code);
    binary::put_u16le(dst, off + 118, t.flags);
    binary::put_u64le(dst, off + 120, t.timestamp);
}

fn decode_transfer_128(src: const u8[:], off: i64) -> Transfer {
    return Transfer {
        id:                u128_from_le_bytes(src, off + 0),
        debit_account_id:  u128_from_le_bytes(src, off + 16),
        credit_account_id: u128_from_le_bytes(src, off + 32),
        amount:            u128_from_le_bytes(src, off + 48),
        pending_id:        u128_from_le_bytes(src, off + 64),
        user_data_128:     u128_from_le_bytes(src, off + 80),
        user_data_64:      binary::u64le(src, off + 96),
        user_data_32:      binary::u32le(src, off + 104),
        timeout:           binary::u32le(src, off + 108),
        ledger:            binary::u32le(src, off + 112),
        code:              binary::u16le(src, off + 116),
        flags:             binary::u16le(src, off + 118),
        timestamp:         binary::u64le(src, off + 120),
    };
}

fn encode_accounts_batch(accts: const Account[:], batch_ts: u64, out: u8[>..]&) -> bool {
    if accts.len < 0 || accts.len > MAX_LEDGER_BATCH { return false; }
    let needed = BATCH_WIRE_HDR + accts.len * 128;
    if out.len != needed { out.resize(needed, 0); }
    let dst = out[..];
    dst[0] = BATCH_TAG_ACCTS;
    binary::put_u32le(dst, 1, accts.len as! u32);
    binary::put_u64le(dst, 5, batch_ts);
    // Stage 43B: Direct 128 B zero-padding POD bulk copy (`#assert sizeof<Account> == 128`, little-endian)!
    if accts.len > 0 {
        let raw = bytes_of(accts);
        copy_from(dst[BATCH_WIRE_HDR..needed], raw);
    }
    return true;
}

fn encode_transfers_batch(xfrs: const Transfer[:], batch_ts: u64, out: u8[>..]&) -> bool {
    if xfrs.len < 0 || xfrs.len > MAX_LEDGER_BATCH { return false; }
    let needed = BATCH_WIRE_HDR + xfrs.len * 128;
    if out.len != needed { out.resize(needed, 0); }
    let dst = out[..];
    dst[0] = BATCH_TAG_XFRS;
    binary::put_u32le(dst, 1, xfrs.len as! u32);
    binary::put_u64le(dst, 5, batch_ts);
    // Stage 43B: Direct 128 B zero-padding POD bulk copy (`#assert sizeof<Transfer> == 128`, little-endian)!
    if xfrs.len > 0 {
        let raw = bytes_of(xfrs);
        copy_from(dst[BATCH_WIRE_HDR..needed], raw);
    }
    return true;
}

// Formats `"lb/<kind>/<seq>"` into a zero-alloc 32-byte stack buffer, returning byte length.
fn format_batch_key(kind_ch: u8, seq: u64, buf: u8[32]&) -> i64 {
    buf[0] = 108; // 'l'
    buf[1] = 98;  // 'b'
    buf[2] = 47;  // '/'
    buf[3] = kind_ch;
    buf[4] = 47;  // '/'
    var tmp: u8[24] = [0; 24];
    var d: i64 = 0;
    var v = seq;
    if v == 0 {
        tmp[0] = 48;
        d = 1;
    } else {
        while v > 0 {
            tmp[d] = (48 + (v % 10)) as! u8;
            v = v / 10;
            d += 1;
        }
    }
    for i in 0..d { buf[5 + i] = tmp[d - 1 - i]; }
    return 5 + d;
}

// Stage 43B: Shared WAL space/rotation guard for ledger batch commits (prevents failure on WAL wrap!).
fn ledger_ensure_wal_space<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, need_bytes: i64) -> bool {
    let wal_cap = gfork_core::effective_wal_cap(core);
    if need_bytes <= 0 || need_bytes > wal_cap { return false; }
    if (core.wal_tail_off as i64) + need_bytes <= wal_cap { return true; }
    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }
    return gfork_core::rotate_wal(core, dev, s);
}

// Durably writes an account or transfer batch as ONE multi-page CRC32C WAL frame (`GforkCore`) +
// CPU/IO-overlapped SIMD BLAKE3 MMR append (`tamper_evident == true`), then executes in RAM.
fn commit_accounts_wal<D>(eng: LedgerEngine&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          mlog: merkle_log::MerkleLog&, tamper_evident: bool,
                          accts: const Account[:], batch_ts: u64,
                          errs_out: BatchResult[>..]&) -> u64, i64, bool {
    let eff_ts = if batch_ts > eng.last_ts { batch_ts } else { eng.last_ts + 1 };
    if !encode_accounts_batch(accts, eff_ts, eng.wal_buf) { return 0, 0, false; }
    var kbuf: u8[32] = [0; 32];
    let klen = format_batch_key(97, eng.batches_ok + 1, kbuf); // 'a'
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + klen + eng.wal_buf.len);
    if !ledger_ensure_wal_space(core, dev, s, need) { return 0, 0, false; }
    var dig: u8[32] = [0; 32];
    var lsn: u64 = 0;
    var ok = false;
    if tamper_evident {
        lsn, ok = gfork_core::put_overlap(core, dev, s, LEDGER_TABLE_ID, kbuf[..klen], eng.wal_buf[..], eff_ts) {
            dig = blake3::hash(eng.wal_buf[..]);
        };
    } else {
        lsn, ok = gfork_core::put(core, dev, s, LEDGER_TABLE_ID, kbuf[..klen], eng.wal_buf[..], eff_ts);
    }
    if !ok { return 0, 0, false; }
    // CP-203 (Landmine #2): WAL commit already durable -> ALWAYS apply RAM first so WAL & RAM never split-brain!
    let n_ok = create_accounts_batch(eng, accts, eff_ts, errs_out);
    if tamper_evident {
        if merkle_log::append_leaf_digest(mlog, dig, lsn) < 0 { return lsn, n_ok, false; }
    }
    return lsn, n_ok, true;
}

// Shared CP-203 Cold BinaryFuse16 false-positive verifier (0% tax on 99.9985% negative path; clears on error!).
fn ledger_prepare_cold_fp_cleared<D>(eng: LedgerEngine&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                     xfrs: const Transfer[:]) -> bool {
    eng.cold_fp_cleared.clear();
    if eng.cold_xfr_descs.len == 0 || core.cold_gc_reclaimed_segs != 0 { return true; }
    for xi in 0..xfrs.len {
        let xid = xfrs[xi].id;
        let ex_ram, _ = xfr_lookup(eng, xid);
        if ex_ram < 0 && ledger_xfr_may_exist_cold(eng, xid) {
            let exists_disk, iok = ledger_xfr_exists_in_cold_segments(core, dev, s, xid);
            if !iok { eng.cold_fp_cleared.clear(); return false; }
            if !exists_disk { eng.cold_fp_cleared.push(xid); }
        }
    }
    return true;
}

fn commit_transfers_wal<D>(eng: LedgerEngine&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           mlog: merkle_log::MerkleLog&, tamper_evident: bool,
                           xfrs: const Transfer[:], batch_ts: u64,
                           errs_out: BatchResult[>..]&) -> u64, i64, bool {
    if !ledger_prepare_cold_fp_cleared(eng, core, dev, s, xfrs) { return 0, 0, false; }
    let eff_ts = if batch_ts > eng.last_ts { batch_ts } else { eng.last_ts + 1 };
    if !encode_transfers_batch(xfrs, eff_ts, eng.wal_buf) { eng.cold_fp_cleared.clear(); return 0, 0, false; }
    var kbuf: u8[32] = [0; 32];
    let klen = format_batch_key(116, eng.batches_ok + 1, kbuf); // 't'
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + klen + eng.wal_buf.len);
    if !ledger_ensure_wal_space(core, dev, s, need) { eng.cold_fp_cleared.clear(); return 0, 0, false; }
    var dig: u8[32] = [0; 32];
    var lsn: u64 = 0;
    var ok = false;
    if tamper_evident {
        lsn, ok = gfork_core::put_overlap(core, dev, s, LEDGER_TABLE_ID, kbuf[..klen], eng.wal_buf[..], eff_ts) {
            dig = blake3::hash(eng.wal_buf[..]);
        };
    } else {
        lsn, ok = gfork_core::put(core, dev, s, LEDGER_TABLE_ID, kbuf[..klen], eng.wal_buf[..], eff_ts);
    }
    if !ok { eng.cold_fp_cleared.clear(); return 0, 0, false; }
    // CP-203 (Landmine #2): WAL commit already durable -> ALWAYS apply to RAM first so WAL & RAM
    // NEVER split-brain even if optional `merkle_log` append fails!
    let n_ok = create_transfers_batch(eng, xfrs, eff_ts, errs_out);
    eng.cold_fp_cleared.clear();
    if tamper_evident {
        if merkle_log::append_leaf_digest(mlog, dig, lsn) < 0 { return lsn, n_ok, false; }
    }
    return lsn, n_ok, true;
}

// Stage 52B (`CP-205`, `X6`/`C1`): Fixed-RAM (`1,736 B`) Cone-0 `blake3::CompactMmr` tamper-evident transfer committer
// (supersedes `96 B/write`-leaking `MerkleLog` -> 11,060x RAM cut with bit-identical RFC 6962 roots!).
fn commit_transfers_compact_mmr<D>(eng: LedgerEngine&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                   mmr: blake3::CompactMmr&, xfrs: const Transfer[:], batch_ts: u64,
                                   errs_out: BatchResult[>..]&) -> u64, i64, bool {
    if xfrs.len == 0 { errs_out.clear(); return core.bounds.tail, 0, true; }
    if !ledger_prepare_cold_fp_cleared(eng, core, dev, s, xfrs) { return 0, 0, false; }
    let eff_ts = if batch_ts > eng.last_ts { batch_ts } else { eng.last_ts + 1 };
    if !encode_transfers_batch(xfrs, eff_ts, eng.wal_buf) { eng.cold_fp_cleared.clear(); return 0, 0, false; }
    var kbuf: u8[32] = [0; 32];
    let klen = format_batch_key(116, eng.batches_ok + 1, kbuf);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + klen + eng.wal_buf.len);
    if !ledger_ensure_wal_space(core, dev, s, need) { eng.cold_fp_cleared.clear(); return 0, 0, false; }
    var dig: u8[32] = [0; 32];
    let lsn, ok = gfork_core::put_overlap(core, dev, s, LEDGER_TABLE_ID, kbuf[..klen], eng.wal_buf[..], eff_ts) {
        dig = blake3::hash(eng.wal_buf[..]);
    };
    if !ok { eng.cold_fp_cleared.clear(); return 0, 0, false; }
    let n_ok = create_transfers_batch(eng, xfrs, eff_ts, errs_out);
    eng.cold_fp_cleared.clear();
    let _ = blake3::mmr_append(mmr, dig);
    return lsn, n_ok, true;
}

// 95/5 zero-config durable batch committers (no dummy `MerkleLog` required when tamper_evident is off!).
fn commit_accounts<D>(eng: LedgerEngine&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                      accts: const Account[:], batch_ts: u64,
                      errs_out: BatchResult[>..]&) -> u64, i64, bool {
    var unused_mlog = merkle_log::MerkleLog {};
    return commit_accounts_wal(eng, core, dev, s, unused_mlog, false, accts, batch_ts, errs_out);
}

fn commit_transfers<D>(eng: LedgerEngine&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                       xfrs: const Transfer[:], batch_ts: u64,
                       errs_out: BatchResult[>..]&) -> u64, i64, bool {
    var unused_mlog = merkle_log::MerkleLog {};
    return commit_transfers_wal(eng, core, dev, s, unused_mlog, false, xfrs, batch_ts, errs_out);
}

// 95/5 zero-config scoped RAII durable opener mirroring `gfork_kv::kv_open<F>`:
// auto create-or-recover + replay + conservation audit + `defer direct_close`!
fn ledger_open<F>(path: const u8[:],
                  max_accounts: i64 = 65536,
                  max_transfers: i64 = 262144,
                  wal_zone_bytes: i64 = 16777216,
                  disk_cap_bytes: i64 = 268435456) -> bool {
    if path.len == 0 { return false; }
    var sl: i64 = path.len - 1;
    while sl >= 0 && path[sl] != '/' && path[sl] != '\\' { sl -= 1; }
    let dir_path: const u8[:] = if sl == 0 { "/" }
                                else if sl == 2 && path[1] == ':' { path[..3] }
                                else if sl > 0 { path[..sl] }
                                else { "." };
    var eng = LedgerEngine {};
    ledger_init(eng, max_accounts, max_transfers);
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::DirectIoRing {};
    var s = sim::Sim {};
    sim::init_seed(s, 1, 1000000);
    s.buggify_on = false;
    s.check_cov = false;
    let create_fresh = !file_exists(path);
    let ccfg = gfork_core::CoreConfig {
        wal_zone_bytes: wal_zone_bytes,
        disk_cap_bytes: disk_cap_bytes,
    };
    if !gfork_core::open_direct(core, dev, s, dir_path, path, ccfg, create_fresh) { return false; }
    defer { storage_sim::direct_close(dev); }
    if !create_fresh {
        if !replay_from_core_dev(eng, core, dev, s) { return false; }
    }
    F(eng, core, dev, s);
    return true;
}

const CKPT_XIDS_MAGIC: u32 = 0x53444958; // "XIDS" optional completed-transfer dedup tail

fn encode_completed_xfr_tail(eng: const LedgerEngine&, max_extra: i64, out: u8[>..]&) -> bool {
    var done_idxs: i64[>..] = [];
    for i in 0..eng.transfers.len {
        if i < eng.xfr_states.len && eng.xfr_states[i] != XFR_ST_PENDING {
            done_idxs.push(i);
        }
    }
    if done_idxs.len == 0 && eng.cold_xfr_descs.len == 0 { return true; }
    var descs: bits::BinaryFuseDesc[>..] = [];
    for d in eng.cold_xfr_descs { descs.push(d); }
    var fp: u16[>..] = [];
    for f in eng.cold_xfr_fp { fp.push(f); }
    let direct_bytes = 16 + done_idxs.len * 129 + descs.len * 36 + fp.len * 2;
    if direct_bytes > max_extra && done_idxs.len > 0 {
        var khs: u64[>..] = [];
        for di in done_idxs { khs.push(hash_u128(eng.transfers[di].id)); }
        if bits::bf16_append_slab(khs[..], descs, fp) {
            done_idxs.clear();
        }
    }
    let need = 16 + done_idxs.len * 129 + descs.len * 36 + fp.len * 2;
    if need > max_extra { return false; }
    binary::write_u32le(out, CKPT_XIDS_MAGIC);
    binary::write_u32le(out, done_idxs.len as! u32);
    binary::write_u32le(out, descs.len as! u32);
    binary::write_u32le(out, fp.len as! u32);
    var tbuf: u8[128] = [0; 128];
    for di in done_idxs {
        encode_transfer_128(eng.transfers[di], tbuf[..], 0);
        out.append(tbuf[..]);
        out.push(eng.xfr_states[di]);
    }
    for d in descs {
        binary::write_u64le(out, d.seed);
        binary::write_u32le(out, d.seg_len);
        binary::write_u32le(out, d.seg_len_mask);
        binary::write_u32le(out, d.seg_cnt_len);
        binary::write_u64le(out, d.fp_off as! u64);
        binary::write_u64le(out, d.fp_len as! u64);
    }
    for f in fp {
        binary::write_u16le(out, f);
    }
    return true;
}

fn decode_completed_xfr_tail(eng: LedgerEngine&, tail: const u8[:]) -> bool {
    if tail.len == 0 { return true; }
    if tail.len < 16 || binary::u32le(tail, 0) != CKPT_XIDS_MAGIC { return false; }
    let n_done = binary::u32le(tail, 4) as i64;
    let n_descs = binary::u32le(tail, 8) as i64;
    let n_fp = binary::u32le(tail, 12) as i64;
    if n_done < 0 || n_descs < 0 || n_fp < 0 || n_done > eng.max_transfers { return false; }
    let expect = 16 + n_done * 129 + n_descs * 36 + n_fp * 2;
    if expect != tail.len { return false; }
    var pos: i64 = 16;
    for _ in 0..n_done {
        let xf = decode_transfer_128(tail, pos);
        let st = tail[pos + 128];
        pos += 129;
        let ex, sl = xfr_lookup(eng, xf.id);
        if ex >= 0 { continue; }
        if sl < 0 || eng.transfers.len >= eng.max_transfers { return false; }
        let idx = eng.transfers.len as! i32;
        eng.transfers.push(xf);
        eng.xfr_states.push(st);
        let di, _ = acct_lookup(eng, xf.debit_account_id);
        let ci, _ = acct_lookup(eng, xf.credit_account_id);
        xfr_link_accounts(eng, idx, di, ci);
        eng.xfr_ht[sl as i64] = idx + 1;
        eng.xfr_h2[sl as i64] = ledger_h2(hash_u128(xf.id));
    }
    for _ in 0..n_descs {
        let d = bits::BinaryFuseDesc {
            seed:         binary::u64le(tail, pos),
            seg_len:      binary::u32le(tail, pos + 8),
            seg_len_mask: binary::u32le(tail, pos + 12),
            seg_cnt_len:  binary::u32le(tail, pos + 16),
            fp_off:       binary::u64le(tail, pos + 20) as! i64,
            fp_len:       binary::u64le(tail, pos + 28) as! i64,
        };
        if d.fp_off < 0 || d.fp_len < 0 || d.fp_off > n_fp || d.fp_len > n_fp - d.fp_off { return false; }
        if d.fp_len > 0 && (d.seg_len == 0 || (d.seg_len & (d.seg_len - 1)) != 0 ||
                            d.seg_len_mask != d.seg_len - 1 || d.seg_cnt_len == 0) {
            return false;
        }
        eng.cold_xfr_descs.push(d);
        pos += 36;
    }
    for _ in 0..n_fp {
        eng.cold_xfr_fp.push(binary::u16le(tail, pos));
        pos += 2;
    }
    return true;
}

fn replay_one_batch_val(eng: LedgerEngine&, val: const u8[:],
                        accts_buf: Account[>..]&, xfrs_buf: Transfer[>..]&,
                        errs: BatchResult[>..]&) -> bool {
    if val.len < BATCH_WIRE_HDR { return false; }
    let tag = val[0];
    if tag == BATCH_TAG_CKPT { return apply_ledger_checkpoint(eng, val); }
    if tag == BATCH_TAG_CKPT_PART {
        if val.len < CKPT_PART_HDR { return false; }
        let want_crc = binary::u32le(val, 49);
        return crc32c(val[CKPT_PART_HDR..], crc32c(val[0..49], 0)) == want_crc;
    }
    let cnt = binary::u32le(val, 1) as i64;
    let bts = binary::u64le(val, 5);
    if cnt < 0 || cnt > MAX_LEDGER_BATCH || BATCH_WIRE_HDR + cnt * 128 != val.len { return false; }
    if tag == BATCH_TAG_ACCTS {
        accts_buf.clear();
        for i in 0..cnt { accts_buf.push(decode_account_128(val, BATCH_WIRE_HDR + i * 128)); }
        let _ = create_accounts_batch(eng, accts_buf[..], bts, errs);
        return true;
    }
    if tag == BATCH_TAG_XFRS {
        xfrs_buf.clear();
        for i in 0..cnt { xfrs_buf.push(decode_transfer_128(val, BATCH_WIRE_HDR + i * 128)); }
        let _ = create_transfers_batch(eng, xfrs_buf[..], bts, errs);
        return true;
    }
    return false;
}

// Encodes & commits a full account-balance + active-pending-transfer checkpoint frame (`BATCH_TAG_CKPT = 3`)
// into `LEDGER_TABLE_ID = 40` so crash recovery and S3 DR replay skip all pre-checkpoint transfer history!
fn checkpoint_ledger_wal<D>(eng: const LedgerEngine&, core: gfork_core::GforkCore&,
                            dev: D&, s: sim::Sim&) -> u64, bool {
    var pend_idxs: i64[>..] = [];
    for i in 0..eng.transfers.len {
        if i < eng.xfr_states.len && eng.xfr_states[i] == XFR_ST_PENDING {
            pend_idxs.push(i);
        }
    }
    let n_a = eng.accounts.len;
    let n_p = pend_idxs.len;
    let max_frame = gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR - gfork_core::WAL_REC_HDR - 32;
    let total_bytes = CKPT_WIRE_HDR + n_a * 128 + n_p * 136;
    if total_bytes > max_frame {
        return 0, false;
    }
    var buf: u8[>..] = [];
    buf.resize(total_bytes, 0);
    let ckpt_lsn = core.bounds.tail;
    buf[0] = BATCH_TAG_CKPT;
    binary::put_u64le(buf[..], 1, ckpt_lsn);
    binary::put_u64le(buf[..], 9, eng.last_ts);
    binary::put_u64le(buf[..], 17, eng.batches_ok);
    binary::put_u32le(buf[..], 25, n_a as! u32);
    binary::put_u32le(buf[..], 29, n_p as! u32);
    var pos = CKPT_WIRE_HDR;
    for i in 0..n_a {
        encode_account_128(eng.accounts[i], buf[..], pos);
        pos += 128;
    }
    for pi in pend_idxs {
        let xf = eng.transfers[pi];
        encode_transfer_128(xf, buf[..], pos);
        pos += 128;
        let dur_ns = (xf.timeout as u64) * 1000000000;
        let exp_ts: u64 = if xf.timeout > 0 {
            if dur_ns <= U64_MAX - xf.timestamp { xf.timestamp + dur_ns } else { U64_MAX }
        } else { 0 };
        binary::put_u64le(buf[..], pos, exp_ts);
        pos += 8;
    }
    if !encode_completed_xfr_tail(eng, max_frame - buf.len, buf) { return 0, false; }
    let body_crc = crc32c(buf[CKPT_WIRE_HDR..], crc32c(buf[0..33], 0));
    binary::put_u32le(buf[..], 33, body_crc);

    let ck = str("lb/ckpt/", ckpt_lsn + 1);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + ck.len + buf.len);
    let wal_cap = gfork_core::effective_wal_cap(core);
    if (core.wal_tail_off as i64) + need > wal_cap {
        gfork_core::freeze_warm(core);
        if !gfork_core::flush_cold(core, dev, s) || !gfork_core::rotate_wal(core, dev, s) {
            return 0, false;
        }
    }
    return gfork_core::put(core, dev, s, LEDGER_TABLE_ID, ck[..], buf[..], eng.last_ts);
}

// Restores `LedgerEngine` accounts, active pending transfers, hash indexes, and expiry heap from a verified checkpoint!
fn apply_ledger_checkpoint(eng: LedgerEngine&, val: const u8[:]) -> bool {
    if val.len < CKPT_WIRE_HDR || val[0] != BATCH_TAG_CKPT { return false; }
    let last_ts = binary::u64le(val, 9);
    let saved_batches = binary::u64le(val, 17);
    let n_a = binary::u32le(val, 25) as i64;
    let n_p = binary::u32le(val, 29) as i64;
    let want_crc = binary::u32le(val, 33);
    if n_a < 0 || n_p < 0 || n_a > eng.max_accounts || n_p > eng.max_transfers { return false; }
    let base_len = CKPT_WIRE_HDR + n_a * 128 + n_p * 136;
    if val.len < base_len { return false; }
    let got_crc = crc32c(val[CKPT_WIRE_HDR..], crc32c(val[0..33], 0));
    if got_crc != want_crc { return false; }
    ledger_init(eng, eng.max_accounts, eng.max_transfers);
    var pos = CKPT_WIRE_HDR;
    for _ in 0..n_a {
        let a = decode_account_128(val, pos);
        pos += 128;
        let ex, sl = acct_lookup(eng, a.id);
        if ex >= 0 || sl < 0 { return false; }
        let idx = eng.accounts.len as! i32;
        eng.accounts.push(a);
        acct_sync_hot(eng, idx);
        acct_push_links(eng);
        eng.acct_ht[sl] = idx + 1;
        eng.acct_h2[sl] = ledger_h2(hash_u128(a.id));
    }
    for _ in 0..n_p {
        let xf = decode_transfer_128(val, pos);
        pos += 128;
        let exp_ts = binary::u64le(val, pos);
        pos += 8;
        let ex, sl = xfr_lookup(eng, xf.id);
        if ex >= 0 || sl < 0 { return false; }
        let idx = eng.transfers.len as! i32;
        eng.transfers.push(xf);
        eng.xfr_states.push(XFR_ST_PENDING);
        let di, _ = acct_lookup(eng, xf.debit_account_id);
        let ci, _ = acct_lookup(eng, xf.credit_account_id);
        xfr_link_accounts(eng, idx, di, ci);
        eng.xfr_ht[sl] = idx + 1;
        eng.xfr_h2[sl] = ledger_h2(hash_u128(xf.id));
        if exp_ts > 0 {
            heap_push(eng, ExpiryNode { expires_ts: exp_ts, xfr_ts: xf.timestamp, xfr_idx: idx });
        }
    }
    if val.len > base_len && !decode_completed_xfr_tail(eng, val[base_len..]) { return false; }
    eng.last_ts = last_ts;
    eng.batches_ok = saved_batches;
    return audit_global_conservation(eng);
}

// 53B-STORAGE-HARDEN: Shared 1-pass reverse-scan recovery accumulator for BOTH local Cold (`replay_from_core_dev`)
// and S3 DR (`replay_from_s3_dr`). Scans newest->oldest (Hot -> Warm -> Cold[n-1..0] [-> S3[n-1..0]]),
// buffers post-checkpoint tail frames in exact reverse chronological order, and STOPS IMMEDIATELY once a
// verified single or complete multi-part checkpoint is found (`<= 1` Cold read / S3 GET per post-ckpt segment; `0` pre-ckpt!).
root struct LedgerReplayAcc {
    best_single_lsn:   u64      = 0,
    best_single_val:   u8[>..]  = [],
    p_ids:             u64[>..] = [],
    p_idxs:            i64[>..] = [],
    p_tots:            i64[>..] = [],
    p_lsns:            u64[>..] = [],
    p_offs:            i64[>..] = [],
    p_lens:            i64[>..] = [],
    p_slab:            u8[>..]  = [],
    best_multi_id:     u64      = 0,
    best_multi_nparts: i64      = 0,
    best_multi_end:    u64      = 0,
    best_multi_ts:     u64      = 0,
    best_multi_batches: u64     = 0,
    tail_lsns:         u64[>..] = [],
    tail_del:          u8[>..]  = [],
    tail_offs:         i64[>..] = [],
    tail_lens:         i64[>..] = [],
    tail_slab:         u8[>..]  = [],
}

pure inline fn acc_best_ckpt_lsn(acc: const LedgerReplayAcc&) -> u64 {
    return if acc.best_single_lsn >= acc.best_multi_end { acc.best_single_lsn } else { acc.best_multi_end };
}

fn acc_ingest_rec(acc: LedgerReplayAcc&, lsn: u64, deleted: bool, fv: const u8[:]) {
    let cur_ckpt = acc_best_ckpt_lsn(acc);
    if cur_ckpt > 0 && lsn <= cur_ckpt { return; }
    if deleted {
        acc.tail_lsns.push(lsn);
        acc.tail_del.push(1);
        acc.tail_offs.push(0);
        acc.tail_lens.push(0);
        return;
    }
    if fv.len >= CKPT_WIRE_HDR && fv[0] == BATCH_TAG_CKPT {
        let want_crc = binary::u32le(fv, 33);
        if crc32c(fv[CKPT_WIRE_HDR..], crc32c(fv[0..33], 0)) == want_crc {
            if lsn > acc.best_single_lsn {
                acc.best_single_lsn = lsn;
                acc.best_single_val.clear();
                acc.best_single_val.append(fv);
            }
            return;
        }
    }
    if fv.len >= CKPT_PART_HDR && fv[0] == BATCH_TAG_CKPT_PART {
        let want_crc = binary::u32le(fv, 49);
        if crc32c(fv[CKPT_PART_HDR..], crc32c(fv[0..49], 0)) == want_crc {
            let cid = binary::u64le(fv, 1);
            let pidx = binary::u32le(fv, 9) as i64;
            let np = binary::u32le(fv, 13) as i64;
            acc.p_ids.push(cid);
            acc.p_idxs.push(pidx);
            acc.p_tots.push(np);
            acc.p_lsns.push(lsn);
            acc.p_offs.push(acc.p_slab.len);
            acc.p_lens.push(fv.len);
            acc.p_slab.append(fv);
            if np > 0 && np <= 65536 && cid > acc.best_multi_id {
                var ok_all = true;
                var max_l: u64 = 0;
                for want_p in 0..np {
                    var found_p = false;
                    for j in 0..acc.p_ids.len {
                        if acc.p_ids[j] == cid && acc.p_idxs[j] == want_p && acc.p_tots[j] == np {
                            found_p = true;
                            if acc.p_lsns[j] > max_l { max_l = acc.p_lsns[j]; }
                            break;
                        }
                    }
                    if !found_p { ok_all = false; break; }
                }
                if ok_all && max_l > acc.best_multi_end {
                    acc.best_multi_id = cid;
                    acc.best_multi_nparts = np;
                    acc.best_multi_end = max_l;
                    acc.best_multi_ts = binary::u64le(fv, 25);
                    acc.best_multi_batches = binary::u64le(fv, 33);
                }
            }
            return;
        }
    }
    acc.tail_lsns.push(lsn);
    acc.tail_del.push(0);
    acc.tail_offs.push(acc.tail_slab.len);
    acc.tail_lens.push(fv.len);
    acc.tail_slab.append(fv);
}

fn acc_scan_recs_rev(acc: LedgerReplayAcc&, recs: const gfork_core::KvRec[:], arena: const u8[:], min_lsn_excl: u64) {
    var i = recs.len - 1;
    while i >= 0 {
        let rec = recs[i];
        if rec.table_id == LEDGER_TABLE_ID && rec.lsn > min_lsn_excl {
            let fv = if rec.deleted || rec.v_len <= 0 { arena[0..0] } else { arena[rec.v_off..rec.v_off + rec.v_len] };
            acc_ingest_rec(acc, rec.lsn, rec.deleted, fv);
        }
        i -= 1;
    }
}

fn acc_finish_replay(eng: LedgerEngine&, acc: const LedgerReplayAcc&) -> bool {
    var last_lsn: u64 = 0;
    if acc.best_single_lsn > 0 && acc.best_single_lsn >= acc.best_multi_end {
        if !apply_ledger_checkpoint(eng, acc.best_single_val[..]) { return false; }
        last_lsn = acc.best_single_lsn;
    } else if acc.best_multi_end > 0 {
        ledger_init(eng, eng.max_accounts, eng.max_transfers);
        for want_p in 0..acc.best_multi_nparts {
            var applied_p = false;
            for j in 0..acc.p_ids.len {
                if acc.p_ids[j] == acc.best_multi_id && acc.p_idxs[j] == want_p && acc.p_tots[j] == acc.best_multi_nparts {
                    let fv = acc.p_slab[acc.p_offs[j]..acc.p_offs[j] + acc.p_lens[j]];
                    let na = binary::u32le(fv, 41) as i64;
                    let np = binary::u32le(fv, 45) as i64;
                    if na < 0 || np < 0 || na > eng.max_accounts - eng.accounts.len ||
                       np > eng.max_transfers - eng.transfers.len { return false; }
                    let base_part_len = CKPT_PART_HDR + na * 128 + np * 136;
                    if fv.len < base_part_len { return false; }
                    var pos = CKPT_PART_HDR;
                    for _ in 0..na {
                        let a = decode_account_128(fv, pos);
                        pos += 128;
                        let ex, sl = acct_lookup(eng, a.id);
                        if ex >= 0 || sl < 0 { return false; }
                        let idx = eng.accounts.len as! i32;
                        eng.accounts.push(a);
                        acct_sync_hot(eng, idx);
                        acct_push_links(eng);
                        eng.acct_ht[sl as i64] = idx + 1;
                        eng.acct_h2[sl as i64] = ledger_h2(hash_u128(a.id));
                    }
                    for _ in 0..np {
                        let xf = decode_transfer_128(fv, pos);
                        pos += 128;
                        let exp_ts = binary::u64le(fv, pos);
                        pos += 8;
                        let ex, sl = xfr_lookup(eng, xf.id);
                        if ex >= 0 || sl < 0 { return false; }
                        let idx = eng.transfers.len as! i32;
                        eng.transfers.push(xf);
                        eng.xfr_states.push(XFR_ST_PENDING);
                        let di, _ = acct_lookup(eng, xf.debit_account_id);
                        let ci, _ = acct_lookup(eng, xf.credit_account_id);
                        xfr_link_accounts(eng, idx, di, ci);
                        eng.xfr_ht[sl as i64] = idx + 1;
                        eng.xfr_h2[sl as i64] = ledger_h2(hash_u128(xf.id));
                        if exp_ts > 0 {
                            heap_push(eng, ExpiryNode { expires_ts: exp_ts, xfr_ts: xf.timestamp, xfr_idx: idx });
                        }
                    }
                    if fv.len > base_part_len && !decode_completed_xfr_tail(eng, fv[base_part_len..]) {
                        return false;
                    }
                    applied_p = true;
                    break;
                }
            }
            if !applied_p { return false; }
        }
        eng.last_ts = acc.best_multi_ts;
        eng.batches_ok = acc.best_multi_batches;
        last_lsn = acc.best_multi_end;
    } else {
        ledger_init(eng, eng.max_accounts, eng.max_transfers);
    }

    // Reverse of newest->oldest scan yields exact chronological order with fail-closed monotonic LSN checks!
    let ckpt_lsn = last_lsn;
    var accts_buf: Account[>..] = [];
    var xfrs_buf: Transfer[>..] = [];
    var errs: BatchResult[>..] = [];
    var ti = acc.tail_lsns.len - 1;
    while ti >= 0 {
        let lsn = acc.tail_lsns[ti];
        if ckpt_lsn > 0 && lsn <= ckpt_lsn { ti -= 1; continue; }
        if acc.tail_del[ti] != 0 || lsn <= last_lsn { return false; }
        last_lsn = lsn;
        let fv = acc.tail_slab[acc.tail_offs[ti]..acc.tail_offs[ti] + acc.tail_lens[ti]];
        if !replay_one_batch_val(eng, fv, accts_buf, xfrs_buf, errs) { return false; }
        ti -= 1;
    }
    return audit_global_conservation(eng);
}

// Deterministically replays durable `LEDGER_TABLE_ID` batch & checkpoint frames in a SINGLE reverse pass
// across Hot -> Warm -> Cold (`O_DIRECT` + BLAKE3), stopping at the latest verified single or multi-part checkpoint!
fn replay_from_core_dev<D>(eng: LedgerEngine&, core: const gfork_core::GforkCore&,
                           dev: D&, s: sim::Sim&) -> bool {
    var acc = LedgerReplayAcc { .. };
    acc_scan_recs_rev(acc, core.hot_log[..], core.kv_arena[..], 0);
    acc_scan_recs_rev(acc, core.warm_log[..], core.kv_arena[..], 0);
    var seg_buf: u8[>..] = [];
    var c_recs: gfork_core::KvRec[>..] = [];
    var c_arena: u8[>..] = [];
    var si = core.cold_segs.len - 1;
    while si >= 0 {
        let desc = core.cold_segs[si];
        let ck = acc_best_ckpt_lsn(acc);
        if ck > 0 && desc.max_lsn > 0 && desc.max_lsn <= ck { break; }
        seg_buf.clear();
        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, c_recs, c_arena) { return false; }
        acc_scan_recs_rev(acc, c_recs[..], c_arena[..], 0);
        si -= 1;
    }
    return acc_finish_replay(eng, acc);
}

// Stage 41B + 53B-STORAGE-HARDEN Checkpoint-Aware S3 DR Replay: scans newest->oldest across local tail
// and sorted S3 chunks (`lh.chunks`), STOPPING at the latest verified checkpoint (0 S3 GETs for pre-ckpt chunks!).
fn replay_from_s3_dr<D, C>(eng: LedgerEngine&, lh: const s3_dr::LazyDrHandle&, store: C&,
                           core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if !lh.ready { return false; }
    var acc = LedgerReplayAcc { .. };
    var order: i64[>..] = [];
    var s3_max_lsn: u64 = 0;
    for i in 0..lh.chunks.len {
        order.push(i);
        if lh.chunks[i].max_lsn > s3_max_lsn { s3_max_lsn = lh.chunks[i].max_lsn; }
    }
    for i in 1..order.len {
        let cur = order[i];
        var j = i - 1;
        while j >= 0 && lh.chunks[order[j]].min_lsn > lh.chunks[cur].min_lsn {
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = cur;
    }

    // 1. Scan local Hot -> Warm -> Cold tail strictly beyond S3 (`rec.lsn > s3_max_lsn`).
    acc_scan_recs_rev(acc, core.hot_log[..], core.kv_arena[..], s3_max_lsn);
    acc_scan_recs_rev(acc, core.warm_log[..], core.kv_arena[..], s3_max_lsn);
    var seg_buf: u8[>..] = [];
    var c_recs: gfork_core::KvRec[>..] = [];
    var c_arena: u8[>..] = [];
    var si = core.cold_segs.len - 1;
    while si >= 0 {
        let desc = core.cold_segs[si];
        let ck = acc_best_ckpt_lsn(acc);
        if desc.max_lsn > 0 && desc.max_lsn <= s3_max_lsn { si -= 1; continue; }
        if ck > 0 && desc.max_lsn > 0 && desc.max_lsn <= ck { break; }
        seg_buf.clear();
        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, c_recs, c_arena) { return false; }
        acc_scan_recs_rev(acc, c_recs[..], c_arena[..], s3_max_lsn);
        si -= 1;
    }

    // 2. Scan S3 chunks in reverse LSN order, stopping as soon as a verified checkpoint covers all older chunks!
    var kbuf: u8[>..] = [];
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var plain: u8[>..] = [];
    var ki = order.len - 1;
    while ki >= 0 {
        let ch = lh.chunks[order[ki]];
        let ck = acc_best_ckpt_lsn(acc);
        if ck > 0 && ch.max_lsn > 0 && ch.max_lsn <= ck { break; }
        gfork_core::chunk_obj_key(ch.obj_digest, kbuf);
        raw.clear(); etag.clear();
        if !::obj_get(store, kbuf[..], raw, etag) { return false; }
        if !s3_dr::unpack_dr_chunk(lh.aead, ch, raw[..], plain) { return false; }
        if !gfork_core::decode_cold_segment(plain[..], ch.digest, c_recs, c_arena) { return false; }
        acc_scan_recs_rev(acc, c_recs[..], c_arena[..], 0);
        ki -= 1;
    }
    return acc_finish_replay(eng, acc);
}

// Fast in-memory replay (Warm -> Hot) when no Cold segments exist; fails closed if `core.cold_segs.len > 0`!
fn replay_from_core(eng: LedgerEngine&, core: const gfork_core::GforkCore&) -> bool {
    if core.cold_segs.len > 0 { return false; }
    ledger_init(eng, eng.max_accounts, eng.max_transfers);
    var accts_buf: Account[>..] = [];
    var xfrs_buf:  Transfer[>..] = [];
    var errs:      BatchResult[>..] = [];
    var last_lsn:  u64 = 0;
    for rec in core.warm_log {
        if rec.table_id != LEDGER_TABLE_ID { continue; }
        if rec.deleted || rec.lsn <= last_lsn { return false; }
        last_lsn = rec.lsn;
        if !replay_one_batch_val(eng, core.kv_arena[rec.v_off..rec.v_off + rec.v_len], accts_buf, xfrs_buf, errs) {
            return false;
        }
    }
    for rec in core.hot_log {
        if rec.table_id != LEDGER_TABLE_ID { continue; }
        if rec.deleted || rec.lsn <= last_lsn { return false; }
        last_lsn = rec.lsn;
        if !replay_one_batch_val(eng, core.kv_arena[rec.v_off..rec.v_off + rec.v_len], accts_buf, xfrs_buf, errs) {
            return false;
        }
    }
    return audit_global_conservation(eng);
}

// ============================================================================
// 7. Native `@spec::model("gfork_ledger")` Finite-State Formal Model (3 Accounts + Liveness)
// ============================================================================

@spec::model("gfork_ledger")
struct LedgerModel {
    // 3 accounts: 0 = treasury (unbounded), 1 = alice (debits <= credits), 2 = bob (debits <= credits)
    d_post:     i32[3] = [0, 0, 0],
    c_post:     i32[3] = [0, 0, 0],
    d_pend:     i32[3] = [0, 0, 0],
    c_pend:     i32[3] = [0, 0, 0],
    pend_st:    u8     = 0, // 0=idle, 1=active hold of 2 (1->2)
    saw_mask:   u8     = 0, // bit0=full_post, bit1=partial_post, bit2=void, bit3=expired
    ops_done:   u8     = 0, // bounded protocol budget (<= 4 ops)
}

fn ::spec_step(cur: const gfork_ledger::LedgerModel&, em: spec::Emitter<gfork_ledger::LedgerModel>&) {
    // Action 0: Treasury (0) -> Alice (1) posted +2 (up to budget 4)
    if cur.pend_st == 0 && cur.c_post[1] < 4 && cur.ops_done < 4 {
        var nxt = cur;
        nxt.d_post[0] += 2;
        nxt.c_post[1] += 2;
        nxt.ops_done += 1;
        spec::emit(em, 0, nxt);
    }
    // Action 1: Alice (1) -> Bob (2) pending hold of 2 (respecting debits_posted + debits_pending <= credits_posted)
    if cur.pend_st == 0 && cur.ops_done < 4 && (cur.d_post[1] + cur.d_pend[1] + 2) <= cur.c_post[1] {
        var nxt = cur;
        nxt.d_pend[1] += 2;
        nxt.c_pend[2] += 2;
        nxt.pend_st = 1;
        spec::emit(em, 1, nxt);
    }
    // Action 2: Full POST_PENDING (+2 posted, -2 pending)
    if cur.pend_st == 1 {
        var nxt = cur;
        nxt.d_pend[1] -= 2;
        nxt.c_pend[2] -= 2;
        nxt.d_post[1] += 2;
        nxt.c_post[2] += 2;
        nxt.pend_st = 0;
        nxt.saw_mask |= 1;
        nxt.ops_done += 1;
        spec::emit(em, 2, nxt);
    }
    // Action 3: Partial POST_PENDING (+1 posted, -2 pending -> 1 voided!)
    if cur.pend_st == 1 {
        var nxt = cur;
        nxt.d_pend[1] -= 2;
        nxt.c_pend[2] -= 2;
        nxt.d_post[1] += 1;
        nxt.c_post[2] += 1;
        nxt.pend_st = 0;
        nxt.saw_mask |= 2;
        nxt.ops_done += 1;
        spec::emit(em, 3, nxt);
    }
    // Action 4: VOID_PENDING (0 posted, -2 pending)
    if cur.pend_st == 1 {
        var nxt = cur;
        nxt.d_pend[1] -= 2;
        nxt.c_pend[2] -= 2;
        nxt.pend_st = 0;
        nxt.saw_mask |= 4;
        nxt.ops_done += 1;
        spec::emit(em, 4, nxt);
    }
    // Action 5: EXPIRE_PENDING (pre-batch min-heap timeout release)
    if cur.pend_st == 1 {
        var nxt = cur;
        nxt.d_pend[1] -= 2;
        nxt.c_pend[2] -= 2;
        nxt.pend_st = 0;
        nxt.saw_mask |= 8;
        nxt.ops_done += 1;
        spec::emit(em, 5, nxt);
    }
    // Action 6: TerminalStutter once idle at budget limit (for deadlock-freedom & liveness)
    if cur.pend_st == 0 && cur.ops_done >= 4 {
        spec::emit(em, 6, cur);
    }
}

pure fn ::spec_inv(cur: const gfork_ledger::LedgerModel&, idx: i64) -> bool {
    if idx == 0 {
        return (cur.d_post[0] + cur.d_post[1] + cur.d_post[2]) ==
               (cur.c_post[0] + cur.c_post[1] + cur.c_post[2]);
    }
    if idx == 1 {
        return (cur.d_pend[0] + cur.d_pend[1] + cur.d_pend[2]) ==
               (cur.c_pend[0] + cur.c_pend[1] + cur.c_pend[2]);
    }
    return (cur.d_post[1] + cur.d_pend[1]) <= cur.c_post[1] &&
           (cur.d_post[2] + cur.d_pend[2]) <= cur.c_post[2];
}

pure fn ::spec_wit(cur: const gfork_ledger::LedgerModel&, idx: i64) -> bool {
    if idx == 0 { return (cur.saw_mask & 1) != 0 && cur.c_post[2] >= 2; }
    if idx == 1 { return (cur.saw_mask & 2) != 0 && cur.c_post[2] >= 1; }
    if idx == 2 { return (cur.saw_mask & 4) != 0; }
    return (cur.saw_mask & 8) != 0;
}

pure fn ::spec_temp(cur: const gfork_ledger::LedgerModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 { return if is_q { cur.pend_st == 0 } else { cur.pend_st == 1 }; }
    return false;
}

fn verify_model(rep: spec::VerifyReport&) -> bool {
    let inits: LedgerModel[1] = [LedgerModel {}];
    let actions: (const u8[:])[7] = [
        "fund_alice", "hold_pending", "post_full", "post_partial",
        "void_pending", "expire_pending", "terminal_stutter",
    ];
    let invs: (const u8[:])[3] = ["posted_conservation", "pending_conservation", "debits_cap"];
    let wits: (const u8[:])[4] = ["reached_full_post", "reached_partial_post", "reached_voided", "reached_expired"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "PendingResolves", kind: spec::TEMP_LEADSTO },
    ];
    let opts = spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, .. };
    spec::verify_exact<LedgerModel>(inits[..], actions[..], invs[..], wits[..], temps[..], opts, rep);
    return rep.ok;
}

// ============================================================================
// Stage 43C: Multi-Frame Account Checkpoints (`>32k` Accounts!), BinaryFuse16
// Cold `xfr_ht` (`>10M` Historical Transfers), & Indexed Account/Ledger Queries
// ============================================================================

// Evicts older non-pending transfers out of RAM `xfr_ht` into an immutable flat-slab `bits::BinaryFuse16`
// (`18 bits/key`, `0.0015%` FPR, `0` FN, `0` raw `u64` key retention!), keeping `keep_recent` + ALL pending transfers.
// Fail-closed: if `bf16_append_slab` fails, leaves `eng.transfers` & `xfr_ht` completely untouched!
fn ledger_evict_cold_xfrs(eng: LedgerEngine&, keep_recent: i64 = 1024) -> i64 {
    let n = eng.transfers.len;
    if n <= keep_recent { return 0; }
    let cutoff = n - keep_recent;
    var kept_x: Transfer[>..] = [];
    var kept_s: u8[>..] = [];
    var evict_khs: u64[>..] = [];
    for i in 0..n {
        let is_pend = i < eng.xfr_states.len && eng.xfr_states[i] == XFR_ST_PENDING;
        if i < cutoff && !is_pend {
            evict_khs.push(hash_u128(eng.transfers[i].id));
        } else {
            kept_x.push(eng.transfers[i]);
            kept_s.push(eng.xfr_states[i]);
        }
    }
    if evict_khs.len == 0 { return 0; }
    if !bits::bf16_append_slab(evict_khs[..], eng.cold_xfr_descs, eng.cold_xfr_fp) {
        return 0;
    }
    eng.transfers.clear();
    eng.xfr_states.clear();
    for i in 0..eng.acct_xfr_head.len { eng.acct_xfr_head[i] = -1; eng.acct_xfr_tail[i] = -1; }
    eng.xfr_prev_d.clear();
    eng.xfr_next_d.clear();
    eng.xfr_prev_c.clear();
    eng.xfr_next_c.clear();
    for i in 0..eng.xfr_ht.len { eng.xfr_ht[i] = 0; eng.xfr_h2[i] = 0; }
    eng.exp_heap.clear();
    for i in 0..kept_x.len {
        let xf = kept_x[i];
        let st = kept_s[i];
        let _, sl = xfr_lookup(eng, xf.id);
        let idx = eng.transfers.len as! i32;
        eng.transfers.push(xf);
        eng.xfr_states.push(st);
        let di, _ = acct_lookup(eng, xf.debit_account_id);
        let ci, _ = acct_lookup(eng, xf.credit_account_id);
        xfr_link_accounts(eng, idx, di, ci);
        if sl >= 0 { eng.xfr_ht[sl as i64] = idx + 1; eng.xfr_h2[sl as i64] = ledger_h2(hash_u128(xf.id)); }
        if st == XFR_ST_PENDING && xf.timeout > 0 {
            let dur_ns = (xf.timeout as u64) * 1000000000;
            let exp_ts = if dur_ns <= U64_MAX - xf.timestamp { xf.timestamp + dur_ns } else { U64_MAX };
            heap_push(eng, ExpiryNode { expires_ts: exp_ts, xfr_ts: xf.timestamp, xfr_idx: idx });
        }
    }
    let evicted = evict_khs.len;
    eng.cold_xfr_evicted += evicted;
    return evicted;
}

pure fn ledger_xfr_may_exist_cold(eng: const LedgerEngine&, id: U128) -> bool {
    if eng.cold_xfr_descs.len == 0 { return false; }
    let kh = hash_u128(id);
    for di in 0..eng.cold_xfr_descs.len {
        if bits::bf16_slab_contains(eng.cold_xfr_descs[di], eng.cold_xfr_fp[..], kh) {
            return true;
        }
    }
    return false;
}

pure fn ledger_raw_payload_has_xfr_id(raw: const u8[:], id: U128) -> bool {
    if raw.len >= BATCH_WIRE_HDR && raw[0] == BATCH_TAG_XFRS {
        let cnt = binary::u32le(raw, 1) as i64;
        if cnt > 0 && BATCH_WIRE_HDR + cnt * 128 <= raw.len {
            for ti in 0..cnt {
                let off = BATCH_WIRE_HDR + ti * 128;
                if binary::u64le(raw, off) == id.lo && binary::u64le(raw, off + 8) == id.hi { return true; }
            }
        }
        return false;
    }
    // Check checkpoint `"XIDS"` tail (`0x53444958`): 16-byte header `(magic, n_done, n_descs, n_fp)` +
    // `n_done * 129 B` `(128 B Transfer + 1 B state)` + `n_descs * 36 + n_fp * 2`.
    // If `n_descs > 0`, fail closed (`return true`) because earlier evicted IDs are only in Bloom/Fuse!
    if raw.len >= 16 && (raw[0] == BATCH_TAG_CKPT || raw[0] == BATCH_TAG_CKPT_PART) {
        var pos: i64 = 0;
        while pos + 16 <= raw.len {
            if raw[pos] == 0x58 && raw[pos + 1] == 0x49 && raw[pos + 2] == 0x44 && raw[pos + 3] == 0x53 {
                let n_done = binary::u32le(raw, pos + 4) as i64;
                let n_descs = binary::u32le(raw, pos + 8) as i64;
                let n_fp = binary::u32le(raw, pos + 12) as i64;
                let tail_bytes = 16 + n_done * 129 + n_descs * 36 + n_fp * 2;
                if n_done >= 0 && n_descs >= 0 && n_fp >= 0 && pos + tail_bytes == raw.len {
                    if n_descs > 0 { return true; }
                    for xi in 0..n_done {
                        let o = pos + 16 + xi * 129;
                        if binary::u64le(raw, o) == id.lo && binary::u64le(raw, o + 8) == id.hi { return true; }
                    }
                    return false;
                }
            }
            pos += 1;
        }
    }
    return false;
}

// CP-203: Exact durable transfer-ID verifier across Hot + Warm + Cold segments (and checkpoint XIDS!)
// invoked ONLY on `0.0015%` `BinaryFuse16` positive hits (`0` disk I/O on `99.9985%` negative path!).
fn ledger_xfr_exists_in_cold_segments<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, id: U128) -> bool, bool {
    if core.cold_gc_reclaimed_segs > 0 { return true, true; } // Fail closed once Cold extents were reclaimed!
    for r in core.hot_nodes {
        if r.active && r.table_id == LEDGER_TABLE_ID && !r.deleted && r.v_len > 0 {
            if ledger_raw_payload_has_xfr_id(core.kv_arena[r.v_off..r.v_off + r.v_len], id) { return true, true; }
        }
    }
    for r in core.warm_log {
        if r.table_id == LEDGER_TABLE_ID && !r.deleted && r.v_len > 0 {
            if ledger_raw_payload_has_xfr_id(core.kv_arena[r.v_off..r.v_off + r.v_len], id) { return true, true; }
        }
    }
    var seg_buf: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var si = core.cold_segs.len - 1;
    while si >= 0 {
        let desc = core.cold_segs[si];
        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || seg_buf.len != (desc.disk_len as i64) { return false, false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return false, false; }
        for r in recs {
            if r.table_id != LEDGER_TABLE_ID || r.deleted || r.v_len <= 0 { continue; }
            if ledger_raw_payload_has_xfr_id(s_arena[r.v_off..r.v_off + r.v_len], id) { return true, true; }
        }
        si -= 1;
    }
    return false, true;
}

// Multi-frame account+pending checkpoint (`BATCH_TAG_CKPT_PART = 4`): scales past the 32,767-account
// single-frame WAL limit by splitting into N CRC32C-verified frames under `lb/ckpt/<id>/<part>`.
fn checkpoint_ledger_wal_multi<D>(eng: const LedgerEngine&, core: gfork_core::GforkCore&,
                                  dev: D&, s: sim::Sim&, max_accts_per_frame: i64 = 16000) -> u64, i64, bool {
    let per_f = clamp(max_accts_per_frame, 1, 16384);
    var pend_idxs: i64[>..] = [];
    for i in 0..eng.transfers.len {
        if i < eng.xfr_states.len && eng.xfr_states[i] == XFR_ST_PENDING {
            pend_idxs.push(i);
        }
    }
    let n_a = eng.accounts.len;
    let n_p = pend_idxs.len;
    let n_a_parts = if n_a == 0 { 1 } else { (n_a + per_f - 1) / per_f };
    let n_p_parts = if n_p == 0 { 0 } else { (n_p + per_f - 1) / per_f };
    let total_parts = n_a_parts + n_p_parts;
    let ckpt_id = core.bounds.tail + 1;
    let ckpt_lsn = core.bounds.tail;
    var last_lsn: u64 = 0;
    var buf: u8[>..] = [];
    for pi in 0..total_parts {
        var a0: i64 = 0; var a_cnt: i64 = 0;
        var p0: i64 = 0; var p_cnt: i64 = 0;
        if pi < n_a_parts {
            a0 = pi * per_f;
            a_cnt = min(per_f, n_a - a0);
        } else {
            p0 = (pi - n_a_parts) * per_f;
            p_cnt = min(per_f, n_p - p0);
        }
        let tot_b = CKPT_PART_HDR + a_cnt * 128 + p_cnt * 136;
        buf.clear();
        buf.resize(tot_b, 0);
        buf[0] = BATCH_TAG_CKPT_PART;
        binary::put_u64le(buf[..], 1, ckpt_id);
        binary::put_u32le(buf[..], 9, pi as! u32);
        binary::put_u32le(buf[..], 13, total_parts as! u32);
        binary::put_u64le(buf[..], 17, ckpt_lsn);
        binary::put_u64le(buf[..], 25, eng.last_ts);
        binary::put_u64le(buf[..], 33, eng.batches_ok);
        binary::put_u32le(buf[..], 41, a_cnt as! u32);
        binary::put_u32le(buf[..], 45, p_cnt as! u32);
        var pos = CKPT_PART_HDR;
        for j in 0..a_cnt {
            encode_account_128(eng.accounts[a0 + j], buf[..], pos);
            pos += 128;
        }
        for j in 0..p_cnt {
            let xf = eng.transfers[pend_idxs[p0 + j]];
            encode_transfer_128(xf, buf[..], pos);
            pos += 128;
            let dur_ns = (xf.timeout as u64) * 1000000000;
            let exp_ts: u64 = if xf.timeout > 0 {
                if dur_ns <= U64_MAX - xf.timestamp { xf.timestamp + dur_ns } else { U64_MAX }
            } else { 0 };
            binary::put_u64le(buf[..], pos, exp_ts);
            pos += 8;
        }
        if pi == total_parts - 1 {
            let max_frame = gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR - gfork_core::WAL_REC_HDR - 48;
            if !encode_completed_xfr_tail(eng, max_frame - buf.len, buf) { return 0, 0, false; }
        }
        let crc = crc32c(buf[CKPT_PART_HDR..], crc32c(buf[0..49], 0));
        binary::put_u32le(buf[..], 49, crc);
        let ck = str("lb/ckpt/", ckpt_id, "/", pi);
        let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + ck.len + buf.len);
        if !ledger_ensure_wal_space(core, dev, s, need) { return 0, 0, false; }
        let lsn, ok = gfork_core::put(core, dev, s, LEDGER_TABLE_ID, ck[..], buf[..], eng.last_ts);
        if !ok { return 0, 0, false; }
        last_lsn = lsn;
    }
    return last_lsn, total_parts, true;
}

// Back-compat alias: unified 1-pass `replay_from_core_dev` handles both single and multi-frame checkpoints.
fn replay_multi_ckpt_from_core_dev<D>(eng: LedgerEngine&, core: const gfork_core::GforkCore&,
                                      dev: D&, s: sim::Sim&) -> bool {
    return replay_from_core_dev(eng, core, dev, s);
}

// O(limit) Intrusive Account-Transfer Query + `(ledger, code)` & Historical Balance Queries (`ACCT_FLAG_HISTORY`)!
fn get_account_transfers(eng: const LedgerEngine&, acct_id: U128, limit: i64, reverse: bool,
                         out_xfrs: Transfer[>..]&) {
    out_xfrs.clear();
    if limit <= 0 { return; }
    let ai, _ = acct_lookup(eng, acct_id);
    if ai < 0 || ai >= eng.acct_xfr_head.len { return; }
    var cur = if !reverse { eng.acct_xfr_head[ai] } else { eng.acct_xfr_tail[ai] };
    while cur >= 0 && out_xfrs.len < limit {
        let t = eng.transfers[cur];
        out_xfrs.push(t);
        let is_debit = u128_eq(t.debit_account_id, acct_id);
        cur = if !reverse {
            if is_debit { eng.xfr_next_d[cur] } else { eng.xfr_next_c[cur] }
        } else {
            if is_debit { eng.xfr_prev_d[cur] } else { eng.xfr_prev_c[cur] }
        };
    }
}

fn query_transfers_by_ledger_code(eng: const LedgerEngine&, ledger: u32, code: u16, limit: i64,
                                  out_xfrs: Transfer[>..]&) {
    out_xfrs.clear();
    if limit <= 0 { return; }
    for t in eng.transfers {
        if t.ledger == ledger && (code == 0 || t.code == code) {
            out_xfrs.push(t);
            if out_xfrs.len >= limit { return; }
        }
    }
}

fn get_account_balances(eng: const LedgerEngine&, acct_id: U128, limit: i64,
                        out_hist: AccountBalanceHist[>..]&) {
    out_hist.clear();
    if limit <= 0 { return; }
    var i = eng.bal_history.len - 1;
    while i >= 0 && out_hist.len < limit {
        if u128_eq(eng.bal_history[i].account_id, acct_id) {
            out_hist.push(eng.bal_history[i]);
        }
        i -= 1;
    }
}
