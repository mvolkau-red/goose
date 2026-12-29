// Stage 43E + Stage 52A-0 (`CP-206`): Cone-Foundation Package `packages/gfork_pack/`
//   - Canonical `PAC` (Persistent Adaptive Container: 1 set <-> 1 exact BLAKE3 digest) (`pac.goose`)
//   - `UniSync` Rateless IBLT (`riblt.goose`) & POSIX `ustar`/PAX/GNU-LongName Tar (`tar_util.goose`)
//   - Z3-Invariant `BitPackedSoA`, `#mono` Elias-Fano, `SplitSoA`, `BranchPolicy`, `FastLanes`
// Zero C++ edits, zero new `stdlib/` files, 0 storage coupling, 100% pure Goose.
namespace gfork_pack;

import bitpacked_soa, elias_fano, split_soa, branch_policy, fastlanes, pac, riblt, tar_util, free_join;

const PACKAGE_VERSION: const u8[:] = "0.3.0";
