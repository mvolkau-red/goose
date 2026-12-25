// Stage 43E MEVE Core: `packages/gfork_pack/`
//   - Z3-Invariant `BitPackedSoA` (`bitpacked_soa.goose`)
//   - `#mono` Elias-Fano Succinct Monotonic Offsets (`elias_fano.goose`)
//   - Pure-Goose `DT_FIELD_ACCESS` `SplitSoA` + Stage-2 Sympathy Audit (`split_soa.goose`)
// Zero C++ edits, zero new `stdlib/` files, 100% pure Goose.
namespace gfork_pack;

import bitpacked_soa, elias_fano, split_soa, branch_policy, fastlanes;

const PACKAGE_VERSION: const u8[:] = "0.2.0";
