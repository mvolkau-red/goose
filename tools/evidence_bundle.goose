// Stage 37C / 38C: Ed25519-Signed BLAKE3 Compliance Evidence Bundle Tool (`tools/evidence_bundle.goose`).
// Packages static audit artifacts (`checks::audit_coverage`, `--audit --format=json` summary,
// `--audit-policy` verdict, Stage 38A F5 `VerdictManifest` (`--verdict=full`), `--spec-lock` digest,
// Stage 38C `#doc` living-spec digest, Stage 38B F3 `cas.v2` key, and RFC 6962
// `merkle_log::SignedCheckpoint` + witness pubkey) into one canonical BLAKE3-hashed, domain-separated
// Ed25519-signed JSON bundle (`schema: "gfork.evidence.v2"`).
//
// Usage:
//   goose run tools/evidence_bundle.goose -- --selftest
//   goose run tools/evidence_bundle.goose -- --emit <target.goose> --out <bundle.json> --pub-out <pub.pem> [--doc-digest <doc.blake3>] [--asm-verify] [--goose <bin>] [--cas-store] [--require-pass]
//   goose run tools/evidence_bundle.goose -- --verify <bundle.json> (--pub <pub.pem> | --allow-unpinned) [--allow-failed]
import std, os, fs, proc, time, binary, json, base64, blake3, tls_crypto, merkle_log, cas, doc, gfork_cluster, cli;

fn hex_to_bytes(h: const u8[:], dst: u8[:]) -> bool {
    if h.len != dst.len * 2 { return false; }
    for i in 0..dst.len {
        let hi = ascii::hex_value(h[i * 2]);
        let lo = ascii::hex_value(h[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        dst[i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

const EVIDENCE_SCHEMA: const u8[:] = "gfork.evidence.v2";

const ZERO_HEX64: const u8[:] = "0000000000000000000000000000000000000000000000000000000000000000";

// Core fields required (strict `json::decode`); `asm_verify_blake3` defaults empty for pre-42-0 `gfork.evidence.v2` compat.
root struct EvidenceClaims {
    schema:                  u8[>..],
    target:                  u8[>..],
    created_wall_sec:        i64,
    audit_coverage_ok:       bool,
    audit_perimeter_ok:      bool,
    audit_policy_ok:         bool,
    verdict_full_ok:         bool,
    audit_json_blake3:       u8[>..],
    verdict_manifest_blake3: u8[>..],
    spec_lock_blake3:        u8[>..],
    doc_digest_blake3:       u8[>..],
    compiler_blake3:         u8[>..],
    artifact_blake3:         u8[>..],
    dr_receipt_blake3:       u8[>..],
    model_mmr_blake3:        u8[>..],
    asm_verify_blake3:       u8[>..] = [],
    dice_cdi_blake3:         u8[>..],
    cas_key_hex:             u8[>..],
    policy_name:             u8[>..],
    merkle_tree_size:        i64,
    merkle_pub_hex:          u8[>..],
    merkle_root_hex:         u8[>..],
    merkle_chain_hex:        u8[>..],
    merkle_sig_hex:          u8[>..],
}

root struct EvidenceEnvelope {
    claims_json:   u8[>..],
    claims_blake3: u8[>..],
    sig_alg:       u8[>..],
    sig_b64:       u8[>..],
    pub_key_pem:   u8[>..],
}

fn hex_encode(src: const u8[:], out: u8[>..]&) {
    out.clear();
    binary::append_hex(out, src);
}

pure fn is_lower_hex(s: const u8[:], want_len: i64) -> bool {
    if s.len != want_len { return false; }
    for b in s {
        let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f');
        if !ok { return false; }
    }
    return true;
}

fn reset_claims(c: EvidenceClaims&) {
    c.schema.clear(); c.target.clear(); c.created_wall_sec = 0;
    c.audit_coverage_ok = false; c.audit_perimeter_ok = false;
    c.audit_policy_ok = false; c.verdict_full_ok = false;
    c.audit_json_blake3.clear(); c.verdict_manifest_blake3.clear();
    c.spec_lock_blake3.clear(); c.doc_digest_blake3.clear();
    c.compiler_blake3.clear(); c.artifact_blake3.clear();
    c.dr_receipt_blake3.clear(); c.model_mmr_blake3.clear(); c.asm_verify_blake3.clear();
    c.dice_cdi_blake3.clear();
    c.cas_key_hex.clear();
    c.policy_name.clear(); c.merkle_tree_size = 0;
    c.merkle_pub_hex.clear(); c.merkle_root_hex.clear();
    c.merkle_chain_hex.clear(); c.merkle_sig_hex.clear();
}

// Domain-separated Ed25519 signing input preventing cross-protocol signature confusion.
fn signing_input(digest_hex: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, EVIDENCE_SCHEMA, "\n", digest_hex);
}

fn cdi_feed(chain: u8[>..]&, tag: const u8[:], val: const u8[:]) {
    format(chain, tag, "=", val.len, ":", val, "\n");
}

// Computes the deterministic length-prefixed DICE*-style Compound Device Identifier (CDI v2,
// matching `cert_admit::derive_cert_dice_cdi` length-prefixed framing with zero delimiter ambiguity!).
fn derive_dice_cdi(compiler_hex: const u8[:], target: const u8[:], spec_lock_hex: const u8[:],
                   vm_hex: const u8[:], doc_hex: const u8[:], policy_name: const u8[:],
                   artifact_hex: const u8[:], out_hex: u8[>..]&,
                   dr_receipt_hex: const u8[:] = ZERO_HEX64,
                   model_mmr_hex: const u8[:] = ZERO_HEX64,
                   asm_verify_hex: const u8[:] = ZERO_HEX64) {
    var chain: u8[>..] = [];
    chain.append("gfork.dice.cdi.v2\n");
    cdi_feed(chain, "comp", compiler_hex);
    cdi_feed(chain, "tgt", target);
    cdi_feed(chain, "sl", spec_lock_hex);
    cdi_feed(chain, "vm", vm_hex);
    cdi_feed(chain, "doc", doc_hex);
    cdi_feed(chain, "pol", policy_name);
    cdi_feed(chain, "art", artifact_hex);
    if dr_receipt_hex.len > 0 && dr_receipt_hex != ZERO_HEX64 {
        cdi_feed(chain, "dr", dr_receipt_hex);
    }
    if model_mmr_hex.len > 0 && model_mmr_hex != ZERO_HEX64 {
        cdi_feed(chain, "model_mmr", model_mmr_hex);
    }
    if asm_verify_hex.len > 0 && asm_verify_hex != ZERO_HEX64 {
        cdi_feed(chain, "asm_verify", asm_verify_hex);
    }
    let d = blake3::hash(chain[..]);
    hex_encode(d[..], out_hex);
}

// Computes the deterministic semantic F3 `cas.v2` key binding target + verdict + spec_lock + doc + audit.
fn derive_evidence_cas_key(target: const u8[:], vm_hex: const u8[:], spec_lock_hex: const u8[:],
                           doc_hex: const u8[:], audit_hex: const u8[:], out_hex: u8[>..]&) {
    var payload: u8[>..] = [];
    format(payload, target, "\n", vm_hex, "\n", spec_lock_hex, "\n", doc_hex, "\n", audit_hex);
    cas::key_hex("evidence1", payload[..], out_hex);
}

fn hash_file_or_tag(path: const u8[:], fallback_tag: const u8[:], out_hex: u8[>..]&) -> bool {
    out_hex.clear();
    if path.len > 0 {
        let raw, ok = read_file(path);
        if !ok { return false; }
        let d = blake3::hash(raw[..]);
        hex_encode(d[..], out_hex);
        return true;
    }
    let d = blake3::hash(fallback_tag);
    hex_encode(d[..], out_hex);
    return true;
}

// Builds and Ed25519-signs a `gfork.evidence.v2` compliance evidence bundle with DICE* CDI chain.
// `spec_lock_hex`, `doc_digest_hex`, `compiler_hex`, and `artifact_hex` MUST be 64-char lowercase hex BLAKE3 digests.
fn build_bundle(target: const u8[:], created_wall_sec: i64,
                audit_coverage_ok: bool, audit_perimeter_ok: bool,
                audit_policy_ok: bool, verdict_full_ok: bool,
                audit_json: const u8[:], verdict_manifest_json: const u8[:],
                spec_lock_hex: const u8[:], doc_digest_hex: const u8[:],
                policy_name: const u8[:],
                ckpt: const merkle_log::SignedCheckpoint&, merkle_pub32: const u8[:],
                priv_pem: const u8[:], pub_pem: const u8[:],
                out_json: u8[>..]&, out_cas_key: u8[>..]&,
                compiler_hex: const u8[:] = ZERO_HEX64,
                artifact_hex: const u8[:] = ZERO_HEX64,
                dr_receipt_hex: const u8[:] = ZERO_HEX64,
                model_mmr_hex: const u8[:] = ZERO_HEX64,
                asm_verify_hex: const u8[:] = ZERO_HEX64) -> bool {
    out_json.clear();
    out_cas_key.clear();
    if target.len == 0 || created_wall_sec <= 0 || priv_pem.len == 0 || pub_pem.len == 0 ||
       policy_name.len == 0 || (policy_name == "none" && audit_policy_ok) ||
       ckpt.tree_size <= 0 || merkle_pub32.len != 32 ||
       !is_lower_hex(spec_lock_hex, 64) || !is_lower_hex(doc_digest_hex, 64) ||
       !is_lower_hex(compiler_hex, 64) || !is_lower_hex(artifact_hex, 64) ||
       !is_lower_hex(dr_receipt_hex, 64) || !is_lower_hex(model_mmr_hex, 64) ||
       !is_lower_hex(asm_verify_hex, 64) {
        return false;
    }

    var audit_hex: u8[>..] = [];
    let ad = blake3::hash(audit_json);
    hex_encode(ad[..], audit_hex);

    var vm_hex: u8[>..] = [];
    let vmd = blake3::hash(verdict_manifest_json);
    hex_encode(vmd[..], vm_hex);

    var dice_cdi: u8[>..] = [];
    derive_dice_cdi(compiler_hex, target, spec_lock_hex, vm_hex[..], doc_digest_hex,
                    policy_name, artifact_hex, dice_cdi, dr_receipt_hex, model_mmr_hex, asm_verify_hex);
    derive_evidence_cas_key(target, vm_hex[..], spec_lock_hex, doc_digest_hex, audit_hex[..], out_cas_key);

    var mpub_hex: u8[>..] = [];
    hex_encode(merkle_pub32, mpub_hex);

    var root_hex: u8[>..] = [];
    hex_encode(ckpt.mmr_root[..], root_hex);

    var chain_hex: u8[>..] = [];
    hex_encode(ckpt.chain_head[..], chain_hex);

    var msig_hex: u8[>..] = [];
    hex_encode(ckpt.sig[..], msig_hex);

    var claims = EvidenceClaims {
        schema: [], target: [], created_wall_sec: created_wall_sec,
        audit_coverage_ok: audit_coverage_ok, audit_perimeter_ok: audit_perimeter_ok,
        audit_policy_ok: audit_policy_ok, verdict_full_ok: verdict_full_ok,
        audit_json_blake3: [], verdict_manifest_blake3: [],
        spec_lock_blake3: [], doc_digest_blake3: [],
        compiler_blake3: [], artifact_blake3: [],
        dr_receipt_blake3: [], model_mmr_blake3: [], asm_verify_blake3: [], dice_cdi_blake3: [],
        cas_key_hex: [],
        policy_name: [], merkle_tree_size: ckpt.tree_size,
        merkle_pub_hex: [], merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
    };
    claims.schema.append(EVIDENCE_SCHEMA);
    claims.target.append(target);
    claims.audit_json_blake3.append(audit_hex[..]);
    claims.verdict_manifest_blake3.append(vm_hex[..]);
    claims.spec_lock_blake3.append(spec_lock_hex);
    claims.doc_digest_blake3.append(doc_digest_hex);
    claims.compiler_blake3.append(compiler_hex);
    claims.artifact_blake3.append(artifact_hex);
    claims.dr_receipt_blake3.append(dr_receipt_hex);
    claims.model_mmr_blake3.append(model_mmr_hex);
    claims.asm_verify_blake3.append(asm_verify_hex);
    claims.dice_cdi_blake3.append(dice_cdi[..]);
    claims.cas_key_hex.append(out_cas_key[..]);
    claims.policy_name.append(policy_name);
    claims.merkle_pub_hex.append(mpub_hex[..]);
    claims.merkle_root_hex.append(root_hex[..]);
    claims.merkle_chain_hex.append(chain_hex[..]);
    claims.merkle_sig_hex.append(msig_hex[..]);

    var claims_canon: u8[>..] = [];
    json::encode<EvidenceClaims>(claims_canon, claims);

    let d = blake3::hash(claims_canon[..]);
    var digest_hex: u8[>..] = [];
    hex_encode(d[..], digest_hex);

    var msg: u8[>..] = [];
    signing_input(digest_hex[..], msg);

    var raw_sig: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem, msg[..], raw_sig) {
        return false;
    }
    var sig_b64: u8[>..] = [];
    base64::encode(sig_b64, raw_sig[..]);

    var env = EvidenceEnvelope { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    env.claims_json.append(claims_canon[..]);
    env.claims_blake3.append(digest_hex[..]);
    env.sig_alg.append("Ed25519");
    env.sig_b64.append(sig_b64[..]);
    env.pub_key_pem.append(pub_pem);
    json::encode<EvidenceEnvelope>(out_json, env);
    return true;
}

// Strictly decodes an evidence bundle, validating schema, required lowercase hex digests,
// positive timestamps/tree_size, F3 `cas.v2` semantic key integrity, BLAKE3 digest, and
// domain-separated Ed25519 signature (pinning `expected_pub_pem` when non-empty).
fn verify_bundle(bundle_json: const u8[:], expected_pub_pem: const u8[:],
                 claims_out: EvidenceClaims&) -> bool {
    reset_claims(claims_out);
    var env = EvidenceEnvelope { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    let ok_dec, _ = json::decode<EvidenceEnvelope>(bundle_json, env, true, false);
    if !ok_dec || env.sig_alg[..] != "Ed25519" || env.pub_key_pem.len == 0 { return false; }
    if expected_pub_pem.len > 0 && env.pub_key_pem[..] != expected_pub_pem { return false; }

    let d = blake3::hash(env.claims_json[..]);
    var recomputed: u8[>..] = [];
    hex_encode(d[..], recomputed);
    if env.claims_blake3[..] != recomputed[..] { return false; }

    var sig_bytes: u8[>..] = [];
    if !base64::decode(sig_bytes, env.sig_b64[..]) || sig_bytes.len != 64 { return false; }
    var msg: u8[>..] = [];
    signing_input(recomputed[..], msg);
    if !tls_crypto::jws_verify(tls_crypto::JwsAlg.Ed25519, env.pub_key_pem[..], msg[..], sig_bytes[..]) {
        return false;
    }
    let ok_c, _ = json::decode<EvidenceClaims>(env.claims_json[..], claims_out, true, false);
    if !ok_c || claims_out.schema[..] != EVIDENCE_SCHEMA || claims_out.target.len == 0 ||
       claims_out.policy_name.len == 0 ||
       (claims_out.policy_name[..] == "none" && claims_out.audit_policy_ok) ||
       claims_out.created_wall_sec <= 0 || claims_out.merkle_tree_size <= 0 ||
       !is_lower_hex(claims_out.audit_json_blake3[..], 64) ||
       !is_lower_hex(claims_out.verdict_manifest_blake3[..], 64) ||
       !is_lower_hex(claims_out.spec_lock_blake3[..], 64) ||
       !is_lower_hex(claims_out.doc_digest_blake3[..], 64) ||
       !is_lower_hex(claims_out.compiler_blake3[..], 64) ||
       !is_lower_hex(claims_out.artifact_blake3[..], 64) ||
       !is_lower_hex(claims_out.dr_receipt_blake3[..], 64) ||
       !is_lower_hex(claims_out.model_mmr_blake3[..], 64) ||
       (claims_out.asm_verify_blake3.len > 0 && !is_lower_hex(claims_out.asm_verify_blake3[..], 64)) ||
       (claims_out.asm_verify_blake3.len == 0 && find(env.claims_json[..], "\"asm_verify_blake3\"") >= 0) ||
       !is_lower_hex(claims_out.dice_cdi_blake3[..], 64) ||
       !is_lower_hex(claims_out.cas_key_hex[..], 64) ||
       !is_lower_hex(claims_out.merkle_pub_hex[..], 64) ||
       !is_lower_hex(claims_out.merkle_root_hex[..], 64) ||
       !is_lower_hex(claims_out.merkle_chain_hex[..], 64) ||
       !is_lower_hex(claims_out.merkle_sig_hex[..], 128) {
        reset_claims(claims_out);
        return false;
    }
    var expected_cdi: u8[>..] = [];
    derive_dice_cdi(claims_out.compiler_blake3[..], claims_out.target[..],
                    claims_out.spec_lock_blake3[..], claims_out.verdict_manifest_blake3[..],
                    claims_out.doc_digest_blake3[..], claims_out.policy_name[..],
                    claims_out.artifact_blake3[..], expected_cdi,
                    claims_out.dr_receipt_blake3[..], claims_out.model_mmr_blake3[..],
                    claims_out.asm_verify_blake3[..]);
    if claims_out.dice_cdi_blake3[..] != expected_cdi[..] {
        reset_claims(claims_out);
        return false;
    }
    var expected_cas: u8[>..] = [];
    derive_evidence_cas_key(claims_out.target[..], claims_out.verdict_manifest_blake3[..],
                            claims_out.spec_lock_blake3[..], claims_out.doc_digest_blake3[..],
                            claims_out.audit_json_blake3[..], expected_cas);
    if claims_out.cas_key_hex[..] != expected_cas[..] {
        reset_claims(claims_out);
        return false;
    }
    // `CP-025`: Cryptographically verify Ed25519 Merkle checkpoint signature AND replay leaf digests!
    var pub32: u8[32] = [0; 32];
    var root32: u8[32] = [0; 32];
    var chain32: u8[32] = [0; 32];
    var sig64: u8[64] = [0; 64];
    var vm32: u8[32] = [0; 32];
    var dr32: u8[32] = [0; 32];
    var asm32: u8[32] = [0; 32];
    if !hex_to_bytes(claims_out.merkle_pub_hex[..], pub32[..]) ||
       !hex_to_bytes(claims_out.merkle_root_hex[..], root32[..]) ||
       !hex_to_bytes(claims_out.merkle_chain_hex[..], chain32[..]) ||
       !hex_to_bytes(claims_out.merkle_sig_hex[..], sig64[..]) ||
       !hex_to_bytes(claims_out.verdict_manifest_blake3[..], vm32[..]) ||
       !hex_to_bytes(claims_out.dr_receipt_blake3[..], dr32[..]) {
        reset_claims(claims_out);
        return false;
    }
    // Replay Merkle log leaves from verified manifest / optional DR & ASM digests to bind root & chain.
    var rlog = merkle_log::MerkleLog {};
    let _ = merkle_log::append_leaf_digest(rlog, vm32, 1);
    var expected_lsn: u64 = 1;
    if claims_out.dr_receipt_blake3[..] != ZERO_HEX64 {
        expected_lsn += 1;
        let _ = merkle_log::append_leaf_digest(rlog, dr32, expected_lsn);
    }
    if claims_out.asm_verify_blake3.len == 64 && claims_out.asm_verify_blake3[..] != ZERO_HEX64 {
        if !hex_to_bytes(claims_out.asm_verify_blake3[..], asm32[..]) {
            reset_claims(claims_out);
            return false;
        }
        expected_lsn += 1;
        let _ = merkle_log::append_leaf_digest(rlog, asm32, expected_lsn);
    }
    if rlog.leaf_count != claims_out.merkle_tree_size ||
       merkle_log::root_at(rlog, rlog.leaf_count)[..] != root32[..] ||
       rlog.chain_head[..] != chain32[..] {
        reset_claims(claims_out);
        return false;
    }
    let cp = merkle_log::SignedCheckpoint {
        epoch_id: rlog.epoch_id,
        tree_size: claims_out.merkle_tree_size,
        sealed_lsn: rlog.sealed_lsn,
        lsn: rlog.last_lsn,
        mmr_root: root32,
        chain_head: chain32,
        witness_id: 1,
        sig: sig64,
    };
    var cp_payload: u8[172] = [0; 172];
    merkle_log::encode_checkpoint_payload(cp, cp_payload);
    if tls_crypto::ed25519_verify_raw(pub32[..], cp_payload[..], sig64[..]) != 1 {
        reset_claims(claims_out);
        return false;
    }
    return true;
}

// ============================================================================
// `53B-SEC-DPOP-DSSE` (AUD-03): DSSE v1 PAE + in-toto / SLSA v1.0 Provenance
// ============================================================================

const DSSE_INTOTO_PAYLOAD_TYPE: const u8[:] = "application/vnd.in-toto+json";
const INTOTO_STATEMENT_V1:      const u8[:] = "https://in-toto.io/Statement/v1";
const SLSA_PROVENANCE_V1:       const u8[:] = "https://slsa.dev/provenance/v1";

// Official DSSE v1 Pre-Authentication Encoding:
// `PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body`.
fn dsse_pae(payload_type: const u8[:], payload: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, "DSSEv1 ", payload_type.len, " ", payload_type, " ", payload.len, " ");
    out.append(payload);
}

// Exports verified `EvidenceClaims` as an Ed25519-signed DSSE v1 envelope wrapping an
// in-toto Statement v1 / SLSA Provenance v1.0 document (binding artifact, compiler, spec-lock,
// DICE* CDI, CAS key, verdict manifest, audit JSON, and Merkle checkpoint roots).
fn export_dsse_slsa_v1(claims: const EvidenceClaims&, priv_pem: const u8[:],
                       keyid: const u8[:], out_dsse_json: u8[>..]&) -> bool {
    out_dsse_json.clear();
    if claims.schema[..] != EVIDENCE_SCHEMA || claims.target.len == 0 || claims.policy_name.len == 0 ||
       claims.created_wall_sec <= 0 || claims.merkle_tree_size <= 0 || priv_pem.len == 0 ||
       !is_lower_hex(claims.artifact_blake3[..], 64) || !is_lower_hex(claims.dice_cdi_blake3[..], 64) ||
       !is_lower_hex(claims.compiler_blake3[..], 64) || !is_lower_hex(claims.spec_lock_blake3[..], 64) ||
       !is_lower_hex(claims.doc_digest_blake3[..], 64) || !is_lower_hex(claims.cas_key_hex[..], 64) ||
       !is_lower_hex(claims.merkle_root_hex[..], 64) || !is_lower_hex(claims.merkle_chain_hex[..], 64) ||
       !is_lower_hex(claims.verdict_manifest_blake3[..], 64) || !is_lower_hex(claims.audit_json_blake3[..], 64) {
        return false;
    }
    var started_iso: u8[>..] = [];
    time::format_iso8601(started_iso, claims.created_wall_sec * 1000000000, false);

    var stmt: u8[>..] = [];
    stmt.append("{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{\"name\":");
    json::format_string(stmt, claims.target[..]);
    stmt.append(",\"digest\":{\"blake3\":");
    json::format_string(stmt, claims.artifact_blake3[..]);
    stmt.append("}}],\"predicateType\":\"https://slsa.dev/provenance/v1\",\"predicate\":{\"buildDefinition\":{\"buildType\":\"https://gfork.dev/provenance/evidence/v2\",\"externalParameters\":{\"target\":");
    json::format_string(stmt, claims.target[..]);
    stmt.append(",\"policyName\":");
    json::format_string(stmt, claims.policy_name[..]);
    stmt.append(",\"specLockBlake3\":");
    json::format_string(stmt, claims.spec_lock_blake3[..]);
    stmt.append(",\"docDigestBlake3\":");
    json::format_string(stmt, claims.doc_digest_blake3[..]);
    stmt.append(",\"diceCdiBlake3\":");
    json::format_string(stmt, claims.dice_cdi_blake3[..]);
    stmt.append(",\"casKeyHex\":");
    json::format_string(stmt, claims.cas_key_hex[..]);
    stmt.append("}},\"runDetails\":{\"builder\":{\"id\":\"https://gfork.dev/compiler\",\"version\":{\"blake3\":");
    json::format_string(stmt, claims.compiler_blake3[..]);
    stmt.append("}},\"metadata\":{\"invocationId\":");
    json::format_string(stmt, claims.cas_key_hex[..]);
    stmt.append(",\"startedOn\":");
    json::format_string(stmt, started_iso[..]);
    format(stmt, ",\"merkleTreeSize\":", claims.merkle_tree_size);
    stmt.append(",\"merkleRootHex\":");
    json::format_string(stmt, claims.merkle_root_hex[..]);
    stmt.append(",\"merkleChainHex\":");
    json::format_string(stmt, claims.merkle_chain_hex[..]);
    stmt.append(",\"verdictManifestBlake3\":");
    json::format_string(stmt, claims.verdict_manifest_blake3[..]);
    stmt.append(",\"auditJsonBlake3\":");
    json::format_string(stmt, claims.audit_json_blake3[..]);
    stmt.append("}}}}");

    var pae: u8[>..] = [];
    dsse_pae(DSSE_INTOTO_PAYLOAD_TYPE, stmt[..], pae);
    var raw_sig: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem, pae[..], raw_sig) { return false; }

    var pay_b64: u8[>..] = [];
    var sig_b64: u8[>..] = [];
    base64::encode(pay_b64, stmt[..]);
    base64::encode(sig_b64, raw_sig[..]);

    out_dsse_json.append("{\"payloadType\":\"application/vnd.in-toto+json\",\"payload\":");
    json::format_string(out_dsse_json, pay_b64[..]);
    out_dsse_json.append(",\"signatures\":[{\"keyid\":");
    json::format_string(out_dsse_json, keyid);
    out_dsse_json.append(",\"sig\":");
    json::format_string(out_dsse_json, sig_b64[..]);
    out_dsse_json.append("}]}");
    return true;
}

// Strictly verifies a DSSE v1 envelope + PAE Ed25519 signature against `expected_pub_pem`
// and validates that the decoded payload is a well-formed in-toto Statement v1 / SLSA v1.0 document.
fn verify_dsse_slsa_v1(dsse_json: const u8[:], expected_pub_pem: const u8[:],
                       out_statement_json: u8[>..]&) -> bool {
    out_statement_json.clear();
    if dsse_json.len == 0 || expected_pub_pem.len == 0 || !valid_utf8(dsse_json) { return false; }
    var r = json::reader(dsse_json);
    var pt: u8[>..] = [];
    var pay_b64: u8[>..] = [];
    var sigs_b64: u8[>..] = [];
    var sig_offs: i64[>..] = [];
    var sig_lens: i64[>..] = [];
    var seen_pt = false;
    var seen_pay = false;
    var seen_sigs = false;
    var sc: u8[>..] = [];
    json::each_member_decoded(r) { k =>
        if k == "payloadType" {
            if seen_pt { json::fail(r, "duplicate payloadType"); }
            seen_pt = true;
            sc.clear();
            pt.append(json::read_string(r, sc));
        } else if k == "payload" {
            if seen_pay { json::fail(r, "duplicate payload"); }
            seen_pay = true;
            sc.clear();
            pay_b64.append(json::read_string(r, sc));
        } else if k == "signatures" {
            if seen_sigs { json::fail(r, "duplicate signatures"); }
            seen_sigs = true;
            if json::peek(r) != '[' {
                json::fail(r, "signatures must be array");
            } else {
                json::each_element(r) {
                    if sig_offs.len >= 16 { json::fail(r, "too many DSSE signatures"); }
                    var seen_sig = false;
                    var seen_kid = false;
                    var one_sig: u8[>..] = [];
                    json::each_member_decoded(r) { sk =>
                        if sk == "sig" {
                            if seen_sig { json::fail(r, "duplicate sig"); }
                            seen_sig = true;
                            sc.clear();
                            one_sig.append(json::read_string(r, sc));
                        } else if sk == "keyid" {
                            if seen_kid { json::fail(r, "duplicate keyid"); }
                            seen_kid = true;
                            sc.clear();
                            let _ = json::read_string(r, sc);
                        } else {
                            json::fail(r, "unknown signature field");
                        }
                    };
                    if !seen_sig || one_sig.len == 0 { json::fail(r, "missing sig"); }
                    if r.error.len == 0 {
                        sig_offs.push(sigs_b64.len);
                        sig_lens.push(one_sig.len);
                        sigs_b64.append(one_sig[..]);
                    }
                };
            }
        } else {
            json::fail(r, "unknown DSSE field");
        }
    };
    if !json::finish(r) || !seen_pt || !seen_pay || !seen_sigs || sig_offs.len == 0 { return false; }
    if pt[..] != DSSE_INTOTO_PAYLOAD_TYPE { return false; }

    var pay_raw: u8[>..] = [];
    if !base64::decode(pay_raw, pay_b64[..]) || pay_raw.len == 0 || !valid_utf8(pay_raw[..]) { return false; }
    var pae: u8[>..] = [];
    dsse_pae(pt[..], pay_raw[..], pae);

    // Multi-sig DSSE: every signature entry must be valid canonical base64; skip non-Ed25519 lengths; pass on first match.
    var any_valid = false;
    for si in 0..sig_offs.len {
        let sb64 = sigs_b64[sig_offs[si]..sig_offs[si] + sig_lens[si]];
        var raw_sig: u8[>..] = [];
        if !base64::decode(raw_sig, sb64) { return false; }
        if !any_valid && raw_sig.len == 64 &&
           tls_crypto::jws_verify(tls_crypto::JwsAlg.Ed25519, expected_pub_pem, pae[..], raw_sig[..]) {
            any_valid = true;
        }
    }
    if !any_valid { return false; }

    // Validate decoded in-toto Statement v1 / SLSA Provenance v1.0 structure (strict, no duplicate keys).
    var sr = json::reader(pay_raw[..]);
    var st_type: u8[>..] = [];
    var pred_type: u8[>..] = [];
    var subj_cnt: i64 = 0;
    var has_pred = false;
    var sseen: u32 = 0;
    json::each_member_decoded(sr) { mk =>
        if mk == "_type" {
            if (sseen & 1) != 0 { json::fail(sr, "dup _type"); }
            sseen |= 1; sc.clear(); st_type.append(json::read_string(sr, sc));
        } else if mk == "predicateType" {
            if (sseen & 2) != 0 { json::fail(sr, "dup predicateType"); }
            sseen |= 2; sc.clear(); pred_type.append(json::read_string(sr, sc));
        } else if mk == "subject" {
            if (sseen & 4) != 0 { json::fail(sr, "dup subject"); }
            sseen |= 4;
            if json::peek(sr) != '[' {
                json::fail(sr, "subject must be array");
            } else {
                json::each_element(sr) {
                    if json::peek(sr) != '{' {
                        json::fail(sr, "subject entry must be object");
                    } else {
                        var dig_cnt: i64 = 0;
                        var seen_dig = false;
                        json::each_member_decoded(sr) { fk =>
                            if fk == "digest" {
                                if seen_dig { json::fail(sr, "dup digest"); }
                                seen_dig = true;
                                if json::peek(sr) != '{' {
                                    json::fail(sr, "digest must be object");
                                } else {
                                    json::each_member_decoded(sr) { dk =>
                                        sc.clear();
                                        let dv = json::read_string(sr, sc);
                                        if dk.len == 0 || dv.len == 0 { json::fail(sr, "empty digest"); }
                                        dig_cnt += 1;
                                    };
                                }
                            } else {
                                json::skip(sr);
                            }
                        };
                        if !seen_dig || dig_cnt <= 0 { json::fail(sr, "subject missing digest"); }
                        subj_cnt += 1;
                    }
                };
            }
        } else if mk == "predicate" {
            if (sseen & 8) != 0 { json::fail(sr, "dup predicate"); }
            sseen |= 8;
            if json::peek(sr) != '{' { json::fail(sr, "predicate must be object"); }
            else { has_pred = true; json::skip(sr); }
        } else {
            json::skip(sr);
        }
    };
    if !json::finish(sr) || st_type[..] != INTOTO_STATEMENT_V1 ||
       pred_type[..] != SLSA_PROVENANCE_V1 || subj_cnt <= 0 || !has_pred {
        return false;
    }
    out_statement_json.append(pay_raw[..]);
    return true;
}

// Parses top-level `"verdict"` and `"hardened_spec_lock_blake3"` from `VerdictManifest` JSON strictly (`CP-025`).
fn parse_verdict_manifest(verdict_json: const u8[:], verdict_pass_out: bool&, spec_lock_out: u8[>..]&) -> bool {
    verdict_pass_out = false;
    spec_lock_out.clear();
    let trimmed = trim(verdict_json);
    if trimmed.len == 0 || trimmed[0] != '{' { return false; }
    var r = json::reader(trimmed);
    var scratch: u8[>..] = [];
    var tmp_sl: u8[64] = [0; 64];
    var seen_verdict = false;
    var seen_sl = false;
    json::each_member_decoded(r) { key =>
        if key == "verdict" {
            scratch.clear();
            let v = json::read_string(r, scratch);
            if v == "PASS" { verdict_pass_out = true; seen_verdict = true; }
            else if v == "FAIL" { verdict_pass_out = false; seen_verdict = true; }
        } else if key == "hardened_spec_lock_blake3" {
            scratch.clear();
            let sl = json::read_string(r, scratch);
            if is_lower_hex(sl, 64) {
                for j in 0..64 { tmp_sl[j] = sl[j]; }
                seen_sl = true;
            }
        } else {
            json::skip(r);
        }
    };
    if !json::finish(r) || !seen_verdict || !seen_sl { return false; }
    spec_lock_out.append(tmp_sl[..]);
    return true;
}

// Strictly parses `gfork.asm_gates.v1` JSON from `goose asm --verify-gates --format=json`
// and returns true iff `schema == "gfork.asm_gates.v1"`, `verdict == "PASS"`, and `failed == 0`.
fn parse_asm_gates_pass(asm_json: const u8[:]) -> bool {
    let trimmed = trim(asm_json);
    if trimmed.len == 0 || trimmed[0] != '{' { return false; }
    var r = json::reader(trimmed);
    var scratch: u8[>..] = [];
    var seen_schema = false;
    var seen_verdict = false;
    var seen_failed = false;
    var ok_vals = true;
    json::each_member_decoded(r) { key =>
        if key == "schema" {
            scratch.clear();
            let v = json::read_string(r, scratch);
            if v != "gfork.asm_gates.v1" { ok_vals = false; }
            seen_schema = true;
        } else if key == "verdict" {
            scratch.clear();
            let v = json::read_string(r, scratch);
            if v != "PASS" { ok_vals = false; }
            seen_verdict = true;
        } else if key == "failed" {
            let fv = json::read_int(r);
            if fv != 0 { ok_vals = false; }
            seen_failed = true;
        } else {
            json::skip(r);
        }
    };
    return json::finish(r) && ok_vals && seen_schema && seen_verdict && seen_failed;
}

// Strictly parses `goose check --audit --format=json` output.
// Requires `extern_count >= 0`, `trusted_count >= 0`, 64-hex `audit_hash`, and zero unreadable native sources.
fn parse_audit_perimeter_json(audit_json: const u8[:]) -> bool {
    var obj_off = find(audit_json, "{\"extern_count\":");
    if obj_off < 0 { obj_off = find_byte(audit_json, '{'); }
    if obj_off < 0 { return false; }
    let trimmed = trim(audit_json[obj_off..]);
    if trimmed.len == 0 || trimmed[0] != '{' { return false; }
    var r = json::reader(trimmed);
    var scratch: u8[>..] = [];
    var seen_ext = false;
    var seen_tr = false;
    var seen_hash = false;
    var seen_pkgs = false;
    var ok_vals = true;
    json::each_member_decoded(r) { key =>
        if key == "extern_count" {
            if seen_ext { ok_vals = false; }
            let v = json::read_int(r);
            if r.error.len > 0 || v < 0 { ok_vals = false; }
            seen_ext = true;
        } else if key == "trusted_count" {
            if seen_tr { ok_vals = false; }
            let v = json::read_int(r);
            if r.error.len > 0 || v < 0 { ok_vals = false; }
            seen_tr = true;
        } else if key == "audit_hash" {
            if seen_hash { ok_vals = false; }
            scratch.clear();
            let h = json::read_string(r, scratch);
            if r.error.len > 0 || !is_lower_hex(h, 64) { ok_vals = false; }
            seen_hash = true;
        } else if key == "native_packages" {
            if seen_pkgs { ok_vals = false; }
            seen_pkgs = true;
            json::each_element(r) {
                json::each_member_decoded(r) { nk =>
                    if nk == "c_hash" || nk == "error" {
                        scratch.clear();
                        let nv = json::read_string(r, scratch);
                        if find(nv, "ERROR_UNREADABLE_SOURCE") >= 0 || (nk == "error" && nv.len > 0) {
                            ok_vals = false;
                        }
                    } else {
                        json::skip(r);
                    }
                };
            };
        } else {
            json::skip(r);
        }
    };
    return json::finish(r) && ok_vals && seen_ext && seen_tr && seen_hash;
}

// Runs real `checks::audit_coverage()` on `target` via an isolated temp copy (never aliased to `--audit`!).
fn run_audit_coverage_check(gbin_s: const u8[:], target: const u8[:], src: const u8[:]) -> bool {
    var cov_src: u8[>..] = [];
    cov_src.append(src);
    cov_src.append("\n#import checks;\n#check #run checks::audit_coverage();\n");
    let tdir = fs::dir(target);
    var cov_path: u8[>..] = [];
    if tdir.len > 0 {
        format(cov_path, tdir, "/.gs_cov_", pid(), "_", time_ns(), ".goose");
    } else {
        format(cov_path, ".gs_cov_", pid(), "_", time_ns(), ".goose");
    }
    if !write_file(cov_path[..], cov_src[..]) {
        var td: u8[>..] = [];
        if !temp_dir(td) || td.len == 0 { return false; }
        cov_path.clear();
        format(cov_path, td[..], "/gs_cov_", pid(), "_", time_ns(), ".goose");
        if !write_file(cov_path[..], cov_src[..]) { return false; }
    }
    defer { let _ = delete_file(cov_path[..]); }
    var c_out: u8[>..] = [];
    var c_err: u8[>..] = [];
    let crc = proc::run_args([gbin_s, "check", "--no-z3", cov_path[..]], c_out, c_err);
    return crc == 0;
}

root struct DrReceiptEnvelope {
    claims_json:   u8[>..],
    claims_blake3: u8[>..],
    sig_alg:       u8[>..],
    sig_b64:       u8[>..],
    pub_key_pem:   u8[>..],
}

// Fail-closed cryptographic + semantic validation of `--dr-receipt` (`gfork.dr_receipt.v2`).
// Requires pinned `--dr-pub <pub.pem>` (unless explicit `--allow-unpinned`), valid Ed25519 signature,
// matching BLAKE3 digest, `evidence_mode == "empirical"`, `obs_count >= 20`, `rpo_lost_lsns == 0`,
// `proxy_gate_ok == true`, and all tiers PASS.
fn validate_dr_receipt_json(dr_raw: const u8[:], dr_pub_path: const u8[:], allow_unpinned: bool = false) -> bool {
    if dr_pub_path.len == 0 && !allow_unpinned { return false; }
    var env = DrReceiptEnvelope { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    let ok_d, _ = json::decode<DrReceiptEnvelope>(dr_raw, env, true, false);
    if !ok_d || env.sig_alg[..] != "Ed25519" || env.pub_key_pem.len == 0 || env.claims_json.len == 0 {
        return false;
    }
    if dr_pub_path.len > 0 {
        let epub, ok_ep = read_file(dr_pub_path);
        if !ok_ep || epub.len == 0 || env.pub_key_pem[..] != epub[..] { return false; }
    }
    let cd = blake3::hash(env.claims_json[..]);
    var recomputed: u8[>..] = [];
    hex_encode(cd[..], recomputed);
    if env.claims_blake3[..] != recomputed[..] { return false; }
    var sig: u8[>..] = [];
    if !base64::decode(sig, env.sig_b64[..]) || sig.len != 64 { return false; }
    var msg: u8[>..] = [];
    format(msg, "gfork.dr_receipt.v2\n", recomputed[..]);
    if !tls_crypto::jws_verify(tls_crypto::JwsAlg.Ed25519, env.pub_key_pem[..], msg[..], sig[..]) {
        return false;
    }
    let ctrim = trim(env.claims_json[..]);
    if ctrim.len == 0 || ctrim[0] != '{' { return false; }
    var r = json::reader(ctrim);
    var scratch: u8[>..] = [];
    var seen_schema = false;
    var seen_mode = false;
    var seen_obs = false;
    var seen_wall = false;
    var seen_rpo = false;
    var seen_pg = false;
    var seen_tiers = false;
    var tier_count: i64 = 0;
    var ok_claims = true;
    json::each_member_decoded(r) { key =>
        if key == "schema" {
            if seen_schema { ok_claims = false; }
            scratch.clear();
            if json::read_string(r, scratch) != "gfork.dr_receipt.v2" || r.error.len > 0 { ok_claims = false; }
            seen_schema = true;
        } else if key == "evidence_mode" {
            if seen_mode { ok_claims = false; }
            scratch.clear();
            if json::read_string(r, scratch) != "empirical" || r.error.len > 0 { ok_claims = false; }
            seen_mode = true;
        } else if key == "obs_count" {
            if seen_obs { ok_claims = false; }
            let v = json::read_int(r);
            if r.error.len > 0 || v < 20 { ok_claims = false; }
            seen_obs = true;
        } else if key == "created_wall_sec" {
            if seen_wall { ok_claims = false; }
            let v = json::read_int(r);
            if r.error.len > 0 || v <= 0 { ok_claims = false; }
            seen_wall = true;
        } else if key == "rpo_lost_lsns" {
            if seen_rpo { ok_claims = false; }
            let v = json::read_int(r);
            if r.error.len > 0 || v != 0 { ok_claims = false; }
            seen_rpo = true;
        } else if key == "proxy_gate_ok" {
            if seen_pg { ok_claims = false; }
            let b = json::read_bool(r);
            if r.error.len > 0 || !b { ok_claims = false; }
            seen_pg = true;
        } else if key == "tiers" {
            if seen_tiers { ok_claims = false; }
            seen_tiers = true;
            json::each_element(r) {
                var seen_v = false;
                json::each_member_decoded(r) { tk =>
                    if tk == "verdict" {
                        if seen_v { ok_claims = false; }
                        scratch.clear();
                        if json::read_string(r, scratch) != "PASS" || r.error.len > 0 { ok_claims = false; }
                        seen_v = true;
                    } else {
                        json::skip(r);
                    }
                };
                if !seen_v { ok_claims = false; }
                tier_count += 1;
            };
        } else {
            json::skip(r);
        }
    };
    return json::finish(r) && ok_claims && seen_schema && seen_mode && seen_obs &&
           seen_wall && seen_rpo && seen_pg && seen_tiers && tier_count > 0;
}

fn emit_for_target(target: const u8[:], out_path: const u8[:], pub_out_path: const u8[:],
                   doc_digest_path: const u8[:], policy_path: const u8[:],
                   bin_path: const u8[:], sign_key_path: const u8[:], sign_pub_path: const u8[:],
                   store_cas: bool, require_pass: bool,
                   dr_receipt_path: const u8[:] = "",
                   model_mmr_hex: const u8[:] = "",
                   asm_verify: bool = false,
                   goose_override: const u8[:] = "",
                   dr_pub_path: const u8[:] = "",
                   allow_unpinned: bool = false) -> bool {
    if out_path.len == 0 && !store_cas {
        write_stderr("evidence_bundle: --emit requires --out <bundle.json> and/or --cas-store\n");
        return false;
    }
    let src, ok_src = read_file(target);
    if !ok_src || src.len == 0 {
        write_stderr(str("evidence_bundle: cannot read target `", target, "`\n")[..]);
        return false;
    }
    var gbin: u8[>..] = [];
    if goose_override.len > 0 { gbin.append(goose_override); } else { resolve_goose_bin(gbin); }
    let gbin_s: const u8[:] = gbin[..];
    var compiler_hex: u8[>..] = [];
    if file_exists(gbin_s) {
        if !hash_file_or_tag(gbin_s, "", compiler_hex) { return false; }
    } else {
        let _ = hash_file_or_tag("", gbin_s, compiler_hex);
    }
    var artifact_hex: u8[>..] = [];
    if bin_path.len > 0 {
        if !hash_file_or_tag(bin_path, "", artifact_hex) {
            write_stderr(str("evidence_bundle: cannot read --bin `", bin_path, "`\n")[..]);
            return false;
        }
    } else {
        let sd = blake3::hash(src[..]);
        hex_encode(sd[..], artifact_hex);
    }
    var v_out: u8[>..] = [];
    var v_err: u8[>..] = [];
    var rc: i64 = 0;
    var policy_ok = false;
    let eff_policy: const u8[:] = if policy_path.len > 0 { policy_path } else { "none" };
    if policy_path.len > 0 {
        rc = proc::run_args([gbin_s, "check", "--verdict=full", "--format=json",
                             "--audit-policy", policy_path, target], v_out, v_err);
        policy_ok = (rc == 0);
    } else {
        rc = proc::run_args([gbin_s, "check", "--verdict=full", "--format=json", target], v_out, v_err);
    }
    let manifest_raw: const u8[:] = if v_out.len > 0 { v_out[..] } else { v_err[..] };
    if rc < 0 || manifest_raw.len == 0 {
        write_stderr("evidence_bundle: failed to execute `goose check --verdict=full --format=json`\n");
        return false;
    }
    var manifest_pass = false;
    var spec_lock_hex: u8[>..] = [];
    if !parse_verdict_manifest(manifest_raw, manifest_pass, spec_lock_hex) {
        write_stderr("evidence_bundle: malformed VerdictManifest JSON (missing verdict or 64-hex hardened_spec_lock_blake3)\n");
        return false;
    }
    var verdict_ok = (rc == 0) && manifest_pass;
    // `53A-VERIF-SOUNDNESS` + `53C-VERIF-HONESTY-P0`: Run BOTH real `goose check --audit --format=json`
    // (strictly parsed) AND independent real `checks::audit_coverage()` (never alias them!).
    var aud_out: u8[>..] = [];
    var aud_err: u8[>..] = [];
    let aud_rc = proc::run_args([gbin_s, "check", "--audit", "--format=json", target], aud_out, aud_err);
    let audit_raw: const u8[:] = if aud_out.len > 0 { aud_out[..] } else if aud_err.len > 0 { aud_err[..] } else { "{}" };
    let audit_perimeter_ok = (aud_rc == 0) && parse_audit_perimeter_json(audit_raw);
    let audit_coverage_ok = run_audit_coverage_check(gbin_s, target, src[..]);
    // `CP-025` + `53A-VERIF-SOUNDNESS` + `53C-VERIF-HONESTY-P0`: Fail-closed independent `verify_claims`
    // using `temp_dir()` (zero CWD clutter) + `--strict-no-extern-bce`!
    if verdict_ok {
        var td_m: u8[>..] = [];
        let ok_tdm = temp_dir(td_m);
        let tmp_m = if ok_tdm && td_m.len > 0 {
            str(td_m[..], "/gs_ev_manifest_", pid(), "_", time_ns(), ".json")
        } else {
            str(".gs_ev_manifest_", pid(), "_", time_ns(), ".json")
        };
        if write_file(tmp_m[..], manifest_raw) {
            defer { let _ = delete_file(tmp_m[..]); }
            var vc_out: u8[>..] = [];
            var vc_err: u8[>..] = [];
            var vc_rc: i64 = -1;
            if file_exists("tools/verify_claims.goose") {
                vc_rc = proc::run_args([gbin_s, "run", "--cache", "tools/verify_claims.goose", "--",
                                        tmp_m[..], "--strict-no-extern-bce", "--json"],
                                       vc_out, vc_err);
            } else {
                vc_rc = 127;
                vc_err.append("tools/verify_claims.goose missing (fail-closed)");
            }
            if vc_rc != 0 {
                verdict_ok = false;
                write_stderr(str("evidence_bundle: verify_claims failed (exit ", vc_rc, "): ",
                                 if vc_err.len > 0 { vc_err[..] } else { vc_out[..] }, "\n")[..]);
            }
        } else {
            verdict_ok = false;
            write_stderr("evidence_bundle: cannot write temp manifest for verify_claims (fail-closed)\n");
            if require_pass { return false; }
        }
    }
    if require_pass && (!verdict_ok || !audit_perimeter_ok || !audit_coverage_ok || (policy_path.len > 0 && !policy_ok)) {
        write_stderr(str("evidence_bundle: --require-pass failed (verdict_ok=", verdict_ok,
                         " audit_perimeter_ok=", audit_perimeter_ok,
                         " audit_coverage_ok=", audit_coverage_ok,
                         " policy_ok=", policy_ok, ")\n")[..]);
        return false;
    }

    // Use explicit `--doc-digest <doc.blake3>` from `doc_serve` when provided, else hash source via `doc::digest_hex`.
    var doc_hex: u8[>..] = [];
    if doc_digest_path.len > 0 {
        let raw_d, ok_d = read_file(doc_digest_path);
        let td = trim(raw_d[..]);
        if !ok_d || !is_lower_hex(td, 64) {
            write_stderr("evidence_bundle: invalid --doc-digest (expected 64 lowercase hex chars)\n");
            return false;
        }
        doc_hex.append(td);
    } else {
        doc::digest_hex(src[..], doc_hex);
    }

    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    if (sign_key_path.len > 0) != (sign_pub_path.len > 0) {
        write_stderr("evidence_bundle: --sign-key and --sign-pub must be provided together\n");
        return false;
    }
    if sign_key_path.len > 0 {
        var rk, ok_k = read_file(sign_key_path);
        defer secure_zero(rk[..]);
        let rp, ok_p = read_file(sign_pub_path);
        if !ok_k || rk.len == 0 || !ok_p || rp.len == 0 {
            write_stderr("evidence_bundle: --sign-key requires readable --sign-key <priv.pem> and --sign-pub <pub.pem>\n");
            return false;
        }
        priv_pem.append(rk[..]);
        pub_pem.append(rp[..]);
    } else {
        if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv_pem, pub_pem) != 1 { return false; }
    }
    defer secure_zero(priv_pem[..]);

    var dr_hex: u8[>..] = [];
    var dr_d: u8[32] = [0; 32];
    if dr_receipt_path.len > 0 {
        let dr_raw, ok_dr = read_file(dr_receipt_path);
        if !ok_dr || dr_raw.len == 0 {
            write_stderr(str("evidence_bundle: cannot read non-empty --dr-receipt `", dr_receipt_path, "`\n")[..]);
            return false;
        }
        if !validate_dr_receipt_json(dr_raw[..], dr_pub_path, allow_unpinned) {
            write_stderr(str("evidence_bundle: invalid, unpinned, tampered, failed, or synthetic --dr-receipt `", dr_receipt_path, "` (pass --dr-pub <pub.pem>)\n")[..]);
            return false;
        }
        dr_d = blake3::hash(dr_raw[..]);
        hex_encode(dr_d[..], dr_hex);
    } else {
        dr_hex.append(ZERO_HEX64);
    }
    let eff_mmr: const u8[:] = if model_mmr_hex.len > 0 { model_mmr_hex } else { ZERO_HEX64 };
    if !is_lower_hex(eff_mmr, 64) {
        write_stderr("evidence_bundle: invalid --model-mmr (expected 64 lowercase hex chars)\n");
        return false;
    }

    var asm_hex: u8[>..] = [];
    var asm_d: u8[32] = [0; 32];
    if asm_verify {
        var asm_out: u8[>..] = [];
        var asm_err: u8[>..] = [];
        let arc = proc::run_args([gbin_s, "asm", "--verify-gates", "--format=json", target], asm_out, asm_err);
        if arc != 0 || asm_out.len == 0 || !parse_asm_gates_pass(asm_out[..]) {
            let detail: const u8[:] = if asm_err.len > 0 { asm_err[..] } else { asm_out[..] };
            write_stderr(str("evidence_bundle: --asm-verify failed (exit ", arc, "): ", detail, "\n")[..]);
            return false;
        }
        asm_d = blake3::hash(asm_out[..]);
        hex_encode(asm_d[..], asm_hex);
    } else {
        asm_hex.append(ZERO_HEX64);
    }

    var log = merkle_log::MerkleLog {};
    let d0 = blake3::hash(manifest_raw);
    var cur_lsn: u64 = 1;
    let _ = merkle_log::append_leaf_digest(log, d0, cur_lsn);
    if dr_receipt_path.len > 0 {
        cur_lsn += 1;
        let _ = merkle_log::append_leaf_digest(log, dr_d, cur_lsn);
    }
    if asm_verify {
        cur_lsn += 1;
        let _ = merkle_log::append_leaf_digest(log, asm_d, cur_lsn);
    }
    let ed, ok_ed = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(ed);
    if !ok_ed { return false; }
    let ckpt = merkle_log::make_checkpoint(log, ed, 1);

    var bundle: u8[>..] = [];
    var cas_key: u8[>..] = [];
    if !build_bundle(target, time_ns() / 1000000000,
                     audit_coverage_ok, audit_perimeter_ok, policy_ok, verdict_ok,
                     audit_raw, manifest_raw, spec_lock_hex[..], doc_hex[..], eff_policy,
                     ckpt, ed.pub[..], priv_pem[..], pub_pem[..], bundle, cas_key,
                     compiler_hex[..], artifact_hex[..], dr_hex[..], eff_mmr, asm_hex[..]) {
        return false;
    }
    var env_cas_key: u8[>..] = [];
    cas::key_hex("evidence_env1", bundle[..], env_cas_key);
    if out_path.len > 0 && !write_file(out_path, bundle[..]) { return false; }
    if pub_out_path.len > 0 && !write_file(pub_out_path, pub_pem[..]) { return false; }
    if store_cas {
        if !cas::put(env_cas_key[..], "evidence.json", bundle[..]) { return false; }
    }
    let audit_ok = audit_coverage_ok && audit_perimeter_ok;
    var rcpt_pay: u8[>..] = [];
    format(rcpt_pay, "{\"schema\":\"gfork.evidence.v2\",\"target\":");
    json::format_string(rcpt_pay, target);
    format(rcpt_pay, ",\"verdict_full\":", if verdict_ok { "true" } else { "false" },
           ",\"audit_ok\":", if audit_ok { "true" } else { "false" },
           ",\"audit_coverage_ok\":", if audit_coverage_ok { "true" } else { "false" },
           ",\"audit_perimeter_ok\":", if audit_perimeter_ok { "true" } else { "false" },
           ",\"cas_key\":\"", cas_key[..], "\",\"cas_obj\":\"", env_cas_key[..], "\"}");
    let _ = cas::put_receipt(cas_key[..], "evidence_bundle", verdict_ok && audit_ok, rcpt_pay[..], "", spec_lock_hex[..]);
    var got_cdi: u8[>..] = [];
    var vmh2: u8[>..] = [];
    hex_encode(d0[..], vmh2);
    derive_dice_cdi(compiler_hex[..], target, spec_lock_hex[..], vmh2[..], doc_hex[..],
                    eff_policy, artifact_hex[..], got_cdi, dr_hex[..], eff_mmr, asm_hex[..]);
    print("evidence_bundle: EMIT target=", target, " verdict_full=", verdict_ok,
          " spec_lock=", spec_lock_hex[..], " dice_cdi=", got_cdi[..],
          " cas_key=", cas_key[..], " cas_obj=", env_cas_key[..], " bytes=", bundle.len);
    return true;
}

fn selftest() -> bool {
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv_pem, pub_pem) != 1 { return false; }
    defer secure_zero(priv_pem[..]);

    var other_priv: u8[>..] = [];
    var other_pub: u8[>..] = [];
    if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, other_priv, other_pub) != 1 { return false; }
    defer secure_zero(other_priv[..]);

    let vm_sample: const u8[:] = "{\"verdict\":\"PASS\",\"hardened_spec_lock_blake3\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}";
    var log = merkle_log::MerkleLog {};
    let d0 = blake3::hash(vm_sample);
    let _ = merkle_log::append_leaf_digest(log, d0, 1);
    let ed, ok_ed = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(ed);
    if !ok_ed { return false; }
    let ckpt = merkle_log::make_checkpoint(log, ed, 1);

    let sl_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    var doc_hex: u8[>..] = [];
    doc::digest_hex("# Living Doc\n@ref(reduce_bid)", doc_hex);

    // Reject non-hex spec_lock_hex at build time!
    var dummy_b: u8[>..] = [];
    var dummy_k: u8[>..] = [];
    if build_bundle("examples/live_auction.goose", 1734372000, true, true, true, true,
                    "{}", "{}", "not-valid-hex", doc_hex[..], "p",
                    ckpt, ed.pub[..], priv_pem[..], pub_pem[..], dummy_b, dummy_k) {
        return false;
    }

    var bundle: u8[>..] = [];
    var cas_key: u8[>..] = [];
    if !build_bundle("examples/live_auction.goose", 1734372000, true, true, true, true,
                     "{\"trusted\":0,\"extern\":0}",
                     vm_sample,
                     sl_hex, doc_hex[..], "zero_trust.policy",
                     ckpt, ed.pub[..], priv_pem[..], pub_pem[..], bundle, cas_key) {
        return false;
    }
    if cas_key.len != 64 { return false; }

    var got = EvidenceClaims {
        schema: [], target: [], created_wall_sec: 0,
        audit_coverage_ok: false, audit_perimeter_ok: false,
        audit_policy_ok: false, verdict_full_ok: false,
        audit_json_blake3: [], verdict_manifest_blake3: [],
        spec_lock_blake3: [], doc_digest_blake3: [],
        compiler_blake3: [], artifact_blake3: [],
        dr_receipt_blake3: [], model_mmr_blake3: [], asm_verify_blake3: [], dice_cdi_blake3: [],
        cas_key_hex: [],
        policy_name: [], merkle_tree_size: 0,
        merkle_pub_hex: [], merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
    };
    if !verify_bundle(bundle[..], pub_pem[..], got) { return false; }
    // Verify `spec_lock_blake3` is preserved verbatim (NOT double-hashed!) and `dice_cdi_blake3` is valid 64-hex!
    if !got.audit_coverage_ok || !got.audit_perimeter_ok || !got.verdict_full_ok ||
       got.merkle_tree_size != 1 || got.spec_lock_blake3[..] != sl_hex ||
       got.doc_digest_blake3[..] != doc_hex[..] || got.cas_key_hex[..] != cas_key[..] ||
       !is_lower_hex(got.dice_cdi_blake3[..], 64) {
        return false;
    }
    var orig_cdi: u8[>..] = [];
    orig_cdi.append(got.dice_cdi_blake3[..]);

    // Wrong pinned pubkey MUST fail (and reset `got`)!
    if verify_bundle(bundle[..], other_pub[..], got) || got.audit_coverage_ok { return false; }

    // Malformed JSON and malformed base64 MUST fail!
    if verify_bundle("{bad", pub_pem[..], got) { return false; }
    if verify_bundle("{\"claims_json\":\"{}\",\"claims_blake3\":\"0\",\"sig_alg\":\"Ed25519\",\"sig_b64\":\"!!!\",\"pub_key_pem\":\"k\"}", "", got) {
        return false;
    }

    // Tamper test: flipping one byte in target MUST fail verification!
    var bad: u8[>..] = [];
    bad.append(bundle[..]);
    let pos = find(bad[..], "live_auction");
    if pos < 0 { return false; }
    bad[pos] = 'X';
    if verify_bundle(bad[..], pub_pem[..], got) { return false; }

    // Stage 41D: Verify `--dr-receipt` and `--model-mmr` EACH independently alter DICE* CDI and verify cleanly!
    let dr_hex_t  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mmr_hex_t = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    var cdi_base: u8[>..] = []; var cdi_dr_only: u8[>..] = []; var cdi_mmr_only: u8[>..] = []; var cdi_both: u8[>..] = [];
    derive_dice_cdi(ZERO_HEX64, "examples/live_auction.goose", sl_hex, sl_hex, doc_hex[..], "zero_trust.policy", ZERO_HEX64, cdi_base, ZERO_HEX64, ZERO_HEX64);
    derive_dice_cdi(ZERO_HEX64, "examples/live_auction.goose", sl_hex, sl_hex, doc_hex[..], "zero_trust.policy", ZERO_HEX64, cdi_dr_only, dr_hex_t, ZERO_HEX64);
    derive_dice_cdi(ZERO_HEX64, "examples/live_auction.goose", sl_hex, sl_hex, doc_hex[..], "zero_trust.policy", ZERO_HEX64, cdi_mmr_only, ZERO_HEX64, mmr_hex_t);
    derive_dice_cdi(ZERO_HEX64, "examples/live_auction.goose", sl_hex, sl_hex, doc_hex[..], "zero_trust.policy", ZERO_HEX64, cdi_both, dr_hex_t, mmr_hex_t);
    if cdi_dr_only[..] == cdi_base[..] || cdi_mmr_only[..] == cdi_base[..] ||
       cdi_both[..] == cdi_dr_only[..] || cdi_both[..] == cdi_mmr_only[..] {
        return false;
    }
    // Step 42-0 (G6): Verify `--asm-verify` independently alters DICE* CDI, survives bundle roundtrip,
    // rejects tampering, and preserves backward-compat verification of pre-42-0 `gfork.evidence.v2` bundles!
    let asm_hex_t = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    var cdi_asm_only: u8[>..] = [];
    var cdi_all: u8[>..] = [];
    derive_dice_cdi(ZERO_HEX64, "examples/live_auction.goose", sl_hex, sl_hex, doc_hex[..], "zero_trust.policy", ZERO_HEX64, cdi_asm_only, ZERO_HEX64, ZERO_HEX64, asm_hex_t);
    derive_dice_cdi(ZERO_HEX64, "examples/live_auction.goose", sl_hex, sl_hex, doc_hex[..], "zero_trust.policy", ZERO_HEX64, cdi_all, dr_hex_t, mmr_hex_t, asm_hex_t);
    if cdi_asm_only[..] == cdi_base[..] || cdi_asm_only[..] == cdi_dr_only[..] ||
       cdi_asm_only[..] == cdi_mmr_only[..] || cdi_all[..] == cdi_both[..] { return false; }
    if !parse_asm_gates_pass("{\"schema\":\"gfork.asm_gates.v1\",\"verdict\":\"PASS\",\"failed\":0,\"gates\":[]}") { return false; }
    if parse_asm_gates_pass("{\"schema\":\"gfork.asm_gates.v1\",\"verdict\":\"FAIL\",\"failed\":1,\"gates\":[]}") { return false; }
    // CP-025: Forged Ed25519 Merkle checkpoint signature MUST fail verification even under valid outer envelope!
    var bad_ckpt = ckpt;
    bad_ckpt.sig[0] = bad_ckpt.sig[0] ^ 1;
    var forged_b: u8[>..] = [];
    var forged_k: u8[>..] = [];
    if !build_bundle("examples/live_auction.goose", 1734372000, true, true, true, true,
                     "{\"trusted\":0,\"extern\":0}", vm_sample,
                     sl_hex, doc_hex[..], "zero_trust.policy",
                     bad_ckpt, ed.pub[..], priv_pem[..], pub_pem[..], forged_b, forged_k) {
        return false;
    }
    if verify_bundle(forged_b[..], pub_pem[..], got) { return false; }

    // CP-025 (M2a): parse_verdict_manifest must accept valid hardened_spec_lock_blake3 & reject missing/bad hex!
    var vp_ok = false;
    var vp_sl: u8[>..] = [];
    let vm_valid = str("{\"verdict\":\"PASS\",\"hardened_spec_lock_blake3\":\"", sl_hex, "\"}");
    if !parse_verdict_manifest(vm_valid[..], vp_ok, vp_sl) || !vp_ok || vp_sl[..] != sl_hex { return false; }
    if parse_verdict_manifest("{\"verdict\":\"PASS\"}", vp_ok, vp_sl) { return false; }
    if parse_verdict_manifest("{\"verdict\":\"PASS\",\"hardened_spec_lock_blake3\":\"ZZZZ\"}", vp_ok, vp_sl) { return false; }

    // CP-025 (M2b): Validly outer-signed bundle with tampered dice_cdi_blake3 MUST fail verify_bundle!
    var bad_env = EvidenceEnvelope { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    if !json::decode<EvidenceEnvelope>(bundle[..], bad_env) { return false; }
    let cdi_pos = find(bad_env.claims_json[..], "\"dice_cdi_blake3\":\"");
    if cdi_pos < 0 || cdi_pos + 20 >= bad_env.claims_json.len { return false; }
    bad_env.claims_json[cdi_pos + 19] = if bad_env.claims_json[cdi_pos + 19] == '0' { '1' } else { '0' };
    let bad_d = blake3::hash(bad_env.claims_json[..]);
    bad_env.claims_blake3.clear();
    hex_encode(bad_d[..], bad_env.claims_blake3);
    var bad_msg: u8[>..] = [];
    signing_input(bad_env.claims_blake3[..], bad_msg);
    var bad_sig: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem[..], bad_msg[..], bad_sig) { return false; }
    bad_env.sig_b64.clear();
    base64::encode(bad_env.sig_b64, bad_sig[..]);
    var bad_cdi_bundle: u8[>..] = [];
    json::encode<EvidenceEnvelope>(bad_cdi_bundle, bad_env);
    if verify_bundle(bad_cdi_bundle[..], pub_pem[..], got) { return false; }

    var log_dr = merkle_log::MerkleLog {};
    let _ = merkle_log::append_leaf_digest(log_dr, d0, 1);
    var dr32_t: u8[32] = [0; 32];
    var asm32_t: u8[32] = [0; 32];
    if !hex_to_bytes(dr_hex_t, dr32_t[..]) || !hex_to_bytes(asm_hex_t, asm32_t[..]) { return false; }
    let _ = merkle_log::append_leaf_digest(log_dr, dr32_t, 2);
    let _ = merkle_log::append_leaf_digest(log_dr, asm32_t, 3);
    let ckpt_dr = merkle_log::make_checkpoint(log_dr, ed, 1);
    var b_dr: u8[>..] = [];
    var k_dr: u8[>..] = [];
    if !build_bundle("examples/live_auction.goose", 1734372000, true, true, true, true,
                     "{\"trusted\":0,\"extern\":0}",
                     vm_sample,
                     sl_hex, doc_hex[..], "zero_trust.policy",
                     ckpt_dr, ed.pub[..], priv_pem[..], pub_pem[..], b_dr, k_dr,
                     ZERO_HEX64, ZERO_HEX64, dr_hex_t, mmr_hex_t, asm_hex_t) {
        return false;
    }
    var got_dr = EvidenceClaims {
        schema: [], target: [], created_wall_sec: 0,
        audit_coverage_ok: false, audit_perimeter_ok: false,
        audit_policy_ok: false, verdict_full_ok: false,
        audit_json_blake3: [], verdict_manifest_blake3: [],
        spec_lock_blake3: [], doc_digest_blake3: [],
        compiler_blake3: [], artifact_blake3: [],
        dr_receipt_blake3: [], model_mmr_blake3: [], asm_verify_blake3: [], dice_cdi_blake3: [],
        cas_key_hex: [],
        policy_name: [], merkle_tree_size: 0,
        merkle_pub_hex: [], merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
    };
    if !verify_bundle(b_dr[..], pub_pem[..], got_dr) { return false; }
    if got_dr.dr_receipt_blake3[..] != dr_hex_t || got_dr.model_mmr_blake3[..] != mmr_hex_t ||
       got_dr.asm_verify_blake3[..] != asm_hex_t || got_dr.dice_cdi_blake3[..] == orig_cdi[..] { return false; }
    // Tampering `dr_receipt_blake3` or `asm_verify_blake3` inside bundle MUST fail verification!
    var bad_dr: u8[>..] = [];
    bad_dr.append(b_dr[..]);
    let p_dr = find(bad_dr[..], dr_hex_t);
    if p_dr < 0 { return false; }
    bad_dr[p_dr] = 'f';
    if verify_bundle(bad_dr[..], pub_pem[..], got_dr) { return false; }
    var bad_asm: u8[>..] = [];
    bad_asm.append(b_dr[..]);
    let p_asm = find(bad_asm[..], asm_hex_t);
    if p_asm < 0 { return false; }
    bad_asm[p_asm] = 'f';
    if verify_bundle(bad_asm[..], pub_pem[..], got_dr) { return false; }
    // Backward-compat: signed pre-42-0 `gfork.evidence.v2` omitting `asm_verify_blake3` MUST verify cleanly!
    var leg_env = EvidenceEnvelope { claims_json: [], claims_blake3: [], sig_alg: [], sig_b64: [], pub_key_pem: [] };
    let ok_ld, _ = json::decode<EvidenceEnvelope>(bundle[..], leg_env, true, false);
    if !ok_ld { return false; }
    let af_pos = find(leg_env.claims_json[..], ",\"asm_verify_blake3\":\"");
    if af_pos < 0 { return false; }
    let af_end = find(leg_env.claims_json[af_pos + 22..], "\"");
    if af_end < 0 { return false; }
    var leg_claims: u8[>..] = [];
    leg_claims.append(leg_env.claims_json[0..af_pos]);
    leg_claims.append(leg_env.claims_json[af_pos + 22 + af_end + 1..]);
    let leg_d = blake3::hash(leg_claims[..]);
    var leg_hex: u8[>..] = [];
    hex_encode(leg_d[..], leg_hex);
    var leg_msg: u8[>..] = [];
    signing_input(leg_hex[..], leg_msg);
    var leg_sig: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem[..], leg_msg[..], leg_sig) { return false; }
    var leg_sig_b64: u8[>..] = [];
    base64::encode(leg_sig_b64, leg_sig[..]);
    var leg_ev = EvidenceEnvelope {
        claims_json: copy(leg_claims), claims_blake3: copy(leg_hex),
        sig_alg: [], sig_b64: copy(leg_sig_b64), pub_key_pem: [],
    };
    leg_ev.sig_alg.append("Ed25519");
    leg_ev.pub_key_pem.append(pub_pem[..]);
    var leg_bundle: u8[>..] = [];
    json::encode(leg_bundle, leg_ev);
    if !verify_bundle(leg_bundle[..], pub_pem[..], got_dr) { return false; }

    // `53B-SEC-DPOP-DSSE` (AUD-03): DSSE v1 PAE + SLSA v1.0 provenance export, verify & tamper checks!
    var pae_chk: u8[>..] = [];
    dsse_pae("application/vnd.in-toto+json", "abc", pae_chk);
    if pae_chk[..] != "DSSEv1 28 application/vnd.in-toto+json 3 abc" { return false; }
    var dsse_out: u8[>..] = [];
    if !export_dsse_slsa_v1(got_dr, priv_pem[..], "gfork-ci-key-1", dsse_out) { return false; }
    var stmt_out: u8[>..] = [];
    if !verify_dsse_slsa_v1(dsse_out[..], pub_pem[..], stmt_out) { return false; }
    if find(stmt_out[..], "\"https://slsa.dev/provenance/v1\"") < 0 ||
       find(stmt_out[..], got_dr.dice_cdi_blake3[..]) < 0 ||
       find(stmt_out[..], "\"startedOn\":\"2024-") < 0 { return false; }
    if verify_dsse_slsa_v1(dsse_out[..], other_pub[..], stmt_out) { return false; }
    var bad_dsse: u8[>..] = [];
    bad_dsse.append(dsse_out[..]);
    let dp = find(bad_dsse[..], "\"payload\":\"");
    if dp < 0 || dp + 13 >= bad_dsse.len { return false; }
    bad_dsse[dp + 12] = if bad_dsse[dp + 12] == 'A' { 'B' } else { 'A' };
    if verify_dsse_slsa_v1(bad_dsse[..], pub_pem[..], stmt_out) { return false; }
    // Multi-sig DSSE (1 non-Ed25519 sig + 1 valid Ed25519 sig) MUST verify cleanly!
    let sp0 = find(dsse_out[..], "\"signatures\":[");
    if sp0 < 0 { return false; }
    var msig: u8[>..] = [];
    msig.append(dsse_out[..sp0 + 14]);
    msig.append("{\"keyid\":\"other-alg\",\"sig\":\"AAAA\"},");
    msig.append(dsse_out[sp0 + 14..]);
    if !verify_dsse_slsa_v1(msig[..], pub_pem[..], stmt_out) { return false; }
    // Duplicate DSSE keys & tampered payloadType & empty subject entry `[{}]` MUST fail!
    var dup_dsse: u8[>..] = [];
    dup_dsse.append("{\"payloadType\":\"application/vnd.in-toto+json\",");
    dup_dsse.append(dsse_out[1..]);
    if verify_dsse_slsa_v1(dup_dsse[..], pub_pem[..], stmt_out) { return false; }
    let bad_subj_stmt = "{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{}],\"predicateType\":\"https://slsa.dev/provenance/v1\",\"predicate\":{}}";
    var bad_subj_pae: u8[>..] = [];
    dsse_pae(DSSE_INTOTO_PAYLOAD_TYPE, bad_subj_stmt, bad_subj_pae);
    var bad_subj_sig: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem[..], bad_subj_pae[..], bad_subj_sig) { return false; }
    var bs_pay_b64: u8[>..] = []; var bs_sig_b64: u8[>..] = [];
    base64::encode(bs_pay_b64, bad_subj_stmt); base64::encode(bs_sig_b64, bad_subj_sig[..]);
    let bad_subj_env = str("{\"payloadType\":\"application/vnd.in-toto+json\",\"payload\":\"", bs_pay_b64[..],
                           "\",\"signatures\":[{\"keyid\":\"k\",\"sig\":\"", bs_sig_b64[..], "\"}]}");
    if verify_dsse_slsa_v1(bad_subj_env[..], pub_pem[..], stmt_out) { return false; }
    return true;
}

fn main() {
    let av = args();
    var verify_path: const u8[:] = "";
    var pub_path: const u8[:] = "";
    var emit_target: const u8[:] = "";
    var out_path: const u8[:] = "";
    var pub_out_path: const u8[:] = "";
    var doc_digest_path: const u8[:] = "";
    var policy_path: const u8[:] = "";
    var bin_path: const u8[:] = "";
    var sign_key_path: const u8[:] = "";
    var sign_pub_path: const u8[:] = "";
    var dr_receipt_path: const u8[:] = "";
    var dr_pub_path: const u8[:] = "";
    var model_mmr_hex: const u8[:] = "";
    var goose_override: const u8[:] = "";
    var seal_cert_bin: const u8[:] = "";
    var verify_cert_bin: const u8[:] = "";
    var claims_rcpt_hex: const u8[:] = "";
    var cas_root_hex: const u8[:] = "";
    var asm_verify_hex: const u8[:] = "";
    var allow_ext_csv: const u8[:] = "";
    var allow_tr_csv: const u8[:] = "";
    var allow_ct_csv: const u8[:] = "";
    var allow_pr_csv: const u8[:] = "";
    var expect_sl_hex: const u8[:] = "";
    var export_dsse_path: const u8[:] = "";
    var verify_dsse_path: const u8[:] = "";
    var allow_unpinned = false;
    var allow_failed = false;
    var store_cas = false;
    var require_pass = false;
    var asm_verify = false;
    var do_selftest = false;
    var as_json = false;
    var i: i64 = 1;
    while i < av.len {
        let cf = cli::parse_common_flag(av[i]);
        if cf == cli::CommonFlag.Help {
            print("Usage: evidence_bundle [--self-test | --emit <file> --out <json> [--asm-verify] [--goose <bin>] | --verify <bundle.json> (--pub <pub.pem> | --allow-unpinned)] [--format=text|json|agent]\n");
            return;
        } else if cf == cli::CommonFlag.SelfTest {
            do_selftest = true;
        } else if cf == cli::CommonFlag.FormatJson || cf == cli::CommonFlag.FormatAgent {
            as_json = true;
        } else if cf == cli::CommonFlag.FormatText {
            as_json = false;
        } else if av[i] == "--asm-verify" {
            asm_verify = true;
        } else if av[i] == "--allow-unpinned" {
            allow_unpinned = true;
        } else if av[i] == "--allow-failed" {
            allow_failed = true;
        } else if av[i] == "--cas-store" {
            store_cas = true;
        } else if av[i] == "--require-pass" {
            require_pass = true;
        } else if av[i] == "--verify" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --verify requires <bundle.json>\n");
                exit(2);
            }
            verify_path = av[i + 1];
            i += 1;
        } else if av[i] == "--pub" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --pub requires <pub.pem>\n");
                exit(2);
            }
            pub_path = av[i + 1];
            i += 1;
        } else if av[i] == "--emit" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --emit requires <target.goose>\n");
                exit(2);
            }
            emit_target = av[i + 1];
            i += 1;
        } else if av[i] == "--out" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --out requires <bundle.json>\n");
                exit(2);
            }
            out_path = av[i + 1];
            i += 1;
        } else if av[i] == "--pub-out" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --pub-out requires <pub.pem>\n");
                exit(2);
            }
            pub_out_path = av[i + 1];
            i += 1;
        } else if av[i] == "--doc-digest" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --doc-digest requires <doc.blake3>\n");
                exit(2);
            }
            doc_digest_path = av[i + 1];
            i += 1;
        } else if av[i] == "--policy" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --policy requires <file.policy>\n");
                exit(2);
            }
            policy_path = av[i + 1];
            i += 1;
        } else if av[i] == "--bin" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --bin requires <artifact>\n");
                exit(2);
            }
            bin_path = av[i + 1];
            i += 1;
        } else if av[i] == "--sign-key" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --sign-key requires <priv.pem>\n");
                exit(2);
            }
            sign_key_path = av[i + 1];
            i += 1;
        } else if av[i] == "--sign-pub" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --sign-pub requires <pub.pem>\n");
                exit(2);
            }
            sign_pub_path = av[i + 1];
            i += 1;
        } else if av[i] == "--dr-receipt" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --dr-receipt requires <dr_receipt.json>\n");
                exit(2);
            }
            dr_receipt_path = av[i + 1];
            i += 1;
        } else if av[i] == "--dr-pub" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --dr-pub requires <pub.pem>\n");
                exit(2);
            }
            dr_pub_path = av[i + 1];
            i += 1;
        } else if av[i] == "--model-mmr" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --model-mmr requires <64-hex-root>\n");
                exit(2);
            }
            model_mmr_hex = av[i + 1];
            i += 1;
        } else if av[i] == "--goose" {
            if i + 1 >= av.len || av[i + 1].len == 0 {
                write_stderr("evidence_bundle: --goose requires <path>\n");
                exit(2);
            }
            goose_override = av[i + 1];
            i += 1;
        } else if av[i] == "--seal-cert" && i + 1 < av.len {
            seal_cert_bin = av[i + 1]; i += 1;
        } else if av[i] == "--verify-cert" && i + 1 < av.len {
            verify_cert_bin = av[i + 1]; i += 1;
        } else if av[i] == "--claims-receipt" && i + 1 < av.len {
            claims_rcpt_hex = av[i + 1]; i += 1;
        } else if av[i] == "--cas-root" && i + 1 < av.len {
            cas_root_hex = av[i + 1]; i += 1;
        } else if av[i] == "--asm-verify-hex" && i + 1 < av.len {
            asm_verify_hex = av[i + 1]; i += 1;
        } else if av[i] == "--allow-extern" && i + 1 < av.len {
            allow_ext_csv = av[i + 1]; i += 1;
        } else if av[i] == "--allow-trusted" && i + 1 < av.len {
            allow_tr_csv = av[i + 1]; i += 1;
        } else if av[i] == "--allow-comptime" && i + 1 < av.len {
            allow_ct_csv = av[i + 1]; i += 1;
        } else if av[i] == "--allow-partial" && i + 1 < av.len {
            allow_pr_csv = av[i + 1]; i += 1;
        } else if av[i] == "--expect-spec-lock" && i + 1 < av.len {
            expect_sl_hex = av[i + 1]; i += 1;
        } else if av[i] == "--export-dsse" && i + 1 < av.len {
            export_dsse_path = av[i + 1]; i += 1;
        } else if av[i] == "--verify-dsse" && i + 1 < av.len {
            verify_dsse_path = av[i + 1]; i += 1;
        } else {
            write_stderr(str("evidence_bundle: unknown option `", av[i], "`\n")[..]);
            exit(2);
        }
        i += 1;
    }
    if seal_cert_bin.len > 0 {
        if sign_key_path.len == 0 || sign_pub_path.len == 0 {
            write_stderr("evidence_bundle: --seal-cert requires --sign-key <priv.pem> and --sign-pub <pub.pem>\n");
            exit(2);
        }
        let priv, ok1 = read_file(sign_key_path);
        let pub, ok2 = read_file(sign_pub_path);
        if !ok1 || !ok2 { write_stderr("evidence_bundle: cannot read signing key/pub PEM\n"); exit(1); }
        var cerr: u8[>..] = [];
        if !cert_admit::seal_binary_cert(seal_cert_bin, priv[..], pub[..], claims_rcpt_hex,
                                         cas_root_hex, asm_verify_hex, model_mmr_hex, cerr) {
            write_stderr(str("evidence_bundle --seal-cert: FAIL (", cerr[..], ")\n")[..]);
            exit(1);
        }
        print("evidence_bundle --seal-cert: PASS bin=", seal_cert_bin);
        return;
    }
    if verify_cert_bin.len > 0 {
        if pub_path.len == 0 {
            write_stderr("evidence_bundle: --verify-cert requires --pub <pub.pem>\n");
            exit(2);
        }
        let bin_b, ok_b = read_file(verify_cert_bin);
        let pub_b, ok_p = read_file(pub_path);
        if !ok_b || !ok_p { write_stderr("evidence_bundle: cannot read binary or pub key PEM\n"); exit(1); }
        var pol = cert_admit::CertAdmitPolicy { .. };
        pol.trusted_pub_pem.append(pub_b[..]);
        pol.allowed_extern_csv.append(allow_ext_csv);
        pol.allowed_trusted_csv.append(allow_tr_csv);
        pol.allowed_comptime_csv.append(allow_ct_csv);
        pol.allowed_partial_csv.append(allow_pr_csv);
        pol.expected_spec_lock.append(expect_sl_hex);
        pol.expected_cas_root.append(cas_root_hex);
        pol.expected_model_mmr.append(model_mmr_hex);
        var ci = cert_admit::CertInfo { .. };
        var cerr: u8[>..] = [];
        if !cert_admit::verify_binary_cert(bin_b[..], pol, ci, cerr) {
            write_stderr(str("evidence_bundle --verify-cert: FAIL (", cerr[..], ")\n")[..]);
            exit(1);
        }
        print("evidence_bundle --verify-cert: PASS text=", ci.text_blake3[..],
              " spec_lock=", ci.hardened_spec_lock[..], " dice_cdi=", ci.dice_cdi_blake3[..]);
        return;
    }
    if emit_target.len > 0 {
        if !emit_for_target(emit_target, out_path, pub_out_path, doc_digest_path,
                            policy_path, bin_path, sign_key_path, sign_pub_path,
                            store_cas, require_pass, dr_receipt_path, model_mmr_hex, asm_verify,
                            goose_override, dr_pub_path, allow_unpinned) {
            exit(1);
        }
        return;
    }
    if verify_dsse_path.len > 0 {
        if pub_path.len == 0 {
            write_stderr("evidence_bundle: --verify-dsse requires --pub <pub.pem>\n");
            exit(2);
        }
        let d_raw, ok_d = read_file(verify_dsse_path);
        let p_raw, ok_p = read_file(pub_path);
        if !ok_d || !ok_p { write_stderr("evidence_bundle: cannot read DSSE or pub key file\n"); exit(1); }
        var stmt: u8[>..] = [];
        if !verify_dsse_slsa_v1(d_raw[..], p_raw[..], stmt) {
            write_stderr("evidence_bundle --verify-dsse: FAIL\n");
            exit(1);
        }
        print("evidence_bundle --verify-dsse: PASS bytes=", stmt.len);
        return;
    }
    if verify_path.len > 0 {
        if pub_path.len == 0 && !allow_unpinned {
            write_stderr("evidence_bundle: --verify requires --pub <pub.pem> (or explicit --allow-unpinned)\n");
            exit(2);
        }
        let raw, ok = read_file(verify_path);
        if !ok { write_stderr("evidence_bundle: cannot read bundle file\n"); exit(1); }
        var expected_pub: u8[>..] = [];
        if pub_path.len > 0 {
            let pk, ok_p = read_file(pub_path);
            if !ok_p || pk.len == 0 { write_stderr("evidence_bundle: cannot read pub key PEM\n"); exit(1); }
            expected_pub.append(pk[..]);
        }
        var c = EvidenceClaims {
            schema: [], target: [], created_wall_sec: 0,
            audit_coverage_ok: false, audit_perimeter_ok: false,
            audit_policy_ok: false, verdict_full_ok: false,
            audit_json_blake3: [], verdict_manifest_blake3: [],
            spec_lock_blake3: [], doc_digest_blake3: [],
            compiler_blake3: [], artifact_blake3: [],
            dr_receipt_blake3: [], model_mmr_blake3: [], asm_verify_blake3: [], dice_cdi_blake3: [],
            cas_key_hex: [],
            policy_name: [], merkle_tree_size: 0,
            merkle_pub_hex: [], merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
        };
        if !verify_bundle(raw[..], expected_pub[..], c) {
            write_stderr("evidence_bundle: FAIL (invalid digest, cas_key, pubkey pin, or Ed25519 signature)\n");
            exit(1);
        }
        if !allow_failed && (!c.verdict_full_ok || !c.audit_coverage_ok || !c.audit_perimeter_ok ||
                             (c.policy_name[..] != "none" && !c.audit_policy_ok)) {
            write_stderr("evidence_bundle: FAIL (bundle signature valid, but compliance verdict is FAIL; pass --allow-failed to inspect)\n");
            exit(1);
        }
        if export_dsse_path.len > 0 {
            if sign_key_path.len == 0 {
                write_stderr("evidence_bundle: --export-dsse requires --sign-key <priv.pem>\n");
                exit(2);
            }
            var priv_b: u8[>..] = [];
            defer secure_zero(priv_b[..]);
            if !read_file(sign_key_path, priv_b) { write_stderr("evidence_bundle: cannot read --sign-key PEM\n"); exit(1); }
            var dsse_j: u8[>..] = [];
            if !export_dsse_slsa_v1(c, priv_b[..], c.cas_key_hex[..], dsse_j) ||
               !write_file_atomic(export_dsse_path, dsse_j[..]) {
                write_stderr("evidence_bundle: --export-dsse failed\n");
                exit(1);
            }
        }
        print("evidence_bundle: PASS target=", c.target[..], " tree_size=", c.merkle_tree_size,
              " verdict_full=", c.verdict_full_ok, " spec_lock=", c.spec_lock_blake3[..],
              " dice_cdi=", c.dice_cdi_blake3[..], " cas_key=", c.cas_key_hex[..]);
        return;
    }
    if !do_selftest && av.len > 1 {
        write_stderr("usage: evidence_bundle [--selftest | --emit <file> --out <json> [--asm-verify] [--goose <bin>] | --verify <bundle.json> (--pub <pub.pem> | --allow-unpinned)]\n");
        exit(2);
    }
    assert(selftest());
    var cerr_st: u8[>..] = [];
    if !cert_admit::self_test_cert_admit(cerr_st) {
        write_stderr(str("evidence_bundle --self-test: FAIL (", cerr_st[..], ")\n")[..]);
        exit(1);
    }
    if as_json {
        print("{\"schema\":\"gfork.evidence.v2\",\"self_test\":true,\"ok\":true}");
    } else {
        print("evidence_bundle: --self-test PASS (bundle + 5/5 planted-fault .note.gfork.cert rejections)");
    }
}
