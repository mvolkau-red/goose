// Stage 37C: Ed25519-Signed BLAKE3 Compliance Evidence Bundle Tool (`tools/evidence_bundle.goose`).
// Packages static audit artifacts (`checks::audit_coverage`, `--audit --format=json` summary,
// `--audit-policy` verdict, and RFC 6962 `merkle_log::SignedCheckpoint`) into one canonical
// BLAKE3-hashed, domain-separated Ed25519-signed JSON bundle (`schema: "gfork.evidence.v1"`).
//
// Usage:
//   goose run tools/evidence_bundle.goose -- --selftest
//   goose run tools/evidence_bundle.goose -- --verify <bundle.json> --pub <pub.pem>
//   goose run tools/evidence_bundle.goose -- --verify <bundle.json> --allow-unpinned
import std, os, json, base64, blake3, tls_crypto, merkle_log;

const EVIDENCE_SCHEMA: const u8[:] = "gfork.evidence.v1";

// All fields required (no defaults -> strict `json::decode` rejects any omitted field!).
root struct EvidenceClaims {
    schema:              u8[>..],
    target:              u8[>..],
    created_wall_sec:    i64,
    audit_coverage_ok:   bool,
    audit_perimeter_ok:  bool,
    audit_policy_ok:     bool,
    audit_json_blake3:   u8[>..],
    policy_name:         u8[>..],
    merkle_tree_size:    i64,
    merkle_root_hex:     u8[>..],
    merkle_chain_hex:    u8[>..],
    merkle_sig_hex:      u8[>..],
}

root struct EvidenceEnvelope {
    claims_json:   u8[>..],
    claims_blake3: u8[>..],
    sig_alg:       u8[>..],
    sig_b64:       u8[>..],
    pub_key_pem:   u8[>..],
}

fn hex_encode(src: const u8[:], out: u8[>..]&) {
    let hex = "0123456789abcdef";
    out.clear();
    for b in src {
        out.push(hex[((b >> 4) & 15) as i64]);
        out.push(hex[(b & 15) as i64]);
    }
}

fn reset_claims(c: EvidenceClaims&) {
    c.schema.clear(); c.target.clear(); c.created_wall_sec = 0;
    c.audit_coverage_ok = false; c.audit_perimeter_ok = false; c.audit_policy_ok = false;
    c.audit_json_blake3.clear(); c.policy_name.clear(); c.merkle_tree_size = 0;
    c.merkle_root_hex.clear(); c.merkle_chain_hex.clear(); c.merkle_sig_hex.clear();
}

// Domain-separated Ed25519 signing input preventing cross-protocol signature confusion.
fn signing_input(digest_hex: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, EVIDENCE_SCHEMA, "\n", digest_hex);
}

// Builds and Ed25519-signs a compliance evidence bundle JSON document.
fn build_bundle(target: const u8[:], created_wall_sec: i64,
                audit_coverage_ok: bool, audit_perimeter_ok: bool, audit_policy_ok: bool,
                audit_json: const u8[:], policy_name: const u8[:],
                ckpt: const merkle_log::SignedCheckpoint&,
                priv_pem: const u8[:], pub_pem: const u8[:],
                out_json: u8[>..]&) -> bool {
    out_json.clear();
    if target.len == 0 || priv_pem.len == 0 || pub_pem.len == 0 { return false; }

    var audit_hex: u8[>..] = [];
    let ad = blake3::hash(audit_json);
    hex_encode(ad[..], audit_hex);

    var root_hex: u8[>..] = [];
    hex_encode(ckpt.mmr_root[..], root_hex);

    var chain_hex: u8[>..] = [];
    hex_encode(ckpt.chain_head[..], chain_hex);

    var msig_hex: u8[>..] = [];
    hex_encode(ckpt.sig[..], msig_hex);

    var claims = EvidenceClaims {
        schema: [], target: [], created_wall_sec: created_wall_sec,
        audit_coverage_ok: audit_coverage_ok, audit_perimeter_ok: audit_perimeter_ok,
        audit_policy_ok: audit_policy_ok, audit_json_blake3: [], policy_name: [],
        merkle_tree_size: ckpt.tree_size, merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
    };
    claims.schema.append(EVIDENCE_SCHEMA);
    claims.target.append(target);
    claims.audit_json_blake3.append(audit_hex[..]);
    claims.policy_name.append(policy_name);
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

// Strictly decodes an evidence bundle, checks schema + required fields + BLAKE3 digest +
// domain-separated Ed25519 signature, and pins `expected_pub_pem` when non-empty.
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
       claims_out.audit_json_blake3.len != 64 || claims_out.merkle_root_hex.len != 64 {
        reset_claims(claims_out);
        return false;
    }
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

    var log = merkle_log::MerkleLog {};
    let d0 = blake3::hash("audit:bundle:init");
    let _ = merkle_log::append_leaf_digest(log, d0, 1);
    let ed, ok_ed = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(ed);
    if !ok_ed { return false; }
    let ckpt = merkle_log::make_checkpoint(log, ed, 1);

    var bundle: u8[>..] = [];
    if !build_bundle("examples/live_auction.goose", 1734372000, true, true, true,
                     "{\"trusted\":0,\"extern\":0}", "zero_trust.policy",
                     ckpt, priv_pem[..], pub_pem[..], bundle) {
        return false;
    }
    var got = EvidenceClaims {
        schema: [], target: [], created_wall_sec: 0,
        audit_coverage_ok: false, audit_perimeter_ok: false, audit_policy_ok: false,
        audit_json_blake3: [], policy_name: [], merkle_tree_size: 0,
        merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
    };
    if !verify_bundle(bundle[..], pub_pem[..], got) { return false; }
    if !got.audit_coverage_ok || !got.audit_perimeter_ok || got.merkle_tree_size != 1 { return false; }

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
    return true;
}

fn main() {
    let av = args();
    var verify_path: const u8[:] = "";
    var pub_path: const u8[:] = "";
    var allow_unpinned = false;
    var do_selftest = false;
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--selftest" {
            do_selftest = true;
        } else if av[i] == "--allow-unpinned" {
            allow_unpinned = true;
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
        } else {
            write_stderr(str("evidence_bundle: unknown option `", av[i], "`\n")[..]);
            exit(2);
        }
        i += 1;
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
            audit_coverage_ok: false, audit_perimeter_ok: false, audit_policy_ok: false,
            audit_json_blake3: [], policy_name: [], merkle_tree_size: 0,
            merkle_root_hex: [], merkle_chain_hex: [], merkle_sig_hex: [],
        };
        if !verify_bundle(raw[..], expected_pub[..], c) {
            write_stderr("evidence_bundle: FAIL (invalid digest, pubkey pin, or Ed25519 signature)\n");
            exit(1);
        }
        print("evidence_bundle: PASS target=", c.target[..], " tree_size=", c.merkle_tree_size,
              " audit_coverage=", c.audit_coverage_ok);
        return;
    }
    if !do_selftest && av.len > 1 {
        write_stderr("usage: evidence_bundle [--selftest | --verify <bundle.json> (--pub <pub.pem> | --allow-unpinned)]\n");
        exit(2);
    }
    assert(selftest());
    print("evidence_bundle: selftest PASS");
}
