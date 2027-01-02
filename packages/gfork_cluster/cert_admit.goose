// Stage 48A: Proof-Carrying Executable Certificate (`.note.gfork.cert` / `.gfcert` / `__GFORK,__cert`)
// Binary section parser, in-place Ed25519+DICE* sealer, and fail-closed cluster admission verifier.
// Zero runtime overhead on compiled binaries (`.text` untouched, non-executable note section).
namespace cert_admit;

import std, os, binary, blake3, base64, json, tls_crypto, crypto;

const CERT_MAGIC: const u8[:] = "GFORKCERTv1\0";
const CERT_SLOT_BYTES: i64 = 8192;
const CERT_HDR_BYTES: i64 = 16; // 12B magic + 4B LE payload_len
const CERT_ZERO_HEX64: const u8[:] = "0000000000000000000000000000000000000000000000000000000000000000";

struct BinSections {
    valid:       bool = false,
    is_elf:      bool = false,
    is_macho:    bool = false,
    text_off:    i64  = 0,
    text_sz:     i64  = 0,
    cert_off:    i64  = 0,
    cert_sz:     i64  = 0,
    codesig_off: i64  = 0,
    codesig_sz:  i64  = 0,
    magic_off:   i64  = 0, // absolute file offset of "GFORKCERTv1\0" inside cert section
    pay_off:     i64  = 0, // absolute file offset of JSON payload (`magic_off + 16`)
    pay_len:     i64  = 0,
    pay_cap:     i64  = 0,
}

root struct CertInfo {
    schema:                  u8[>..],
    verdict:                 u8[>..],
    mode:                    u8[>..],
    text_blake3:             u8[>..],
    actual_text_blake3:      u8[>..],
    spec_lock_blake3:        u8[>..],
    hardened_spec_lock:      u8[>..],
    claims_receipt_blake3:   u8[>..],
    cas_merkle_root:         u8[>..],
    asm_verify_blake3:       u8[>..],
    model_mmr_blake3:        u8[>..],
    dice_cdi_blake3:         u8[>..],
    sig_alg:                 u8[>..],
    sig_b64:                 u8[>..],
    pub_key_pem:             u8[>..],
    assumed_extern_csv:      u8[>..],
    trusted_fns_csv:         u8[>..],
    comptime_tcb_csv:        u8[>..],
    partial_recursive_csv:   u8[>..],
    contracts_proved:        i64 = 0,
    contracts_total:         i64 = 0,
    laws_proved:             i64 = 0,
    bce_elided:              i64 = 0,
    surviving_traps:         i64 = 0,
    gpu_kernels_proved:      i64 = 0,
    gpu_kernels_total:       i64 = 0,
    fp_contract:             u8[>..],
    hw_leaves_receipt:       u8[>..],
}

root struct CertAdmitPolicy {
    trusted_pub_pem:         u8[>..], // pinned cluster Ed25519 public key PEM (required unless allow_unsigned)
    expected_spec_lock:      u8[>..], // optional 64-hex pinned hardened_spec_lock_blake3
    expected_cas_root:       u8[>..], // optional 64-hex pinned Tier-2 CAS receipt Merkle root
    expected_model_mmr:      u8[>..], // optional 64-hex pinned model MMR digest for ModelSlotRing hot-swap
    expected_hw_leaves_rcpt: u8[>..], // CP-185: optional 64-hex pinned CP-035 verify_hw_leaves receipt digest
    allowed_extern_csv:      u8[>..], // comma-separated allowlist of assumed_extern_fns
    allowed_trusted_csv:     u8[>..], // comma-separated allowlist of trusted_fns
    allowed_comptime_csv:    u8[>..], // comma-separated allowlist of comptime_tcb_fns
    allowed_partial_csv:     u8[>..], // comma-separated allowlist of partial_recursive_fns
    require_signature:       bool = true,
    require_claims_rcpt:     bool = false,
    require_cas_root:        bool = false,
    require_asm_verify:      bool = false,
    require_fp_contract_off: bool = false,
    require_hw_leaves_rcpt:  bool = false,
}

fn cert_hex_encode(src: const u8[:], out: u8[>..]&) {
    out.clear();
    binary::append_hex(out, src);
}

pure fn cert_is_hex64(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for b in s {
        if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) { return false; }
    }
    return true;
}

pure fn cstr_slice(buf: const u8[:], off: i64, max_len: i64) -> const u8[:] {
    if off < 0 || off >= buf.len { return ""; }
    let lim = min(buf.len - off, max_len);
    var n: i64 = 0;
    while n < lim && buf[off + n] != 0 { n += 1; }
    return buf[off..off + n];
}

pure fn cert_in_bounds(off: i64, sz: i64, total: i64) -> bool {
    return off >= 0 && sz >= 0 && off <= total && sz <= total - off;
}

// Parses ELF64, PE32+, or Mach-O 64 binary headers to locate `.text` and `.note.gfork.cert`/`.gfcert`/`__cert`.
fn extract_binary_sections(bin: const u8[:]) -> BinSections, bool {
    var sec = BinSections {};
    if bin.len < 64 { return sec, false; }
    var got_text = false;
    var got_cert = false;

    if bin[0] == 0x7F && bin[1] == 'E' && bin[2] == 'L' && bin[3] == 'F' && bin[4] == 2 && bin[5] == 1 {
        sec.is_elf = true;
        let shoff = binary::u64le(bin, 40) as! i64;
        let shent = binary::u16le(bin, 58) as i64;
        let shnum = binary::u16le(bin, 60) as i64;
        let shstr = binary::u16le(bin, 62) as i64;
        if shent < 64 || shnum <= 0 || shnum > 65535 || shstr < 0 || shstr >= shnum { return sec, false; }
        if !cert_in_bounds(shoff, shnum * shent, bin.len) { return sec, false; }
        let str_h = shoff + shstr * shent;
        let str_off = binary::u64le(bin, str_h + 24) as! i64;
        let str_sz = binary::u64le(bin, str_h + 32) as! i64;
        if !cert_in_bounds(str_off, str_sz, bin.len) { return sec, false; }
        for i in 0..shnum {
            let h = shoff + i * shent;
            if binary::u32le(bin, h + 4) == 8 { continue; } // reject SHT_NOBITS (0 file bytes)
            let noff = binary::u32le(bin, h) as i64;
            if noff < 0 || noff >= str_sz { continue; }
            let nm = cstr_slice(bin, str_off + noff, str_sz - noff);
            let soff = binary::u64le(bin, h + 24) as! i64;
            let ssz = binary::u64le(bin, h + 32) as! i64;
            if !cert_in_bounds(soff, ssz, bin.len) { continue; }
            if nm == ".text" {
                if got_text { return sec, false; }
                sec.text_off = soff; sec.text_sz = ssz; got_text = true;
            } else if nm == ".note.gfork.cert" {
                if got_cert { return sec, false; }
                sec.cert_off = soff; sec.cert_sz = ssz; got_cert = true;
            }
        }
    } else if bin[0] == 'M' && bin[1] == 'Z' {
        let pe = binary::u32le(bin, 60) as i64;
        if !cert_in_bounds(pe, 24, bin.len) { return sec, false; }
        if bin[pe] != 'P' || bin[pe + 1] != 'E' || bin[pe + 2] != 0 || bin[pe + 3] != 0 { return sec, false; }
        let nsec = binary::u16le(bin, pe + 6) as i64;
        let optsz = binary::u16le(bin, pe + 20) as i64;
        if !cert_in_bounds(pe + 24, optsz, bin.len) { return sec, false; }
        let sec0 = pe + 24 + optsz;
        if nsec <= 0 || nsec > 4096 || !cert_in_bounds(sec0, nsec * 40, bin.len) { return sec, false; }
        for i in 0..nsec {
            let h = sec0 + i * 40;
            let nm = cstr_slice(bin, h, 8);
            let rsz = binary::u32le(bin, h + 16) as i64;
            let roff = binary::u32le(bin, h + 20) as i64;
            if !cert_in_bounds(roff, rsz, bin.len) { continue; }
            if nm == ".text" {
                if got_text { return sec, false; }
                sec.text_off = roff; sec.text_sz = rsz; got_text = true;
            } else if nm == ".gfcert" {
                if got_cert { return sec, false; }
                sec.cert_off = roff; sec.cert_sz = rsz; got_cert = true;
            }
        }
    } else if binary::u32le(bin, 0) == 0xFEEDFACF {
        sec.is_macho = true;
        let ncmds = binary::u32le(bin, 16) as i64;
        var pos: i64 = 32;
        for _ in 0..ncmds {
            if !cert_in_bounds(pos, 8, bin.len) { return sec, false; }
            let cmd = binary::u32le(bin, pos);
            let csz = binary::u32le(bin, pos + 4) as i64;
            if csz < 8 || !cert_in_bounds(pos, csz, bin.len) { return sec, false; }
            if cmd == 0x19 && csz >= 72 {
                let nsect = binary::u32le(bin, pos + 64) as i64;
                var spos = pos + 72;
                for _ in 0..nsect {
                    if !cert_in_bounds(spos, 80, pos + csz) { return sec, false; }
                    let sn = cstr_slice(bin, spos, 16);
                    let gn = cstr_slice(bin, spos + 16, 16);
                    let ssz = binary::u64le(bin, spos + 40) as! i64;
                    let soff = binary::u32le(bin, spos + 48) as i64;
                    if cert_in_bounds(soff, ssz, bin.len) {
                        if gn == "__TEXT" && sn == "__text" {
                            if got_text { return sec, false; }
                            sec.text_off = soff; sec.text_sz = ssz; got_text = true;
                        } else if gn == "__GFORK" && sn == "__cert" {
                            if got_cert { return sec, false; }
                            sec.cert_off = soff; sec.cert_sz = ssz; got_cert = true;
                        }
                    }
                    spos += 80;
                }
            } else if cmd == 0x1D {
                if csz < 16 { return sec, false; }
                let doff = binary::u32le(bin, pos + 8) as i64;
                let dsz = binary::u32le(bin, pos + 12) as i64;
                if doff <= 0 || dsz < 12 || !cert_in_bounds(doff, dsz, bin.len) { return sec, false; }
                if sec.codesig_sz != 0 { return sec, false; }
                sec.codesig_off = doff;
                sec.codesig_sz = dsz;
            }
            pos += csz;
        }
    } else {
        return sec, false;
    }

    if !got_text || !got_cert || sec.text_sz <= 0 || sec.cert_sz < CERT_HDR_BYTES + 2 {
        return sec, false;
    }
    // Fail-closed if `.text`, cert section, or Mach-O LC_CODE_SIGNATURE overlap in file offsets!
    let text_end = sec.text_off + sec.text_sz;
    let cert_end = sec.cert_off + sec.cert_sz;
    if !(cert_end <= sec.text_off || text_end <= sec.cert_off) {
        return sec, false;
    }
    if sec.codesig_sz > 0 {
        let cs_end = sec.codesig_off + sec.codesig_sz;
        if !(cert_end <= sec.codesig_off || cs_end <= sec.cert_off) ||
           !(text_end <= sec.codesig_off || cs_end <= sec.text_off) {
            return sec, false;
        }
    }
    let cert_slice = bin[sec.cert_off..cert_end];
    let mrel = find_bytes(cert_slice, CERT_MAGIC);
    if mrel < 0 || mrel + CERT_HDR_BYTES > cert_slice.len { return sec, false; }
    let plen = binary::u32le(cert_slice, mrel + 12) as i64;
    let cap = cert_slice.len - (mrel + CERT_HDR_BYTES);
    if plen <= 0 || plen > cap { return sec, false; }
    sec.magic_off = sec.cert_off + mrel;
    sec.pay_off = sec.magic_off + CERT_HDR_BYTES;
    sec.pay_len = plen;
    sec.pay_cap = cap;
    sec.valid = true;
    return sec, true;
}

fn cert_reset_info(ci: CertInfo&) {
    ci.schema.clear(); ci.verdict.clear(); ci.mode.clear();
    ci.text_blake3.clear(); ci.actual_text_blake3.clear();
    ci.spec_lock_blake3.clear(); ci.hardened_spec_lock.clear();
    ci.claims_receipt_blake3.clear(); ci.cas_merkle_root.clear();
    ci.asm_verify_blake3.clear(); ci.model_mmr_blake3.clear();
    ci.dice_cdi_blake3.clear(); ci.sig_alg.clear(); ci.sig_b64.clear(); ci.pub_key_pem.clear();
    ci.assumed_extern_csv.clear(); ci.trusted_fns_csv.clear();
    ci.comptime_tcb_csv.clear(); ci.partial_recursive_csv.clear();
    ci.contracts_proved = 0; ci.contracts_total = 0;
    ci.laws_proved = 0; ci.bce_elided = 0; ci.surviving_traps = 0;
    ci.gpu_kernels_proved = 0; ci.gpu_kernels_total = 0;
    ci.fp_contract.clear(); ci.hw_leaves_receipt.clear();
}

fn read_json_str_into(r: json::Reader&, out: u8[>..]&, scratch: u8[>..]&) {
    scratch.clear();
    out.clear();
    out.append(json::read_string(r, scratch));
}

fn read_json_str_csv(r: json::Reader&, out: u8[>..]&, scratch: u8[>..]&) -> bool {
    out.clear();
    var first = true;
    var ok = true;
    json::each_element(r) {
        scratch.clear();
        let s = json::read_string(r, scratch);
        for b in s {
            if b == ',' || b == '\n' || b == '\r' || b == 0 { ok = false; }
        }
        if !first { out.push(','); }
        out.append(s);
        first = false;
    };
    return ok;
}

fn parse_cert_json(raw: const u8[:], ci: CertInfo&) -> bool {
    cert_reset_info(ci);
    var r = json::reader(raw);
    var scratch: u8[>..] = [];
    var csv_ok = true;
    var seen_mask: u64 = 0;
    // `53A-SEC-P0` (CLU-05): Use `each_member_decoded` + fail-closed duplicate-key rejection!
    json::each_member_decoded(r) { k =>
        var bit: u64 = 0;
        if k == "schema" { bit = 1 << 0; read_json_str_into(r, ci.schema, scratch); }
        else if k == "verdict" { bit = 1 << 1; read_json_str_into(r, ci.verdict, scratch); }
        else if k == "mode" { bit = 1 << 2; read_json_str_into(r, ci.mode, scratch); }
        else if k == "text_blake3" { bit = 1 << 3; read_json_str_into(r, ci.text_blake3, scratch); }
        else if k == "spec_lock_blake3" { bit = 1 << 4; read_json_str_into(r, ci.spec_lock_blake3, scratch); }
        else if k == "hardened_spec_lock_blake3" { bit = 1 << 5; read_json_str_into(r, ci.hardened_spec_lock, scratch); }
        else if k == "claims_receipt_blake3" { bit = 1 << 6; read_json_str_into(r, ci.claims_receipt_blake3, scratch); }
        else if k == "cas_merkle_root" { bit = 1 << 7; read_json_str_into(r, ci.cas_merkle_root, scratch); }
        else if k == "asm_verify_blake3" { bit = 1 << 8; read_json_str_into(r, ci.asm_verify_blake3, scratch); }
        else if k == "model_mmr_blake3" { bit = 1 << 9; read_json_str_into(r, ci.model_mmr_blake3, scratch); }
        else if k == "dice_cdi_blake3" { bit = 1 << 10; read_json_str_into(r, ci.dice_cdi_blake3, scratch); }
        else if k == "sig_alg" { bit = 1 << 11; read_json_str_into(r, ci.sig_alg, scratch); }
        else if k == "sig_b64" { bit = 1 << 12; read_json_str_into(r, ci.sig_b64, scratch); }
        else if k == "pub_key_pem" { bit = 1 << 13; read_json_str_into(r, ci.pub_key_pem, scratch); }
        else if k == "assumed_extern_fns" { bit = 1 << 14; if !read_json_str_csv(r, ci.assumed_extern_csv, scratch) { csv_ok = false; } }
        else if k == "trusted_fns" { bit = 1 << 15; if !read_json_str_csv(r, ci.trusted_fns_csv, scratch) { csv_ok = false; } }
        else if k == "comptime_tcb_fns" { bit = 1 << 16; if !read_json_str_csv(r, ci.comptime_tcb_csv, scratch) { csv_ok = false; } }
        else if k == "partial_recursive_fns" { bit = 1 << 17; if !read_json_str_csv(r, ci.partial_recursive_csv, scratch) { csv_ok = false; } }
        else if k == "contracts_proved" { bit = 1 << 18; ci.contracts_proved = json::read_int(r); }
        else if k == "contracts_total" { bit = 1 << 19; ci.contracts_total = json::read_int(r); }
        else if k == "laws_proved" { bit = 1 << 20; ci.laws_proved = json::read_int(r); }
        else if k == "bce_elided" { bit = 1 << 21; ci.bce_elided = json::read_int(r); }
        else if k == "surviving_traps" { bit = 1 << 22; ci.surviving_traps = json::read_int(r); }
        else if k == "gpu_kernels_proved" { bit = 1 << 23; ci.gpu_kernels_proved = json::read_int(r); }
        else if k == "gpu_kernels_total" { bit = 1 << 24; ci.gpu_kernels_total = json::read_int(r); }
        else if k == "fp_contract" { bit = 1 << 25; read_json_str_into(r, ci.fp_contract, scratch); }
        else if k == "hw_leaves_receipt_blake3" { bit = 1 << 26; read_json_str_into(r, ci.hw_leaves_receipt, scratch); }
        else { json::skip(r); }
        if bit != 0 {
            if (seen_mask & bit) != 0 { json::fail(r, "duplicate certificate JSON key"); }
            seen_mask |= bit;
        }
    };
    return json::finish(r) && csv_ok && ci.schema[..] == "gfork.cert.v1";
}

fn cdi_feed(chain: u8[>..]&, tag: const u8[:], val: const u8[:]) {
    format(chain, tag, "=", val.len, ":", val, "\n");
}

// Computes deterministic length-prefixed DICE*-chained CDI binding `.text`, hardened_spec_lock, receipts, and named TCB lists.
fn derive_cert_dice_cdi(ci: const CertInfo&, out_hex: u8[>..]&) {
    var chain: u8[>..] = [];
    chain.append("gfork.cert.cdi.v2\n");
    cdi_feed(chain, "v", ci.verdict[..]);
    cdi_feed(chain, "m", ci.mode[..]);
    cdi_feed(chain, "txt", ci.text_blake3[..]);
    cdi_feed(chain, "sl", ci.spec_lock_blake3[..]);
    cdi_feed(chain, "hsl", ci.hardened_spec_lock[..]);
    cdi_feed(chain, "ext", ci.assumed_extern_csv[..]);
    cdi_feed(chain, "tr", ci.trusted_fns_csv[..]);
    cdi_feed(chain, "ct", ci.comptime_tcb_csv[..]);
    cdi_feed(chain, "pr", ci.partial_recursive_csv[..]);
    cdi_feed(chain, "rcpt", ci.claims_receipt_blake3[..]);
    cdi_feed(chain, "cas", ci.cas_merkle_root[..]);
    cdi_feed(chain, "asm", ci.asm_verify_blake3[..]);
    cdi_feed(chain, "mmr", ci.model_mmr_blake3[..]);
    if ci.fp_contract.len > 0 || ci.hw_leaves_receipt.len > 0 || ci.gpu_kernels_total != 0 || ci.gpu_kernels_proved != 0 {
        cdi_feed(chain, "fpc", ci.fp_contract[..]);
        cdi_feed(chain, "hwl", ci.hw_leaves_receipt[..]);
        format(chain, "gpu:", ci.gpu_kernels_proved, "/", ci.gpu_kernels_total, "\n");
    }
    format(chain, "cp:", ci.contracts_proved, "/", ci.contracts_total,
           "/l:", ci.laws_proved, "/b:", ci.bce_elided, "/t:", ci.surviving_traps);
    let d = blake3::hash(chain[..]);
    cert_hex_encode(d[..], out_hex);
}

fn append_csv_json_array(out: u8[>..]&, csv: const u8[:]) {
    out.push('[');
    var p: i64 = 0;
    var first = true;
    while p < csv.len {
        let c = find_byte(csv[p..], ',');
        let end = if c >= 0 { p + c } else { csv.len };
        let item = trim(csv[p..end]);
        if item.len > 0 {
            if !first { out.push(','); }
            json::format_string(out, item);
            first = false;
        }
        p = if c >= 0 { end + 1 } else { csv.len };
    }
    out.push(']');
}

fn csv_contains(allow_csv: const u8[:], item: const u8[:]) -> bool {
    var p: i64 = 0;
    while p < allow_csv.len {
        let c = find_byte(allow_csv[p..], ',');
        let end = if c >= 0 { p + c } else { allow_csv.len };
        let tok = trim(allow_csv[p..end]);
        if tok == "*" || tok == item { return true; }
        p = if c >= 0 { end + 1 } else { allow_csv.len };
    }
    return false;
}

// Checks every non-empty item in `actual_csv` is explicitly allowed by `allow_csv`.
fn tcb_subset_allowed(actual_csv: const u8[:], allow_csv: const u8[:], first_bad: u8[>..]&) -> bool {
    first_bad.clear();
    var p: i64 = 0;
    while p < actual_csv.len {
        let c = find_byte(actual_csv[p..], ',');
        let end = if c >= 0 { p + c } else { actual_csv.len };
        let item = trim(actual_csv[p..end]);
        if item.len > 0 && !csv_contains(allow_csv, item) {
            first_bad.append(item);
            return false;
        }
        p = if c >= 0 { end + 1 } else { actual_csv.len };
    }
    return true;
}

pure fn bytes_le(a: const u8[:], b: const u8[:]) -> bool {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len <= b.len;
}

// Computes the canonical Merkle root over sorted Tier-2 `.gfork/cas` `gfork.receipt.v1` digests.
fn compute_cas_receipts_merkle_root(receipt_digests_csv: const u8[:], out_hex: u8[>..]&) {
    var items: u8[>..] = [];
    var offs: i64[>..] = [];
    var lens: i64[>..] = [];
    var p: i64 = 0;
    while p < receipt_digests_csv.len {
        let c = find_byte(receipt_digests_csv[p..], ',');
        let end = if c >= 0 { p + c } else { receipt_digests_csv.len };
        let tok = trim(receipt_digests_csv[p..end]);
        if tok.len > 0 {
            offs.push(items.len);
            lens.push(tok.len);
            items.append(tok);
        }
        p = if c >= 0 { end + 1 } else { receipt_digests_csv.len };
    }
    if offs.len == 0 {
        out_hex.clear();
        out_hex.append(CERT_ZERO_HEX64);
        return;
    }
    // Sort indices lexicographically for deterministic Merkle root regardless of discovery order.
    var order: i64[>..] = [];
    for i in 0..offs.len { order.push(i); }
    for i in 1..order.len {
        let key = order[i];
        var j = i - 1;
        while j >= 0 {
            let a = items[offs[order[j]]..offs[order[j]] + lens[order[j]]];
            let b = items[offs[key]..offs[key] + lens[key]];
            if bytes_le(a, b) { break; }
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = key;
    }
    var cur: u8[>..] = [];
    for oi in order {
        let tok = items[offs[oi]..offs[oi] + lens[oi]];
        var leaf: u8[>..] = [];
        format(leaf, "gfork.cas.leaf.v1\n", tok);
        let h = blake3::hash(leaf[..]);
        cur.append(h[..]);
    }
    var n = order.len;
    var next: u8[>..] = [];
    while n > 1 {
        next.clear();
        var i: i64 = 0;
        while i < n {
            var node: u8[>..] = [];
            node.append("gfork.cas.node.v1\n");
            node.append(cur[i * 32..(i + 1) * 32]);
            let r_idx = if i + 1 < n { i + 1 } else { i };
            node.append(cur[r_idx * 32..(r_idx + 1) * 32]);
            let h = blake3::hash(node[..]);
            next.append(h[..]);
            i += 2;
        }
        cur.clear();
        cur.append(next[..]);
        n = (n + 1) / 2;
    }
    cert_hex_encode(cur[0..32], out_hex);
}

// Seals a binary produced by `goose build --verdict=full` in-place inside `.note.gfork.cert` / `.gfcert`
// with Ed25519 + DICE* CDI + optional claims/CAS/asm/model receipts (leaving `.text` 100% untouched!).
fn format_cert_json(ci: const CertInfo&, out_json: u8[>..]&) {
    out_json.clear();
    format(out_json, "{\"schema\":\"gfork.cert.v1\",\"verdict\":\"PASS\",\"mode\":");
    json::format_string(out_json, ci.mode[..]);
    format(out_json, ",\"text_blake3\":\"", ci.text_blake3[..],
           "\",\"spec_lock_blake3\":\"", ci.spec_lock_blake3[..],
           "\",\"hardened_spec_lock_blake3\":\"", ci.hardened_spec_lock[..],
           "\",\"claims_receipt_blake3\":\"", ci.claims_receipt_blake3[..],
           "\",\"cas_merkle_root\":\"", ci.cas_merkle_root[..],
           "\",\"asm_verify_blake3\":\"", ci.asm_verify_blake3[..],
           "\",\"model_mmr_blake3\":\"", ci.model_mmr_blake3[..],
           "\",\"dice_cdi_blake3\":\"", ci.dice_cdi_blake3[..],
           "\",\"contracts_proved\":", ci.contracts_proved,
           ",\"contracts_total\":", ci.contracts_total,
           ",\"laws_proved\":", ci.laws_proved,
           ",\"bce_elided\":", ci.bce_elided,
           ",\"surviving_traps\":", ci.surviving_traps,
           ",\"gpu_kernels_proved\":", ci.gpu_kernels_proved,
           ",\"gpu_kernels_total\":", ci.gpu_kernels_total);
    if ci.fp_contract.len > 0 {
        out_json.append(",\"fp_contract\":");
        json::format_string(out_json, ci.fp_contract[..]);
    }
    if ci.hw_leaves_receipt.len > 0 {
        out_json.append(",\"hw_leaves_receipt_blake3\":");
        json::format_string(out_json, ci.hw_leaves_receipt[..]);
    }
    out_json.append(",\"assumed_extern_fns\":");
    append_csv_json_array(out_json, ci.assumed_extern_csv[..]);
    out_json.append(",\"trusted_fns\":");
    append_csv_json_array(out_json, ci.trusted_fns_csv[..]);
    out_json.append(",\"comptime_tcb_fns\":");
    append_csv_json_array(out_json, ci.comptime_tcb_csv[..]);
    out_json.append(",\"partial_recursive_fns\":");
    append_csv_json_array(out_json, ci.partial_recursive_csv[..]);
    out_json.append(",\"sig_alg\":\"Ed25519\",\"sig_b64\":");
    json::format_string(out_json, ci.sig_b64[..]);
    out_json.append(",\"pub_key_pem\":");
    json::format_string(out_json, ci.pub_key_pem[..]);
    out_json.push('}');
}

// `53C-SEC-VERIFY`: Fail-closed Mach-O `LC_CODE_SIGNATURE` `CS_ADHOC` SHA-256 page-hash repair.
// Rehashes ONLY the affected `1 << pageSize` pages covering `[patch_off, patch_off + patch_len)`
// across all primary & alternate CodeDirectories; rejects non-`CS_ADHOC`, non-empty CMS blobs,
// non-SHA256 hash types, or out-of-bounds headers (never silently corrupts a signed binary).
fn repair_macho_codesig(bin: u8[:], sec: const BinSections&, patch_off: i64, patch_len: i64,
                        err_out: u8[>..]&) -> bool {
    if !sec.is_macho || sec.codesig_sz == 0 { return true; }
    let cs0 = sec.codesig_off;
    let csz = sec.codesig_sz;
    if !cert_in_bounds(cs0, csz, bin.len) || csz < 12 {
        err_out.append("Mach-O LC_CODE_SIGNATURE out of bounds");
        return false;
    }
    let sb_magic = binary::u32be(bin, cs0);
    let sb_len = binary::u32be(bin, cs0 + 4) as i64;
    let count = binary::u32be(bin, cs0 + 8) as i64;
    if sb_magic != 0xFADE0CC0 || sb_len < 12 || sb_len > csz || count < 1 || count > 64 ||
       !cert_in_bounds(12, count * 8, sb_len) {
        err_out.append("malformed Mach-O CS_SuperBlob header");
        return false;
    }

    // Pass 1: fail-closed validation of every blob before mutating any digest bytes.
    var cd_count: i64 = 0;
    for i in 0..count {
        let idx_off = cs0 + 12 + i * 8;
        let slot_type = binary::u32be(bin, idx_off);
        let rel_off = binary::u32be(bin, idx_off + 4) as i64;
        if rel_off < 12 + count * 8 || !cert_in_bounds(rel_off, 8, sb_len) {
            err_out.append("Mach-O CodeSignature blob offset out of bounds");
            return false;
        }
        let b0 = cs0 + rel_off;
        let b_magic = binary::u32be(bin, b0);
        let b_len = binary::u32be(bin, b0 + 4) as i64;
        if b_len < 8 || !cert_in_bounds(rel_off, b_len, sb_len) {
            err_out.append("Mach-O CodeSignature blob length out of bounds");
            return false;
        }
        if slot_type == 0x00010000 { // CSSLOT_CMS_SIGNATURE
            if b_len > 8 {
                err_out.append("cannot repair Mach-O binary with non-empty CMS signature");
                return false;
            }
            continue;
        }
        if b_magic == 0xFADE0C02 { // CSMAGIC_CODEDIRECTORY
            if b_len < 44 {
                err_out.append("truncated Mach-O CodeDirectory");
                return false;
            }
            let flags = binary::u32be(bin, b0 + 12);
            if (flags & 0x0002) == 0 { // CS_ADHOC
                err_out.append("cannot repair non-adhoc Mach-O CodeDirectory (missing CS_ADHOC)");
                return false;
            }
            let hash_off = binary::u32be(bin, b0 + 16) as i64;
            let n_code_slots = binary::u32be(bin, b0 + 28) as i64;
            let code_limit = binary::u32be(bin, b0 + 32) as i64;
            let hash_size = bin[b0 + 36] as i64;
            let hash_type = bin[b0 + 37] as i64;
            let page_shift = bin[b0 + 39] as i64;
            if hash_type != 2 || hash_size != 32 || page_shift < 10 || page_shift > 20 {
                err_out.append("unsupported Mach-O CodeDirectory hashType/hashSize/pageSize");
                return false;
            }
            if code_limit <= 0 || code_limit > cs0 || n_code_slots <= 0 {
                err_out.append("invalid Mach-O CodeDirectory codeLimit or nCodeSlots");
                return false;
            }
            let page_sz: i64 = (1 as i64) << page_shift;
            let req_slots = (code_limit + page_sz - 1) / page_sz;
            if req_slots > n_code_slots || hash_off < 44 || !cert_in_bounds(hash_off, n_code_slots * 32, b_len) {
                err_out.append("Mach-O CodeDirectory hash table out of bounds");
                return false;
            }
            cd_count += 1;
        }
    }
    if cd_count == 0 {
        err_out.append("Mach-O LC_CODE_SIGNATURE contains no CodeDirectory");
        return false;
    }

    // Pass 2: rehash ONLY the pages intersecting `[patch_off, patch_off + patch_len)` clamped to `codeLimit`.
    if patch_len <= 0 { return true; }
    if !cert_in_bounds(patch_off, patch_len, bin.len) {
        err_out.append("Mach-O patch range out of bounds");
        return false;
    }
    for i in 0..count {
        let idx_off = cs0 + 12 + i * 8;
        let rel_off = binary::u32be(bin, idx_off + 4) as i64;
        let b0 = cs0 + rel_off;
        if binary::u32be(bin, b0) != 0xFADE0C02 { continue; }
        let hash_off = binary::u32be(bin, b0 + 16) as i64;
        let code_limit = binary::u32be(bin, b0 + 32) as i64;
        let page_shift = bin[b0 + 39] as i64;
        let page_sz: i64 = (1 as i64) << page_shift;
        if patch_off >= code_limit { continue; }
        let p_end = min(patch_off + patch_len, code_limit);
        let first_pg = patch_off / page_sz;
        let last_pg = (p_end - 1) / page_sz;
        for pg in first_pg..last_pg + 1 {
            let pg_off = pg * page_sz;
            let pg_end = min(pg_off + page_sz, code_limit);
            let dig = crypto::sha256(bin[pg_off..pg_end]);
            let dst = b0 + hash_off + pg * 32;
            for k in 0..32 { bin[dst + k] = dig[k]; }
        }
    }
    return true;
}

fn seal_binary_cert(bin_path: const u8[:], priv_pem: const u8[:], pub_pem: const u8[:],
                    claims_receipt_hex: const u8[:], cas_merkle_root_hex: const u8[:],
                    asm_verify_hex: const u8[:], model_mmr_hex: const u8[:],
                    err_out: u8[>..]&) -> bool {
    err_out.clear();
    var bin: u8[>..] = [];
    if !read_file(bin_path, bin) {
        err_out.append("cannot read binary");
        return false;
    }
    let sec, ok_sec = extract_binary_sections(bin[..]);
    if !ok_sec {
        err_out.append("missing or invalid .text / .note.gfork.cert (.gfcert) section");
        return false;
    }
    var ci = CertInfo { .. };
    if !parse_cert_json(bin[sec.pay_off..sec.pay_off + sec.pay_len], ci) {
        err_out.append("invalid embedded gfork.cert.v1 JSON");
        return false;
    }
    if ci.verdict[..] != "PASS" {
        err_out.append("cannot seal non-PASS verdict");
        return false;
    }
    let actual_d = blake3::hash(bin[sec.text_off..sec.text_off + sec.text_sz]);
    cert_hex_encode(actual_d[..], ci.actual_text_blake3);
    if ci.text_blake3[..] != ci.actual_text_blake3[..] {
        err_out.append("text_blake3 mismatch against .text before sealing");
        return false;
    }
    if !cert_is_hex64(ci.spec_lock_blake3[..]) || !cert_is_hex64(ci.hardened_spec_lock[..]) {
        err_out.append("invalid non-hex64 spec_lock_blake3 or hardened_spec_lock_blake3");
        return false;
    }
    if claims_receipt_hex.len > 0 && !cert_is_hex64(claims_receipt_hex) {
        err_out.append("claims_receipt_hex must be 64-char lowercase hex");
        return false;
    }
    if cas_merkle_root_hex.len > 0 && !cert_is_hex64(cas_merkle_root_hex) {
        err_out.append("cas_merkle_root_hex must be 64-char lowercase hex");
        return false;
    }
    if asm_verify_hex.len > 0 && !cert_is_hex64(asm_verify_hex) {
        err_out.append("asm_verify_hex must be 64-char lowercase hex");
        return false;
    }
    if model_mmr_hex.len > 0 && !cert_is_hex64(model_mmr_hex) {
        err_out.append("model_mmr_hex must be 64-char lowercase hex");
        return false;
    }
    ci.claims_receipt_blake3.clear();
    ci.claims_receipt_blake3.append(if claims_receipt_hex.len > 0 { claims_receipt_hex } else { CERT_ZERO_HEX64 });
    ci.cas_merkle_root.clear();
    ci.cas_merkle_root.append(if cas_merkle_root_hex.len > 0 { cas_merkle_root_hex } else { CERT_ZERO_HEX64 });
    ci.asm_verify_blake3.clear();
    ci.asm_verify_blake3.append(if asm_verify_hex.len > 0 { asm_verify_hex } else { CERT_ZERO_HEX64 });
    ci.model_mmr_blake3.clear();
    ci.model_mmr_blake3.append(if model_mmr_hex.len > 0 { model_mmr_hex } else { CERT_ZERO_HEX64 });
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);

    var sign_in: u8[>..] = [];
    format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    var sig_raw: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv_pem, sign_in[..], sig_raw) || sig_raw.len != 64 {
        err_out.append("Ed25519 signing failed");
        return false;
    }
    ci.sig_alg.clear(); ci.sig_alg.append("Ed25519");
    ci.sig_b64.clear(); base64::encode(ci.sig_b64, sig_raw[..]);
    ci.pub_key_pem.clear(); ci.pub_key_pem.append(pub_pem);

    var out_json: u8[>..] = [];
    format_cert_json(ci, out_json);

    if out_json.len > sec.pay_cap {
        err_out.append("sealed cert exceeds section capacity");
        return false;
    }
    // Patch payload length + JSON bytes inside cert section (zero bytes outside cert section modified,
    // except Mach-O LC_CODE_SIGNATURE CS_ADHOC SHA-256 page hashes for the patched pages!).
    store_le32(bin[..], sec.magic_off + 12, out_json.len as! u32);
    for i in 0..out_json.len { bin[sec.pay_off + i] = out_json[i]; }
    for i in out_json.len..sec.pay_cap { bin[sec.pay_off + i] = 0; }
    if sec.is_macho && !repair_macho_codesig(bin[..], sec, sec.magic_off + 12, 4 + sec.pay_cap, err_out) {
        return false;
    }
    // Preserves POSIX executable mode (`fchmod`) + fsync + atomic rename (fresh Darwin vnode!).
    if !write_file_atomic(bin_path, bin[..]) {
        if sec.is_macho {
            err_out.append("atomic write failed for Mach-O sealed binary (in-place write forbidden)");
            return false;
        }
        if !write_file(bin_path, bin[..]) {
            err_out.append("failed to write sealed binary");
            return false;
        }
    }
    return true;
}

// Fail-closed `.note.gfork.cert` / `.gfcert` cluster admission verifier.
// Rejects tampered `.text` (1-bit flip), unapproved TCB escapes, bad Ed25519 signatures, or pinned lock mismatches.
fn verify_binary_cert(bin: const u8[:], pol: const CertAdmitPolicy&, ci: CertInfo&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    cert_reset_info(ci);
    let sec, ok_sec = extract_binary_sections(bin);
    if !ok_sec {
        err_out.append("missing or corrupt .text / .note.gfork.cert (.gfcert) section");
        return false;
    }
    if !parse_cert_json(bin[sec.pay_off..sec.pay_off + sec.pay_len], ci) {
        err_out.append("corrupt or unsupported gfork.cert.v1 payload");
        return false;
    }
    if ci.verdict[..] != "PASS" {
        err_out.append("certificate verdict is not PASS");
        return false;
    }
    if !cert_is_hex64(ci.text_blake3[..]) || !cert_is_hex64(ci.hardened_spec_lock[..]) {
        err_out.append("invalid text_blake3 or hardened_spec_lock_blake3");
        return false;
    }
    // 1. Recompute BLAKE3(.text) directly from binary executable code section (catches 1-byte .text flip!).
    let actual_d = blake3::hash(bin[sec.text_off..sec.text_off + sec.text_sz]);
    cert_hex_encode(actual_d[..], ci.actual_text_blake3);
    if ci.actual_text_blake3[..] != ci.text_blake3[..] {
        err_out.append("BLAKE3(.text) tamper detected: binary code does not match certified text_blake3");
        return false;
    }
    // 2. Optional pinned spec-lock, CAS Merkle root, & model MMR checks.
    if pol.expected_spec_lock.len > 0 && ci.hardened_spec_lock[..] != pol.expected_spec_lock[..] {
        err_out.append("hardened_spec_lock_blake3 does not match pinned cluster spec lock");
        return false;
    }
    if pol.require_claims_rcpt && (!cert_is_hex64(ci.claims_receipt_blake3[..]) || ci.claims_receipt_blake3[..] == CERT_ZERO_HEX64) {
        err_out.append("missing required verify_claims receipt digest");
        return false;
    }
    if pol.require_cas_root && (!cert_is_hex64(ci.cas_merkle_root[..]) || ci.cas_merkle_root[..] == CERT_ZERO_HEX64) {
        err_out.append("missing required Tier-2 CAS receipt Merkle root");
        return false;
    }
    if pol.expected_cas_root.len > 0 && ci.cas_merkle_root[..] != pol.expected_cas_root[..] {
        err_out.append("Tier-2 CAS receipt Merkle root mismatch");
        return false;
    }
    if pol.require_asm_verify && (!cert_is_hex64(ci.asm_verify_blake3[..]) || ci.asm_verify_blake3[..] == CERT_ZERO_HEX64) {
        err_out.append("missing required asm --verify-gates receipt digest");
        return false;
    }
    if pol.expected_model_mmr.len > 0 && ci.model_mmr_blake3[..] != pol.expected_model_mmr[..] {
        err_out.append("model_mmr_blake3 mismatch for ModelSlotRing admission");
        return false;
    }
    // 2b. CP-185: GPU kernel proof completeness, 0-ULP `--fp-contract=off`, & CP-035 HW-leaf receipt binding.
    if ci.gpu_kernels_total < 0 || ci.gpu_kernels_proved < 0 || ci.gpu_kernels_proved > ci.gpu_kernels_total {
        err_out.append("invalid GPU kernel proof counts in certified binary");
        return false;
    }
    if ci.gpu_kernels_total > 0 && ci.gpu_kernels_proved < ci.gpu_kernels_total {
        err_out.append("unproved GPU kernels in certified binary");
        return false;
    }
    if pol.require_fp_contract_off && ci.fp_contract[..] != "off" {
        err_out.append("certificate requires fp_contract == off (0-ULP determinism)");
        return false;
    }
    if pol.require_hw_leaves_rcpt && (!cert_is_hex64(ci.hw_leaves_receipt[..]) || ci.hw_leaves_receipt[..] == CERT_ZERO_HEX64) {
        err_out.append("missing required CP-035 hw_leaves_receipt_blake3");
        return false;
    }
    if pol.expected_hw_leaves_rcpt.len > 0 && ci.hw_leaves_receipt[..] != pol.expected_hw_leaves_rcpt[..] {
        err_out.append("hw_leaves_receipt_blake3 mismatch against pinned cluster receipt");
        return false;
    }
    // 3. Enforce named TCB allowlists (any unapproved extern / trusted / comptime_tcb / partial-recursive fn rejects!).
    var bad_fn: u8[>..] = [];
    if !tcb_subset_allowed(ci.assumed_extern_csv[..], pol.allowed_extern_csv[..], bad_fn) {
        format(err_out, "unapproved assumed_extern_fn in TCB: ", bad_fn[..]);
        return false;
    }
    if !tcb_subset_allowed(ci.trusted_fns_csv[..], pol.allowed_trusted_csv[..], bad_fn) {
        format(err_out, "unapproved trusted_fn in TCB: ", bad_fn[..]);
        return false;
    }
    if !tcb_subset_allowed(ci.comptime_tcb_csv[..], pol.allowed_comptime_csv[..], bad_fn) {
        format(err_out, "unapproved comptime_tcb_fn in TCB: ", bad_fn[..]);
        return false;
    }
    if !tcb_subset_allowed(ci.partial_recursive_csv[..], pol.allowed_partial_csv[..], bad_fn) {
        format(err_out, "unapproved partial_recursive_fn in TCB: ", bad_fn[..]);
        return false;
    }
    // 4. Verify DICE* CDI whenever present, and enforce Ed25519 signature when required!
    if ci.dice_cdi_blake3.len > 0 {
        if !cert_is_hex64(ci.dice_cdi_blake3[..]) {
            err_out.append("invalid dice_cdi_blake3 format");
            return false;
        }
        var want_cdi: u8[>..] = [];
        derive_cert_dice_cdi(ci, want_cdi);
        if want_cdi[..] != ci.dice_cdi_blake3[..] {
            err_out.append("DICE* CDI digest mismatch (certificate tampered)");
            return false;
        }
    }
    if pol.require_signature {
        if pol.trusted_pub_pem.len == 0 {
            err_out.append("cluster policy missing pinned trusted_pub_pem");
            return false;
        }
        if ci.sig_alg[..] != "Ed25519" || !cert_is_hex64(ci.dice_cdi_blake3[..]) {
            err_out.append("unsigned binary or invalid sig_alg/dice_cdi_blake3");
            return false;
        }
        var sig_raw: u8[>..] = [];
        if !base64::decode(sig_raw, ci.sig_b64[..]) || sig_raw.len != 64 {
            err_out.append("invalid base64 Ed25519 signature");
            return false;
        }
        var sign_in: u8[>..] = [];
        format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
        if !tls_crypto::jws_verify(tls_crypto::JwsAlg.Ed25519, pol.trusted_pub_pem[..], sign_in[..], sig_raw[..]) {
            err_out.append("Ed25519 signature verification failed against pinned cluster key");
            return false;
        }
    }
    return true;
}

// Fail-closed cluster admission hooks for `gfork_vsr` node join, `s3_dr` restore, & `ModelSlotRing` hot-swap.
fn vsr_admit_node_join(peer_bin: const u8[:], pol: const CertAdmitPolicy&, err_out: u8[>..]&) -> bool {
    var ci = CertInfo { .. };
    return verify_binary_cert(peer_bin, pol, ci, err_out);
}

fn s3_dr_admit_restore(standby_bin: const u8[:], pol: const CertAdmitPolicy&, err_out: u8[>..]&) -> bool {
    var ci = CertInfo { .. };
    return verify_binary_cert(standby_bin, pol, ci, err_out);
}

fn model_slot_admit_swap(host_bin: const u8[:], model_mmr_hex: const u8[:],
                         pol: const CertAdmitPolicy&, err_out: u8[>..]&) -> bool {
    if !cert_is_hex64(model_mmr_hex) || model_mmr_hex == CERT_ZERO_HEX64 {
        err_out.append("model_slot_admit_swap requires non-zero 64-hex model_mmr_hex");
        return false;
    }
    var ci = CertInfo { .. };
    if !verify_binary_cert(host_bin, pol, ci, err_out) { return false; }
    if ci.model_mmr_blake3[..] != model_mmr_hex {
        err_out.append("binary certificate model_mmr_blake3 does not bind requested model");
        return false;
    }
    return true;
}

// Phase 48B (`CP-218`): `<200 ms` 5-mutation planted-fault TCB `--self-test` for `.note.gfork.cert`.
// Builds a valid synthetic ELF64 binary in memory (`.text` + `.note.gfork.cert` + `.shstrtab`),
// seals it with an ephemeral Ed25519 keypair + DICE* CDI, verifies the baseline PASSES, and then
// asserts 5/5 fail-closed rejections on tampered `.text`, Ed25519 sig, receipt hash, TCB, and CDI.
fn build_synthetic_elf64_cert_bin(text_bytes: const u8[:], cert_json: const u8[:], out: u8[>..]&) {
    out.clear();
    let shstr = "\0.text\0.note.gfork.cert\0.shstrtab\0";
    let hdr_sz: i64 = 64;
    let text_off = hdr_sz;
    let cert_off = text_off + text_bytes.len;
    let cert_sz = CERT_HDR_BYTES + cert_json.len;
    let shstr_off = cert_off + cert_sz;
    let sh_off = ((shstr_off + shstr.len + 7) / 8) * 8;
    let total = sh_off + 4 * 64;
    out.resize(total, 0);

    // ELF64 header
    out[0] = 0x7F; out[1] = 'E'; out[2] = 'L'; out[3] = 'F';
    out[4] = 2; out[5] = 1; out[6] = 1;
    binary::put_u16le(out[..], 16, 2);
    binary::put_u16le(out[..], 18, 62);
    binary::put_u32le(out[..], 20, 1);
    binary::put_u64le(out[..], 40, sh_off as! u64);
    binary::put_u16le(out[..], 52, 64);
    binary::put_u16le(out[..], 58, 64);
    binary::put_u16le(out[..], 60, 4);
    binary::put_u16le(out[..], 62, 3);

    for i in 0..text_bytes.len { out[text_off + i] = text_bytes[i]; }
    for i in 0..CERT_MAGIC.len { out[cert_off + i] = CERT_MAGIC[i]; }
    binary::put_u32le(out[..], cert_off + 12, cert_json.len as! u32);
    for i in 0..cert_json.len { out[cert_off + CERT_HDR_BYTES + i] = cert_json[i]; }
    for i in 0..shstr.len { out[shstr_off + i] = shstr[i]; }

    // Section 1: .text (SHT_PROGBITS = 1)
    let s1 = sh_off + 64;
    binary::put_u32le(out[..], s1 + 0, 1);
    binary::put_u32le(out[..], s1 + 4, 1);
    binary::put_u64le(out[..], s1 + 24, text_off as! u64);
    binary::put_u64le(out[..], s1 + 32, text_bytes.len as! u64);

    // Section 2: .note.gfork.cert (SHT_NOTE = 7)
    let s2 = sh_off + 128;
    binary::put_u32le(out[..], s2 + 0, 7);
    binary::put_u32le(out[..], s2 + 4, 7);
    binary::put_u64le(out[..], s2 + 24, cert_off as! u64);
    binary::put_u64le(out[..], s2 + 32, cert_sz as! u64);

    // Section 3: .shstrtab (SHT_STRTAB = 3)
    let s3 = sh_off + 192;
    binary::put_u32le(out[..], s3 + 0, 24);
    binary::put_u32le(out[..], s3 + 4, 3);
    binary::put_u64le(out[..], s3 + 24, shstr_off as! u64);
    binary::put_u64le(out[..], s3 + 32, shstr.len as! u64);
}

fn self_test_cert_admit(err_out: u8[>..]&) -> bool {
    err_out.clear();
    var priv: u8[>..] = [];
    var pub:  u8[>..] = [];
    if tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv, pub) != 1 {
        err_out.append("self_test_cert_admit: keygen_pem(Ed25519) failed");
        return false;
    }
    let text_b = "\x55\x48\x89\xE5\xB8\x2A\x00\x00\x00\x5D\xC3\x90\x90\x90\x90\x90";
    var text_hex: u8[>..] = [];
    blake3::hash_hex(text_b, text_hex);
    var sl_hex: u8[>..] = [];
    blake3::hash_hex("gfork.selftest.spec_lock.v1", sl_hex);
    var rcpt_hex: u8[>..] = [];
    blake3::hash_hex("gfork.receipt.v1.selftest", rcpt_hex);

    var ci = CertInfo { .. };
    ci.schema.append("gfork.cert.v1");
    ci.verdict.append("PASS");
    ci.mode.append("full");
    ci.text_blake3.append(text_hex[..]);
    ci.spec_lock_blake3.append(sl_hex[..]);
    ci.hardened_spec_lock.append(sl_hex[..]);
    ci.claims_receipt_blake3.append(rcpt_hex[..]);
    ci.cas_merkle_root.append(rcpt_hex[..]);
    ci.asm_verify_blake3.append(CERT_ZERO_HEX64);
    ci.model_mmr_blake3.append(CERT_ZERO_HEX64);
    ci.gpu_kernels_proved = 1;
    ci.gpu_kernels_total = 1;
    ci.fp_contract.append("off");
    ci.hw_leaves_receipt.append(rcpt_hex[..]);
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);
    var sign_in: u8[>..] = [];
    format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    var sig_raw: u8[>..] = [];
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) {
        err_out.append("self_test_cert_admit: jws_sign failed");
        return false;
    }
    ci.sig_alg.append("Ed25519");
    base64::encode(ci.sig_b64, sig_raw[..]);

    var cert_json: u8[>..] = [];
    format_cert_json(ci, cert_json);
    var bin: u8[>..] = [];
    build_synthetic_elf64_cert_bin(text_b, cert_json[..], bin);

    var pol = CertAdmitPolicy { .. };
    pol.trusted_pub_pem.append(pub[..]);
    pol.expected_spec_lock.append(sl_hex[..]);
    pol.expected_cas_root.append(rcpt_hex[..]);
    pol.expected_hw_leaves_rcpt.append(rcpt_hex[..]);
    pol.require_fp_contract_off = true;
    pol.require_hw_leaves_rcpt = true;

    var out_ci = CertInfo { .. };
    var cerr: u8[>..] = [];
    if !verify_binary_cert(bin[..], pol, out_ci, cerr) {
        format(err_out, "self_test_cert_admit: valid baseline rejected: ", cerr[..]);
        return false;
    }

    // Mutant 1: flip 1 byte in `.text`
    var m1 = copy(bin);
    m1[64] ^= 0x01;
    if verify_binary_cert(m1[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M1 (.text flip) was NOT rejected");
        return false;
    }

    // Mutant 2: flip 1 byte in Ed25519 signature (`sig_b64`)
    let orig_sig0 = ci.sig_b64[0];
    ci.sig_b64[0] = if orig_sig0 == 'A' { 'B' } else { 'A' };
    var j2: u8[>..] = [];
    format_cert_json(ci, j2);
    ci.sig_b64[0] = orig_sig0;
    var m2: u8[>..] = [];
    build_synthetic_elf64_cert_bin(text_b, j2[..], m2);
    if verify_binary_cert(m2[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M2 (Ed25519 sig flip) was NOT rejected");
        return false;
    }

    // Mutant 3: tamper 1 hex char in `cas_merkle_root` (`gfork.receipt.v1` Merkle root) & re-sign
    let orig_cas0 = ci.cas_merkle_root[0];
    var orig_cdi: u8[>..] = []; orig_cdi.append(ci.dice_cdi_blake3[..]);
    var orig_sig: u8[>..] = []; orig_sig.append(ci.sig_b64[..]);
    ci.cas_merkle_root[0] = if orig_cas0 == 'a' { 'b' } else { 'a' };
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);
    sign_in.clear();
    format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    sig_raw.clear();
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) {
        err_out.append("self_test_cert_admit: M3 sign failed");
        return false;
    }
    ci.sig_b64.clear();
    base64::encode(ci.sig_b64, sig_raw[..]);
    var j3: u8[>..] = [];
    format_cert_json(ci, j3);
    ci.cas_merkle_root[0] = orig_cas0;
    ci.dice_cdi_blake3.clear(); ci.dice_cdi_blake3.append(orig_cdi[..]);
    ci.sig_b64.clear(); ci.sig_b64.append(orig_sig[..]);
    var m3: u8[>..] = [];
    build_synthetic_elf64_cert_bin(text_b, j3[..], m3);
    if verify_binary_cert(m3[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M3 (receipt hash tamper) was NOT rejected");
        return false;
    }

    // Mutant 4: widen TCB by adding an unapproved `trusted_fn` & re-sign
    ci.trusted_fns_csv.append("rogue_unsafe_fn");
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);
    sign_in.clear();
    format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    sig_raw.clear();
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) {
        err_out.append("self_test_cert_admit: M4 sign failed");
        return false;
    }
    ci.sig_b64.clear();
    base64::encode(ci.sig_b64, sig_raw[..]);
    var j4: u8[>..] = [];
    format_cert_json(ci, j4);
    ci.trusted_fns_csv.clear();
    ci.dice_cdi_blake3.clear(); ci.dice_cdi_blake3.append(orig_cdi[..]);
    ci.sig_b64.clear(); ci.sig_b64.append(orig_sig[..]);
    var m4: u8[>..] = [];
    build_synthetic_elf64_cert_bin(text_b, j4[..], m4);
    if verify_binary_cert(m4[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M4 (unapproved trusted_fn) was NOT rejected");
        return false;
    }

    // Mutant 5: tamper 1 byte of `dice_cdi_blake3`
    let orig_cdi0 = ci.dice_cdi_blake3[0];
    ci.dice_cdi_blake3[0] = if orig_cdi0 == '0' { '1' } else { '0' };
    var j5: u8[>..] = [];
    format_cert_json(ci, j5);
    ci.dice_cdi_blake3[0] = orig_cdi0;
    var m5: u8[>..] = [];
    build_synthetic_elf64_cert_bin(text_b, j5[..], m5);
    if verify_binary_cert(m5[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M5 (DICE CDI tamper) was NOT rejected");
        return false;
    }

    // Mutant 6 (CP-185): downgrade `fp_contract` from "off" to "fast" & re-sign
    ci.fp_contract.clear(); ci.fp_contract.append("fast");
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);
    sign_in.clear(); format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    sig_raw.clear();
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) {
        err_out.append("self_test_cert_admit: M6 sign failed");
        return false;
    }
    ci.sig_b64.clear(); base64::encode(ci.sig_b64, sig_raw[..]);
    var j6: u8[>..] = []; format_cert_json(ci, j6);
    ci.fp_contract.clear(); ci.fp_contract.append("off");
    ci.dice_cdi_blake3.clear(); ci.dice_cdi_blake3.append(orig_cdi[..]);
    ci.sig_b64.clear(); ci.sig_b64.append(orig_sig[..]);
    var m6: u8[>..] = []; build_synthetic_elf64_cert_bin(text_b, j6[..], m6);
    if verify_binary_cert(m6[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M6 (fp_contract=fast downgrade) was NOT rejected");
        return false;
    }

    // Mutant 7 (CP-185): tamper 1 hex char in `hw_leaves_receipt_blake3` & re-sign
    let orig_hw0 = ci.hw_leaves_receipt[0];
    ci.hw_leaves_receipt[0] = if orig_hw0 == 'a' { 'b' } else { 'a' };
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);
    sign_in.clear(); format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    sig_raw.clear();
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) {
        err_out.append("self_test_cert_admit: M7 sign failed");
        return false;
    }
    ci.sig_b64.clear(); base64::encode(ci.sig_b64, sig_raw[..]);
    var j7: u8[>..] = []; format_cert_json(ci, j7);
    ci.hw_leaves_receipt[0] = orig_hw0;
    ci.dice_cdi_blake3.clear(); ci.dice_cdi_blake3.append(orig_cdi[..]);
    ci.sig_b64.clear(); ci.sig_b64.append(orig_sig[..]);
    var m7: u8[>..] = []; build_synthetic_elf64_cert_bin(text_b, j7[..], m7);
    if verify_binary_cert(m7[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M7 (hw_leaves_receipt mismatch) was NOT rejected");
        return false;
    }

    // Mutant 8 (CP-185): negative `gpu_kernels_total`/`gpu_kernels_proved` signed & sealed must be rejected
    let orig_gt = ci.gpu_kernels_total;
    let orig_gp = ci.gpu_kernels_proved;
    ci.gpu_kernels_total = -1;
    ci.gpu_kernels_proved = -1;
    derive_cert_dice_cdi(ci, ci.dice_cdi_blake3);
    sign_in.clear(); format(sign_in, "gfork.cert.v1\n", ci.dice_cdi_blake3[..]);
    sig_raw.clear();
    if !tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, priv[..], sign_in[..], sig_raw) {
        err_out.append("self_test_cert_admit: M8 sign failed");
        return false;
    }
    ci.sig_b64.clear(); base64::encode(ci.sig_b64, sig_raw[..]);
    var j8: u8[>..] = []; format_cert_json(ci, j8);
    ci.gpu_kernels_total = orig_gt;
    ci.gpu_kernels_proved = orig_gp;
    ci.dice_cdi_blake3.clear(); ci.dice_cdi_blake3.append(orig_cdi[..]);
    ci.sig_b64.clear(); ci.sig_b64.append(orig_sig[..]);
    var m8: u8[>..] = []; build_synthetic_elf64_cert_bin(text_b, j8[..], m8);
    if verify_binary_cert(m8[..], pol, out_ci, cerr) {
        err_out.append("self_test_cert_admit: M8 (negative GPU kernel counts) was NOT rejected");
        return false;
    }
    return true;
}
