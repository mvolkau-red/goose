// Z3 bitvector proofs for stdlib/swar.goose and saturating arithmetic (add_sat/sub_sat).
// Every kernel is proven across all 64-bit inputs and every lane index k at compile time.
import os;
import std;
import swar;

fn proof_eq8(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> (8 * k + 7)) & 1) == (if ((a >> (8 * k)) & 255) == ((b >> (8 * k)) & 255) { 1 } else { 0 })   // contract:proved
{
    let d = a ^ b;
    return swar::H8 & ~(d | ((d | swar::H8) - swar::L8));
}

fn proof_eq4(a: u64, b: u64, k: u64) -> u64
    requires k < 16
    ensures ((result >> (4 * k + 3)) & 1) == (if ((a >> (4 * k)) & 15) == ((b >> (4 * k)) & 15) { 1 } else { 0 })     // contract:proved
{
    let d = a ^ b;
    return swar::H4 & ~(d | ((d | swar::H4) - swar::L4));
}

fn proof_eq16(a: u64, b: u64, k: u64) -> u64
    requires k < 4
    ensures ((result >> (16 * k + 15)) & 1) == (if ((a >> (16 * k)) & 65535) == ((b >> (16 * k)) & 65535) { 1 } else { 0 })   // contract:proved
{
    let d = a ^ b;
    return swar::H16 & ~(d | ((d | swar::H16) - swar::L16));
}

fn proof_ge8_msb_off(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    requires (a & swar::H8) == 0 && (b & swar::H8) == 0
    ensures ((result >> (8 * k + 7)) & 1) == (if ((a >> (8 * k)) & 127) >= ((b >> (8 * k)) & 127) { 1 } else { 0 })   // contract:proved
{
    return swar::H8 & ((swar::H8 | a) - b);
}

fn proof_ge8(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> (8 * k + 7)) & 1) == (if ((a >> (8 * k)) & 255) >= ((b >> (8 * k)) & 255) { 1 } else { 0 })   // contract:proved
{
    let z = (a | swar::H8) - (b & ~swar::H8);
    let lt = swar::H8 & ~((a | ~b) & (~b | z) & (a | z));
    return swar::H8 ^ lt;
}

fn proof_msb_to_mask8(b: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> (8 * k)) & 255) == (if ((b >> (8 * k + 7)) & 1) == 1 { 255 } else { 0 })                      // contract:proved
{
    let h = b & swar::H8;
    return (h - (h >> 7)) | h;
}

fn proof_add8_wrap(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> (8 * k)) & 255) == ((((a >> (8 * k)) & 255) + ((b >> (8 * k)) & 255)) & 255)                  // contract:proved
{
    return ((a & ~swar::H8) + (b & ~swar::H8)) ^ ((a ^ b) & swar::H8);
}

fn proof_sub8_wrap(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> (8 * k)) & 255) == ((((a >> (8 * k)) & 255) - ((b >> (8 * k)) & 255)) & 255)                  // contract:proved
{
    return ((a | swar::H8) - (b & ~swar::H8)) ^ ((a ^ ~b) & swar::H8);
}

fn proof_compress_msb8(m: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> k) & 1) == ((m >> (8 * k + 7)) & 1)                                                           // contract:proved
{
    return (((m & swar::H8) >> 7) * 0x0102040810204080) >> 56;
}

fn proof_add_sat_u8(a: u8, b: u8) -> u8
    ensures (a + b < a && result == 255) || (a + b >= a && result == a + b)                                           // contract:proved
{
    let s = a + b;
    if s < a { return 255; }
    return s;
}

fn proof_sub_sat_u8(a: u8, b: u8) -> u8
    ensures (a <= b && result == 0) || (a > b && result + b == a)                                                     // contract:proved
{
    if a <= b { return 0; }
    return a - b;
}

fn main() {
    var x: u64 = 0x0102030405060708;
    var y: u64 = 0x0100030005000700;
    let r = proof_eq8(x, y, 0)
        ^ proof_eq4(x, y, 1)
        ^ proof_eq16(x, y, 2)
        ^ proof_ge8_msb_off(x & ~swar::H8, y & ~swar::H8, 3)
        ^ proof_ge8(x, y, 4)
        ^ proof_msb_to_mask8(x, 5)
        ^ proof_add8_wrap(x, y, 6)
        ^ proof_sub8_wrap(x, y, 7)
        ^ proof_compress_msb8(x, 0);
    let z: u8 = (arg_count() - 1) as u8;
    print(r > 0, " ", proof_add_sat_u8(200 + z, 100 + z), " ", proof_sub_sat_u8(10 + z, 50 + z));
}
