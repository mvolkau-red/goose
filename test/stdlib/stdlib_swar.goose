// runtime-debug: stdlib/swar.goose and saturating arithmetic (add_sat/sub_sat)
// verified against scalar byte/nibble/u16 oracles.
import std;
import swar;

fn xs64(s: u64&) -> u64 { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }

fn main() {
    var seed: u64 = 0xCAFEBABE12345678;
    var ok = true;
    for step in 5000 {
        let a = xs64(seed);
        let b = xs64(seed);
        let eq = swar::eq8(a, b);
        let ge = swar::ge8(a, b);
        let lt = swar::lt8(a, b);
        let gt = swar::gt8(a, b);
        let le = swar::le8(a, b);
        let addw = swar::add8_wrap(a, b);
        let subw = swar::sub8_wrap(a, b);
        let sel = swar::select8(ge, a, b);
        let comp = swar::compress_msb8(eq);
        let am = a & ~swar::H8;
        let bm = b & ~swar::H8;
        let ge_fast = swar::ge8_msb_off(am, bm);
        for k in 8 {
            let sh = (k * 8) as! u64;
            let ak = (a >> sh) & 255;
            let bk = (b >> sh) & 255;
            if (((eq >> (sh + 7)) & 1) == 1) != (ak == bk) { ok = false; }
            if (((ge >> (sh + 7)) & 1) == 1) != (ak >= bk) { ok = false; }
            if (((lt >> (sh + 7)) & 1) == 1) != (ak < bk) { ok = false; }
            if (((gt >> (sh + 7)) & 1) == 1) != (ak > bk) { ok = false; }
            if (((le >> (sh + 7)) & 1) == 1) != (ak <= bk) { ok = false; }
            if ((addw >> sh) & 255) != ((ak + bk) & 255) { ok = false; }
            if ((subw >> sh) & 255) != ((ak - bk) & 255) { ok = false; }
            if ((sel >> sh) & 255) != (if ak >= bk { ak } else { bk }) { ok = false; }
            if (((comp >> (k as! u64)) & 1) == 1) != (ak == bk) { ok = false; }
            if (((ge_fast >> (sh + 7)) & 1) == 1) != ((ak & 127) >= (bk & 127)) { ok = false; }
        }
        let eq4 = swar::eq4(a, b);
        let ge4 = swar::ge4_msb_off(a & ~swar::H4, b & ~swar::H4);
        for k in 16 {
            let sh = (k * 4) as! u64;
            let ak = (a >> sh) & 15;
            let bk = (b >> sh) & 15;
            if (((eq4 >> (sh + 3)) & 1) == 1) != (ak == bk) { ok = false; }
            if (((ge4 >> (sh + 3)) & 1) == 1) != ((ak & 7) >= (bk & 7)) { ok = false; }
        }
        let eq16 = swar::eq16(a, b);
        for k in 4 {
            let sh = (k * 16) as! u64;
            if (((eq16 >> (sh + 15)) & 1) == 1) != (((a >> sh) & 65535) == ((b >> sh) & 65535)) { ok = false; }
        }
    }
    // in_range8 on ASCII digits + first_lane8
    let word = load_le64("ab34ef9z", 0);
    let dig = swar::in_range8(word, '0', '9');
    print(ok, " ", swar::compress_msb8(dig), " ", swar::first_lane8(dig));

    // Saturating arithmetic edge cases
    let u64_max: u64 = 0xFFFFFFFFFFFFFFFF;
    let i64_max: i64 = 9223372036854775807;
    let i64_min: i64 = -9223372036854775807 - 1;
    let sat_ok = add_sat(200 as! u8, 100 as! u8) == 255
        && sub_sat(10 as! u8, 50 as! u8) == 0
        && add_sat(20 as! u8, 30 as! u8) == 50
        && sub_sat(50 as! u8, 20 as! u8) == 30
        && add_sat(u64_max - 5, 10) == u64_max
        && sub_sat(5 as! u64, 10) == 0
        && add_sat(100 as! i8, 50 as! i8) == 127
        && add_sat(-100 as! i8, -50 as! i8) == -128
        && sub_sat(-100 as! i8, 50 as! i8) == -128
        && sub_sat(100 as! i8, -50 as! i8) == 127
        && add_sat(i64_max - 3, 10) == i64_max
        && add_sat(i64_min + 3, -10) == i64_min
        && sub_sat(i64_min + 3, 10) == i64_min
        && sub_sat(i64_max - 3, -10) == i64_max
        && add_sat(-10, 25) == 15
        && sub_sat(10, 25) == -15;
    print(sat_ok);
}
