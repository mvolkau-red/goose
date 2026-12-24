// Exhaustive integer matches over finite-width types (u8, i8, u16, i16) need no _ arm.
// Non-contiguous ranges that merge into the exact full domain are accepted too.

const MID_U8: u8 = 128;

fn bucket_u8(x: u8) -> i64 {
    match x {
        0..MID_U8 => 1,
        MID_U8..255, 255 => 2,
    }
}

fn bucket_u8_split(x: u8) -> i64 {
    // Non-adjacent arms whose union covers 0..=255.
    match x {
        0..10, 20..30 => 10,
        10..20, 30..255, 255 => 20,
    }
}

fn sign_i8(x: i8) -> i64 {
    match x {
        -128..0 => -1,
        0 => 0,
        1..127, 127 => 1,
    }
}

fn half_u16(x: u16) -> i64 {
    match x {
        0..32768 => 0,
        32768..65535, 65535 => 1,
    }
}

fn sign_i16(x: i16) -> i64 {
    match x {
        -32768..0 => -1,
        0..32767, 32767 => 1,
    }
}

fn ret_every_arm(x: u8) -> i64 {
    match x {
        0..100 => { return 1; },
        100..200 => { return 2; },
        200..255, 255 => { return 3; },
    }
}

fn main() {
    print(bucket_u8(0), " ", bucket_u8(127), " ", bucket_u8(128), " ", bucket_u8(255));
    print(bucket_u8_split(5), " ", bucket_u8_split(15), " ", bucket_u8_split(25), " ", bucket_u8_split(255));
    print(sign_i8(-128), " ", sign_i8(-1), " ", sign_i8(0), " ", sign_i8(1), " ", sign_i8(127));
    print(half_u16(0), " ", half_u16(32767), " ", half_u16(32768), " ", half_u16(65535));
    print(sign_i16(-32768), " ", sign_i16(-1), " ", sign_i16(0), " ", sign_i16(32767));
    print(ret_every_arm(0), " ", ret_every_arm(150), " ", ret_every_arm(255));
}
