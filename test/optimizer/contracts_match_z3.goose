// Z3 MatchExpr modeling with exact first-match complement narrowing (Step 3):
//   - exhaustive integer match (u8) without _
//   - wildcard _ carrying the complement of all prior arms
//   - early-returning arm narrowing the post-match state
//   - statement match mutating locals and array lengths
//   - enum match proving postconditions and length invariants across arms
//   - EnsureResult literal return coercion on u8 + mixed-width widening in Z3

enum Op { Inc, Dec, Reset }

fn classify_byte(b: u8) -> u8
    ensures result >= 1 && result <= 3                                                        // contract:proved
    ensures (b < 10 && result == 1) || (b >= 10 && b < 100 && result == 2) || (b >= 100 && result == 3) // contract:proved
{
    match b {
        0..10 => 1,
        10..100 => 2,
        100..255, 255 => 3,
    }
}

fn outside_0_20(y: i64) -> i64
    requires y < 0 || y >= 20                                                                 // contract:proved
    ensures result == 30                                                                      // contract:proved
{
    30
}

fn complement_wild(x: i64) -> i64
    ensures result >= 10 && result <= 30                                                      // contract:proved
{
    match x {
        0..10 => 10,
        10..20 => 20,
        _ => outside_0_20(x),
    }
}

fn arm_returns_narrow(x: i64) -> i64
    ensures result == 0 || x < 0 || x >= 10                                                   // contract:proved
{
    match x {
        0..10 => { return 0; },
        _ => {},
    }
    if x < 0 || x >= 10 { return 1; }
    2
}

fn stmt_match_mut(x: u8) -> i64
    ensures result >= 1 && result <= 4                                                        // contract:proved
{
    var r: i64 = 0;
    match x {
        0..64 => { r = 1; },
        64..128 => { r = 2; },
        128..192 => { r = 3; },
        192..255, 255 => { r = 4; },
    }
    r
}

fn enum_match_value(op: Op) -> i64
    ensures result >= 1 && result <= 3                                                        // contract:proved
{
    match op {
        Inc => 1,
        Dec => 2,
        Reset => 3,
    }
}

fn enum_match_push(xs: i64[>..]& , op: Op)
    ensures xs.len == old(xs.len) + 1                                                         // contract:proved
{
    match op {
        Inc => { xs.push(1); },
        Dec => { xs.push(-1); },
        Reset => { xs.push(0); },
    };
}

// Literal `return 255;` in a `-> u8` function with `ensures` (EnsureResult coercion)
// plus mixed-width `u8 == u64` comparison proved directly by Z3.
fn add_sat_u8_lit(a: u8, b: u8) -> u8
    ensures result == (if (a as u64) + b > 255 { 255 } else { (a as u64) + b })               // contract:proved
{
    let s: u8 = a + b;
    if s < a { return 255; }
    s
}

fn main() {
    var xs: i64[>..] = [];
    enum_match_push(xs, Op.Inc);
    enum_match_push(xs, Op.Dec);
    enum_match_push(xs, Op.Reset);
    print(classify_byte(0), " ", classify_byte(50), " ", classify_byte(255));
    print(complement_wild(5), " ", complement_wild(15), " ", complement_wild(-1), " ", complement_wild(25));
    print(arm_returns_narrow(5), " ", arm_returns_narrow(20));
    print(stmt_match_mut(0), " ", stmt_match_mut(100), " ", stmt_match_mut(255));
    print(enum_match_value(Op.Inc), " ", enum_match_value(Op.Dec), " ", enum_match_value(Op.Reset), " ", xs.len);
    print(add_sat_u8_lit(200, 100), " ", add_sat_u8_lit(10, 20));
}
