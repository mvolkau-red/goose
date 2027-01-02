// Step 5 match upgrades:
// 1. `..=` inclusive integer ranges (including top-of-type `0..=255` exhaustiveness).
// 2. `if` guards on integer, enum, and string arms (fall-through + narrowing).
// 3. Zero-copy string literal and `{capture}` patterns on `const u8[:]` / `u8[:]`.

enum Packet {
    Ping { id: i64 },
    Data { len: i64, urgent: bool },
    Close,
}

// Exhaustive u8 match using `..=` all the way to 255 — no `_` needed!
fn classify_u8(b: u8) -> i64
    ensures result >= 0 && result <= 3
{
    match b {
        0..=9 => 0,
        10..=127 => 1,
        128..=254 => 2,
        255 => 3,
    }
}

// Exhaustive i8 match covering -128..=127 with `..=` and a guarded arm before fallback.
fn score_i8(x: i8) -> i64 {
    match x {
        -128..=-1 if x % 2 == 0 => -2,
        -128..=-1 => -1,
        0 => 0,
        1..=127 if x > 100 => 2,
        1..=127 => 1,
    }
}

// Guarded enum match with payload binder and fall-through to next arm for same variant.
fn packet_prio(p: Packet) -> i64 {
    match p {
        Data d if d.urgent && d.len > 0 => 100 + d.len,
        Data d if d.len == 0 => 0,
        Data d => d.len,
        Ping g if g.id < 0 => -1,
        Ping g => g.id,
        Close => -99,
    }
}

// Guarded wildcard `_ if cond` falling through to final `_`.
fn parity_bucket(n: i64) -> i64 {
    match n {
        0 => 0,
        _ if n > 0 && n % 2 == 0 => 2,
        _ if n > 0 => 1,
        _ => -1,
    }
}

// Zero-copy string literal and `{capture}` match returning slices into `req`.
fn route_path(req: const u8[:]) -> const u8[:] {
    match req {
        "PING" => "pong",
        "QUIT", "EXIT" => "bye",
        "GET {path} HTTP/{ver}" if ver == "1.1" => path,
        "GET {path} HTTP/{ver}" => "old-http",
        "POST {path}" => path,
        "{" => "lbrace",
        "{{lit}}" => "escaped",
        _ => "unknown",
    }
}

fn split_kv(line: const u8[:]) -> const u8[:], const u8[:] {
    match line {
        "{key}={val}" => { return key, val; },
        _ => { return "", ""; },
    }
}

fn main() {
    print(classify_u8(0), " ", classify_u8(9), " ", classify_u8(10), " ",
          classify_u8(254), " ", classify_u8(255));
    print(score_i8(-128), " ", score_i8(-3), " ", score_i8(0), " ",
          score_i8(50), " ", score_i8(127));
    print(packet_prio(Packet.Data { len: 10, urgent: true }), " ",
          packet_prio(Packet.Data { len: 0, urgent: true }), " ",
          packet_prio(Packet.Data { len: 7, urgent: false }), " ",
          packet_prio(Packet.Ping { id: -5 }), " ",
          packet_prio(Packet.Ping { id: 9 }), " ",
          packet_prio(Packet.Close));
    print(parity_bucket(0), " ", parity_bucket(4), " ", parity_bucket(5), " ", parity_bucket(-2));
    print(route_path("PING"), " ", route_path("EXIT"), " ",
          route_path("GET /api/v1 HTTP/1.1"), " ",
          route_path("GET /old HTTP/1.0"), " ",
          route_path("POST /submit"), " ",
          route_path("{"), " ", route_path("{lit}"), " ", route_path("NOPE"));
    let k, v = split_kv("host=localhost:8080");
    print(k, " -> ", v);
    // Guarded Z3 contract proof: `..=` range + guard narrowing.
    let x: u8 = 200;
    let r = classify_u8(x);
    assert(r == 2);
}
