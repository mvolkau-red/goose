// error: expected a value of type i32, got const u8[:]
fn f() -> i32 = "f";
fn main() { let _ = f(); }
