// error: pure fn exists is not pure: calls file_exists
// error: is the extern fn file_exists, not declared pure
import os;
pure fn exists(path: const u8[:]) -> bool { file_exists(path) }
fn main() { print(exists("x")); }
