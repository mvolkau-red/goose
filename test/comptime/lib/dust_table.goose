// A table read from DUST text by a #run (docs/stdlib.md, dust): the generator is the reader.
import std;
import dust;
import derive;

struct Rec { id: i64, qty: i32, ok: bool, price: f64 }
fn ::read_value<F>(f: F&, v: Rec&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: Rec&) { derive::write_struct(f, v); }

// The records of `text`, a DUST array of maps, aborting at the first error (a #run that aborts is a
// compile error at the directive, and the message names the path and the byte).
fn load(text: u8[:]) -> Rec[>..] {
    var rows: Rec[>..] = [];
    let ok, msg = dust::read(text, rows);
    if !ok { abort(msg); }
    return rows;
}
