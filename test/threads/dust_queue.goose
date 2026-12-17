// runtime-debug: a value decoded once from DUST text is a flat image, and crossing a thread is a
// copy of it: the parser runs in main alone, and the worker is handed the batch through the
// queue and sums it where it lies. The image of the decoded rows is also what to_bytes writes and
// from_bytes loads, so it can be kept in a file or sent as bytes with no text at all, and the text
// of a loaded copy is the text it came from.
import std;
import dust;
import derive;

struct rec { id: i64, qty: i32, ok: bool, price: f64 }
fn ::read_value<F>(f: F&, v: rec&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: rec&) { derive::write_struct(f, v); }

// One flat value: a count and the rows, a growable being a struct's last field.
struct batch { n: i64, rows: rec[>..] }
fn ::read_value<F>(f: F&, v: batch&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: batch&) { derive::write_struct(f, v); }

struct total { n: i64, sum: f64, paid: i64 }

// No dust here: the worker uses the batch as the queue delivers it.
thread_fn worker() {
    let b = qget<batch>();
    var t = total { b.rows.len, 0.0, 0 };
    for r in b.rows {
        t.sum += r.price * r.qty;
        if r.ok { t.paid++; }
    }
    qput(t);
}

fn main() {
    let text = "{n 4 rows [{id 1 qty 2 ok true price 1.5} {id 2 qty 1 ok false price 10.25} {id 3 qty 4 ok true price 0.5} {id 4 qty 0 ok true price 99.0}]}";
    var b = batch { 0, [] };
    let ok, msg = dust::read(text, b);
    assert(ok);
    print(b.n, " ", b.rows.len);

    qput(b);
    let id = thread_spawn(worker);
    let t = qget<total>();
    thread_wait(id);
    print(t.n, " ", t.sum, " ", t.paid);

    // The image: written, loaded, and written as text again, with no step between that reads text.
    let image = b.rows.to_bytes();
    let back, valid = from_bytes<rec[>..]>(image);
    print(valid, " ", back == b.rows, " ", image.len, " ", bytes_of(b.rows).len);
    var again = batch { b.n, copy(back) };
    var out: u8[>..] = [];
    dust::write(out, again);
    print(out);
    var corrupt = copy(image);
    corrupt.pop();
    let bad, valid2 = from_bytes<rec[>..]>(corrupt);
    print(valid2, " ", bad.len);
}
