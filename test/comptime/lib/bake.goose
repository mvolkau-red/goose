// Generators whose results are values, for `#run f(args)` (docs/goose_spec.md 11.4): the compiler
// bakes what they return as static data. Each is an ordinary function.
import std;
import comptime;

struct Entry { id: i32, weight: f64, ok: bool }

fn squares(n: i64) -> u32[>..] {
    var t: u32[>..] = [];
    for i in 0..n { t.push((i * i) as u32); }
    return t;
}

fn entries(n: i64) -> Entry[>..] {
    var t: Entry[>..] = [];
    for i in 0..n { t.push(Entry { id: i as i32, weight: i * 0.5, ok: i % 3 == 0 }); }
    return t;
}

fn first_entry() -> Entry { return Entry { id: 7, weight: 2.25, ok: true }; }

fn grid() -> i32[4] { return [10, 20, 30, 40]; }

fn word(w: u8[:], n: i64) -> u8[>..] { return str(w, n); }

fn answer() -> i64 { return 42; }

fn ratio() -> f64 { return 0.125; }

fn nothing() -> u32[>..] {
    var t: u32[>..] = [];
    return t;
}

// `a = b + c;` for the statements a #insert #run puts in a function body.
fn make_sum(a: u8[:], b: u8[:], c: u8[:]) {
    var out: u8[>..] = [];
    format(out, "let ", a, " = ", b, " + ", c, ";\n");
    emit(out);
}

fn make_expr(n: i64) {
    var out: u8[>..] = [];
    format(out, "(", n, " * ", n, ")");
    emit(out);
}

fn aborts() -> i64 {
    abort("the table cannot be made");
    return 0;
}
