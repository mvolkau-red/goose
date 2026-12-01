// runtime-debug: trim_memory gives back the pages a columns array's columns do
// not use, column by column, and keeps the rows it has, through the frames that
// hold it (spec 1.2, C.2).
import std;
import os;

columns struct Row { a: i64, b: u8, c: f64 }

fn check(xs: Row[>..<]&, n: i64) -> bool {
    var ok = xs.len == n;
    for i in n { if xs.a[i] != i * 3 || xs.b[i] != (i % 200) as u8 || xs.c[i] != i * 0.25 { ok = false; } }
    return ok;
}

fn trim_inside(xs: Row[>..<]&) {
    trim_memory();
}

var global_rows: Row[>..<] = [];

fn main() {
    var xs: Row[>..<] = [];
    for i in 200000 { xs.push(Row { i * 3, (i % 200) as u8, i * 0.25 }); }
    print(check(xs, 200000));
    xs.resize(1000);                // most of the pages of every column are unused now
    print(trim_memory());           // true when the OS took them back
    print(check(xs, 1000));
    trim_inside(xs);                // from a frame below the array's
    print(check(xs, 1000));
    for i in 1000..150000 { xs.push(Row { i * 3, (i % 200) as u8, i * 0.25 }); }   // the discarded pages read back as zeros and are written again
    print(check(xs, 150000));
    for i in 50000 { global_rows.push(Row { i * 3, (i % 200) as u8, i * 0.25 }); }
    global_rows.resize(500);
    trim_memory();
    print(check(global_rows, 500));
    xs.clear();
    trim_memory();
    for i in 10 { xs.push(Row { i * 3, (i % 200) as u8, i * 0.25 }); }
    print(check(xs, 10));
}
