// What a text format costs over the zero-copy path, for flat data (no references):
// an array of 100000 records, as DUST and JSON text through dust::read<T>/write<T> and
// json::read<T>/write<T> (both derived through derive.goose), against Goose's own image:
// to_bytes and from_bytes (a framing prefix, a verifier walk and a copy), and a memcpy of
// the flat image (append(bytes_of(a)) onto a buffer that has the room). ns per record, and
// MB/s of the bytes each moves (text bytes for the text formats, image bytes for the others).
//
//   goose bench/research/dust_flat.goose
import std;
import json;
import dust;
import derive;
import os;

struct rec { id: i64, qty: i32, flags: u16, ok: bool, price: f64, weight: f64 }
fn ::read_value<F>(f: F&, v: rec&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: rec&) { derive::write_struct(f, v); }

// One row: ns is the total of `rounds` runs over `records` records of `bytes` in all.
fn row(what: u8[:], ns: i64, records: i64, rounds: i64, bytes: i64, base: i64) {
    let x = ns * 10 / base;
    print(what, ns / (records * rounds), "  ", bytes * rounds * 1000 / ns, "  ", x / 10, ".", x % 10);
}

fn main() {
    let n = 100000;
    let rounds = 20;
    var r = rng { 99 };
    var a: rec[>..] = [];
    for i in n {
        a.push(rec { rand_int(r, 1000000000), rand_int(r, 1000) as! i32, rand_int(r, 65536) as! u16, rand_int(r, 2) == 1,
                     rand_int(r, 100000) / 100.0, rand_int(r, 1000000) / 1000.0 });
    }
    var dtext: u8[>..] = [];
    dust::write(dtext, a);
    var jtext: u8[>..] = [];
    json::write(jtext, a);
    let image = a.to_bytes();
    let per = n * rounds;

    // The image's way in and out.
    var buf: u8[>..] = [];
    buf.append(bytes_of(a));
    buf.clear();
    var t0 = clock_ns();
    for k in rounds { buf.clear(); buf.append(bytes_of(a)); }
    let copy_ns = clock_ns() - t0;

    t0 = clock_ns();
    for k in rounds { buf.clear(); to_bytes(a, buf); }
    let to_ns = clock_ns() - t0;

    var back: rec[>..] = [];
    t0 = clock_ns();
    for k in rounds { back = from_bytes<rec[>..]>(image); }
    let from_ns = clock_ns() - t0;
    assert(back == a);

    // DUST and JSON text.
    var out: u8[>..] = [];
    t0 = clock_ns();
    for k in rounds { out.clear(); dust::write(out, a); }
    let dw_ns = clock_ns() - t0;
    assert(out == dtext);
    t0 = clock_ns();
    for k in rounds { let ok, msg = dust::read(dtext, back); assert(ok); }
    let dr_ns = clock_ns() - t0;
    assert(back == a);

    t0 = clock_ns();
    for k in rounds { out.clear(); json::write(out, a); }
    let jw_ns = clock_ns() - t0;
    t0 = clock_ns();
    for k in rounds { let ok, msg = json::read(jtext, back); assert(ok); }
    let jr_ns = clock_ns() - t0;
    assert(back == a);

    print("records: ", n, ", image ", image.len / n, " bytes each, DUST text ", dtext.len / n, ", JSON text ", jtext.len / n);
    // ns/record, MB/s of the bytes moved, and the time as a multiple of the memcpy's
    print("                      ns/record  MB/s  x memcpy");
    row("memcpy of the image   ", copy_ns, n, rounds, image.len, copy_ns);
    row("to_bytes              ", to_ns, n, rounds, image.len, copy_ns);
    row("from_bytes            ", from_ns, n, rounds, image.len, copy_ns);
    row("dust::write           ", dw_ns, n, rounds, dtext.len, copy_ns);
    row("dust::read            ", dr_ns, n, rounds, dtext.len, copy_ns);
    row("json::write           ", jw_ns, n, rounds, jtext.len, copy_ns);
    row("json::read            ", jr_ns, n, rounds, jtext.len, copy_ns);
}
