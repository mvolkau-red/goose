// runtime-debug: json::read<T> and json::write<T> (stdlib/json.goose), the
// derived reader and writer over fields<T> and variants<E>: random documents
// of every number type, a bool, an enum and an array of structs written, read
// back and written again, which must give the same value and the same text;
// the text of an enum and of a struct; keys the type does not have, and
// fields the text leaves out; strings with escapes; every kind of malformed
// text, with its error; and random damage to valid text, which must end in an
// error or a value, never an abort.
import std;
import json;

enum shape { dot, circle { r: i64 }, rect { w: i32, h: f64 } }
fn read_value(f: json::Json&, v: shape&) { json::read_enum(f, v); }
fn write_value(out: u8[>..]&, v: shape&) { json::write_enum(out, v); }

struct cell { a: i8, b: i16, c: i32, d: i64, e: u8, f: u16, g: u32, h: u64, x: f32, y: f64, ok: bool, s: shape }
fn read_value(f: json::Json&, v: cell&) { json::read_struct(f, v); }
fn write_value(out: u8[>..]&, v: cell&) { json::write_struct(out, v); }

struct table { id: i64, cells: cell[>..] }
fn read_value(f: json::Json&, v: table&) { json::read_struct(f, v); }
fn write_value(out: u8[>..]&, v: table&) { json::write_struct(out, v); }

struct named { n: i64, name: u8[>..] }
fn read_value(f: json::Json&, v: named&) { json::read_struct(f, v); }
fn write_value(out: u8[>..]&, v: named&) { json::write_struct(out, v); }

fn random_cell(r: rng&) -> cell {
    let scale = if rand_int(r, 4) == 0 { 1.0e290 } else { 1.0 };
    var s: shape = shape.dot;
    let k = rand_int(r, 3);
    if k == 1 { s = shape.circle { rand_u64(r) as! i64 }; }
    if k == 2 { s = shape.rect { rand_u64(r) as! i32, (rand_flt(r) - 0.5) * 1000.0 }; }
    return cell {
        rand_u64(r) as! i8, rand_u64(r) as! i16, rand_u64(r) as! i32, rand_u64(r) as! i64,
        rand_u64(r) as! u8, rand_u64(r) as! u16, rand_u64(r) as! u32, rand_u64(r) >> 1,
        rand_f32(r) * 100.0 - 50.0, (rand_flt(r) - 0.5) * scale, rand_int(r, 2) == 1, s };
}

fn random_table(r: rng&, t: table&) {
    t.id = rand_u64(r) as! i64;
    t.cells.clear();
    for i in rand_int(r, 6) { t.cells.push(random_cell(r)); }
}

// Whether the text reads into a table, and the text it makes written again.
fn reread(text: u8[:], t: table&, again: u8[>..]&) -> bool {
    let ok, msg = json::read(text, t);
    again.clear();
    if ok { json::write(again, t); }
    return ok;
}

// What reading text into a `named` gives: its error, or its fields.
fn show(text: u8[:]) {
    var v = named { 7, [] };
    let ok, msg = json::read(text, v);
    if ok { print("ok ", v.n, " [", v.name, "] ", v.name.len); } else { print(msg); }
}

fn main() {
    var r = rng { 12345 };
    var failed = 0;

    // Random tables: write, read, write again.
    var t = table { 0, [] };
    var back = table { 0, [] };
    var text: u8[>..] = [];
    var again: u8[>..] = [];
    var cells = 0;
    for i in 400 {
        random_table(r, t);
        text.clear();
        json::write(text, t);
        if !reread(text, back, again) || again != text || back.id != t.id || back.cells.len != t.cells.len {
            failed += 1;
            continue;
        }
        for c, k in t.cells { if c != back.cells[k] { failed += 1; } }
        cells += t.cells.len;
    }
    print("roundtrips failed: ", failed, " of 400 tables, ", cells, " cells");

    // The text of an enum and of a struct.
    var out: u8[>..] = [];
    var s: shape = shape.circle { 3 };
    json::write(out, s);
    out.push(' ');
    s = shape.dot;
    json::write(out, s);
    out.push(' ');
    s = shape.rect { 2, 0.5 };
    json::write(out, s);
    print(out);
    var n = named { 1, [] };
    n.name.append("a\"b\\c\n\x01");
    out.clear();
    json::write(out, n);
    print(out);
    var m = named { 0, [] };
    let ok, msg = json::read(out, m);
    print(ok, " ", m.n, " ", m.name == n.name);

    // A key the type has not, in any depth; a field the text leaves out keeps its value.
    show("{\"zzz\": [1, {\"a\": [true, null]}], \"n\": 5, \"name\": \"x\"}");
    show("{\"name\": \"\\u0041\\n\"}");
    show("{ \"n\" : 9 }");
    show("  {\"n\":1,\"name\":\"\\ud83d\\ude00\"}  ");

    // Malformed text, and text of the wrong shape: an error naming the byte.
    show("{\"n\": 1.5}");
    show("{\"n\": \"1\"}");
    show("{\"n\": 1, \"name\": 2}");
    show("{\"n\": 1,}");
    show("{\"n\": 1} x");
    show("{\"n\": 1");
    show("[1]");
    show("");
    show("{\"name\": \"a\\q\"}");
    show("{\"n\": 99999999999999999999}");
    var c = cell { 0, 0, 0, 0, 0, 0, 0, 0, 0.0, 0.0, false, shape.dot };
    for text2 in ["{\"a\": 128}", "{\"a\": -129}", "{\"e\": -1}", "{\"f\": 65536}", "{\"g\": 4294967296}",
                  "{\"c\": 2147483648}", "{\"h\": -1}", "{\"a\": 127, \"e\": 255, \"c\": -2147483648}"] {
        let ok2, msg2 = json::read(text2, c);
        print(if ok2 { "fits" } else { msg2 });
    }
    for text2 in ["{\"s\": \"circle\"}", "{\"s\": \"square\"}", "{\"s\": {\"rect\": {\"w\": 1}}}",
                  "{\"s\": {\"circle\": {\"r\": 2}, \"x\": 1}}", "{\"s\": 4}", "{\"s\": {\"dot\": {}}}"] {
        let ok2, msg2 = json::read(text2, c);
        print(if ok2 { "ok" } else { msg2 });
    }

    // Random damage to valid text: a byte changed, one dropped, or the end cut.
    var okcount = 0;
    var errcount = 0;
    for i in 3000 {
        random_table(r, t);
        text.clear();
        json::write(text, t);
        let at = rand_int(r, text.len);
        let how = rand_int(r, 3);
        if how == 0 { text[at] = (rand_u64(r) % 128) as! u8; }
        else if how == 1 { text.pop_n(text.len - at); }
        else { for j in at..text.len - 1 { text[j] = text[j + 1]; } text.pop(); }
        if reread(text, back, again) {
            okcount += 1;
            // What was read writes out as text that reads back the same.
            var third: u8[>..] = [];
            var check = table { 0, [] };
            if !reread(again, check, third) || third != again { failed += 1; }
        } else { errcount += 1; }
    }
    print("damaged texts: ", okcount, " still read, ", errcount, " errors, unstable: ", failed);
}
