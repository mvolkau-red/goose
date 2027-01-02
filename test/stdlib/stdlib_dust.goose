// runtime-debug: dust (stdlib/dust.goose), the notation and its reader and writer. Random
// JSON documents, with strings of every awkward kind, go through the tree to DUST (compact
// and pretty), back to the tree, to JSON and back, and must come out the same text each
// time; tags, variables and temporary ids; the layout rules and the errors of the parser;
// dust::read<T> and dust::write<T> on random typed values, which must read back equal; the
// path in an error; unknown members, an error or skipped; stable tag spellings; and random
// damage to valid text, which must end in an error or a value, never an abort.
import std;
import json;
import dust;
import derive;

// --- random documents --------------------------------------------------------------

let PIECES = ["a", "Z", "0", "-", ".", " ", "\t", "\n", "\"", "\\", "{", "}", "[", "]", "#", "?", "_", "/", "//", "é", "😀", "\x01", "'", ":", ",", "e5", "x y"];
let WORDS = ["", "null", "true", "false", "12", "-3", "1.5", "1e5", "007", "-", "NaN", "//x", "?x", "#_ada", "#tag", "a b", "http://x", "{", "ok"];

fn random_text(r: rng&, out: u8[>..]&) {
    if rand_int(r, 3) == 0 { out.append(WORDS[rand_int(r, WORDS.len)]); return; }
    for i in rand_int(r, 6) { out.append(PIECES[rand_int(r, PIECES.len)]); }
}

fn random_string(r: rng&, out: u8[>..]&) {
    var s: u8[>..] = [];
    random_text(r, s);
    json::format_string(out, s);
}

fn random_key(r: rng&, out: u8[>..]&, tag: bool) {
    var s: u8[>..] = [];
    if tag { s.append("#"); }
    random_text(r, s);
    json::format_key(out, s);
}

// A random JSON value, as the compact text json writes it.
recursive fn random_json(r: rng&, out: u8[>..]&, depth: i64) {
    let k = rand_int(r, if depth >= 4 { 6 } else { 9 });
    if k == 0 { out.append("null"); }
    else if k == 1 { json::format_bool(out, rand_int(r, 2) == 1); }
    else if k == 2 { json::format_int(out, (rand_u64(r) as! i64) >> rand_int(r, 64)); }
    else if k == 3 { json::format_number(out, (rand_flt(r) - 0.5) * (if rand_int(r, 4) == 0 { 1.0e290 } else { 1000.0 })); }
    else if k == 4 || k == 5 { random_string(r, out); }
    else if k == 6 {
        out.push('[');
        let n = rand_int(r, 5);
        for i in n { if i > 0 { out.push(','); } random_json(r, out, depth + 1); }
        out.push(']');
    } else {
        out.push('{');
        let n = if k == 8 { 1 } else { rand_int(r, 5) };
        for i in n {
            if i > 0 { out.push(','); }
            random_key(r, out, k == 8);
            random_json(r, out, depth + 1);
        }
        out.push('}');
    }
}

// The compact DUST of a tree parsed from DUST text, or the error.
fn compact(text: u8[:], out: u8[>..]&, layout: dust::Layout) -> bool {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, msg = dust::parse(text, doc, decoded);
    guard root else { return false; }
    dust::write_tree(out, root, layout);
    return true;
}

fn tree_properties() {
    var r = rng { 777 };
    var failed = 0;
    var bytes = 0;
    var tags = 0;
    for i in 1500 {
        var j: u8[>..] = [];
        random_json(r, j, 0);
        bytes += j.len;
        // JSON -> DUST (compact, pretty) -> JSON
        var d: u8[>..] = [];
        var p: u8[>..] = [];
        let ok1, m1 = dust::from_json(d, j, false);
        let ok2, m2 = dust::from_json(p, j, true);
        var j2: u8[>..] = [];
        let ok3, m3 = dust::to_json(j2, d);
        var j3: u8[>..] = [];
        let ok4, m4 = dust::to_json(j3, p);
        if !ok1 || !ok2 || !ok3 || !ok4 || j2 != j || j3 != j { failed += 1; print("json: ", j, " dust: ", d, " back: ", j2); continue; }
        // DUST -> tree -> DUST: the same text again, in either layout
        var d2: u8[>..] = [];
        var p2: u8[>..] = [];
        var d3: u8[>..] = [];
        if !compact(d, d2, dust::Layout.Compact) || !compact(p, p2, dust::Layout.Pretty) || !compact(p, d3, dust::Layout.Compact)
           || d2 != d || p2 != p || d3 != d { failed += 1; print("dust: ", d, "\n again: ", d2, "\n pretty: ", p, "\n again: ", p2); }
        if dust::is_tag(null) { failed += 1; }
        for c in d { if c == '#' { tags++; break; } }
    }
    print("trees: ", failed, " failed of 1500, ", if bytes > 100000 { "many" } else { "few" }, " bytes, ", if tags > 100 { "tags seen" } else { "no tags" });

    // Random damage to valid DUST: a byte changed, one dropped, or the end cut. What parses
    // writes back as text that parses to the same.
    var okcount = 0;
    var errcount = 0;
    var unstable = 0;
    for i in 4000 {
        var j: u8[>..] = [];
        random_json(r, j, 0);
        var d: u8[>..] = [];
        dust::from_json(d, j, rand_int(r, 2) == 1);
        let at = rand_int(r, d.len);
        let how = rand_int(r, 3);
        if how == 0 { d[at] = (rand_u64(r) % 128) as! u8; }
        else if how == 1 { d.pop_n(d.len - at); }
        else { for k in at..d.len - 1 { d[k] = d[k + 1]; } d.pop(); }
        var a: u8[>..] = [];
        if compact(d, a, dust::Layout.Compact) {
            okcount += 1;
            var b: u8[>..] = [];
            if !compact(a, b, dust::Layout.Compact) || b != a { unstable += 1; }
        } else { errcount += 1; }
    }
    print("damaged: ", if okcount > 100 { "many" } else { "few" }, " still parse, ", if errcount > 1000 { "many" } else { "few" }, " errors, unstable: ", unstable);
}

// --- the notation --------------------------------------------------------------------

fn show(text: u8[:]) {
    var out: u8[>..] = [];
    let ok, msg = dust::reformat(out, text, true);
    if ok { print(out); } else { print(msg); }
    var j: u8[>..] = [];
    let ok2, msg2 = dust::to_json(j, text);
    if ok2 { print(j); } else { print(msg2); }
}

fn notation() {
    show("{name Ada role engineer age 36}");
    show("{\n  name Ada // the name\n  age 36\n  tags [a 1 2.5 true null \"\" \"it's\" \"007\" 007 NaN]\n  link {#link #_ada}\n  who ?x\n  utc {#utc 1000}\n  deep {#shape {r 3 a [1 2]}}\n  e {}\n  a []\n}");
    show("[1 [2 3] {a {b c}} [{x 1} {x 2}]]");
    show("{a 1 b\n 2}");
    show("{\n a 1 b 2\n}");
    show("{a 1\n b 2}");
    show("{ a 1 b 2 } ");
    show("\"a\\nb\" ");
    show("// nothing but a comment");
    show("42 43");
    show("[1 2");
    show("{a}");
    show("{a 1 b}");
    show("{[1] 2}");
    show("]");
    show("{a \"x}");
    show("\"\\q\"");
    show("");
    show("-");
    show("{\"\" 1 \"a b\" 2 \"//c\" 3 \"x\\u0000y\" 4}");
    var d: u8[>..] = [];
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, msg = dust::parse("{#link #_ada}", doc, decoded);
    print(dust::is_tag(root), " ", dust::is_variable("?x"), " ", dust::is_variable("x"), " ", dust::is_temp_id("#_ada"), " ", dust::is_temp_id("#ada"));
}

// --- typed ---------------------------------------------------------------------------

enum shape { dot, circle { r: i64 }, rect { w: i32, h: f64 } }
// What is written is the program's own spelling, not the variant's name.
fn ::dust_tag(e: shape&) -> u8[:] { match e { dot => "dot", circle c => "circ", rect r => "rect" } }
fn ::read_value<F>(f: F&, v: shape&) { derive::read_enum(f, v); }
fn ::write_value<F>(f: F&, v: shape&) { derive::write_enum(f, v); }

struct cell { a: i8, b: i16, c: i32, d: i64, e: u8, f: u16, g: u32, h: u64, x: f32, y: f64, ok: bool, s: shape }
fn ::read_value<F>(f: F&, v: cell&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: cell&) { derive::write_struct(f, v); }

struct table { id: i64, cells: cell[>..] }
fn ::read_value<F>(f: F&, v: table&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: table&) { derive::write_struct(f, v); }

struct named { n: i64, name: u8[>..] }
fn ::read_value<F>(f: F&, v: named&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: named&) { derive::write_struct(f, v); }

struct user { id: i64, age: i64, score: f64 }
fn ::read_value<F>(f: F&, v: user&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: user&) { derive::write_struct(f, v); }

struct users { owner: i64, list: user[>..] }
fn ::read_value<F>(f: F&, v: users&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: users&) { derive::write_struct(f, v); }

struct db { version: i32, users: users }
fn ::read_value<F>(f: F&, v: db&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: db&) { derive::write_struct(f, v); }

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

fn reread(text: u8[:], t: table&, again: u8[>..]&) -> bool {
    let ok, msg = dust::read(text, t);
    again.clear();
    if ok { dust::write(again, t); }
    return ok;
}

fn name_of(text: u8[:]) {
    var nn = named { 0, [] };
    let ok, msg = dust::read(text, nn);
    if ok { print("ok [", nn.name, "]"); } else { print(msg); }
}

fn what(text: u8[:], skip: bool = false) {
    var d = db { 1, users { 1, [] } };
    let ok, msg = dust::read(text, d, skip);
    if ok { print("ok ", d.users.owner, " ", d.users.list.len, " ", d.version); } else { print(msg); }
}

fn typed() {
    var r = rng { 4242 };
    var failed = 0;
    var t = table { 0, [] };
    var back = table { 0, [] };
    var text: u8[>..] = [];
    var again: u8[>..] = [];
    var pretty: u8[>..] = [];
    var cells = 0;
    for i in 400 {
        random_table(r, t);
        text.clear();
        dust::write(text, t);
        if !reread(text, back, again) || again != text || back.id != t.id || back.cells.len != t.cells.len {
            failed += 1;
            continue;
        }
        for c, k in t.cells { if c != back.cells[k] { failed += 1; } }
        cells += t.cells.len;
        // The pretty layout reads back as the same value.
        pretty.clear();
        dust::reformat(pretty, text, true);
        if !reread(pretty, back, again) || again != text { failed += 1; }
        // And the typed text is what the tree writes: it converts to JSON and back unchanged.
        var j: u8[>..] = [];
        var d2: u8[>..] = [];
        let okj, mj = dust::to_json(j, text);
        let okd, md = dust::from_json(d2, j, false);
        if !okj || !okd || d2 != text { failed += 1; }
    }
    print("typed roundtrips failed: ", failed, " of 400 tables, ", cells, " cells");

    // Text of every awkward kind in a string field comes back as it went in.
    var bad = 0;
    var n = named { 0, [] };
    var m = named { 0, [] };
    for i in 1500 {
        n.n = i;
        n.name.clear();
        random_text(r, n.name);
        text.clear();
        dust::write(text, n);
        let ok, msg = dust::read(text, m);
        if !ok || m.n != n.n || m.name != n.name { bad += 1; print(text, " ", msg); }
    }
    print("strings failed: ", bad, " of 1500");

    // The text of an enum, a struct and a table.
    var out: u8[>..] = [];
    var s: shape = shape.circle { 3 };
    dust::write(out, s);
    out.push(' ');
    s = shape.dot;
    dust::write(out, s);
    out.push(' ');
    s = shape.rect { 2, 0.5 };
    dust::write(out, s);
    print(out);
    out.clear();
    var nm = named { 1, [] };
    nm.name.append("a b\"c");
    dust::write(out, nm);
    print(out);
    out.clear();
    var d = db { 3, users { 7, [user { 1, 30, 1.5 }, user { 2, 41, 2.0 }] } };
    dust::write(out, d);
    print(out);
    pretty.clear();
    dust::reformat(pretty, out, true);
    print(pretty);

    // Where an error is.
    what("{users {owner 1 list [{id 1 age 30 score 1.5} {id 2 age 30 score 1.5} {id 3 age 31 score 1.5} {id 4 age x score 1}]} version 2}");
    what("{users {owner 1 list [{id 1 age 30 score 1.5} {id 2 age 30.5 score 1.5}]} version 2}");
    what("{users {owner 1 list [{id 1 age 30 score nope}]}}");
    what("{users {owner 1 list [{id 1 age 30 score 1}]} version 99999999999}");
    what("{users {owner true}}");
    what("{users [1 2]}");
    what("{users {list {id 1}}}");
    what("[1]");
    what("5");
    what("");
    what("{users {owner 1} version 2");
    what("{users {owner 1} version 2} x");
    what("{users {owner 1}\n version 2}");
    what("{\n users {owner 1}\n version 2\n}");
    what("{\n users {owner 1} version 2\n}");
    what("{users {owner 1 list [{id 1 age 30 score 1}}]}}");
    what("{users {owner 1 list [{id 1 \"age\" 30 score 1}]}}");
    what("{users {owner 1 list [{id 1 \"a\\ge\" 30}]}}");

    // A member the type has not: an error, or skipped, with any value, at any depth.
    what("{users {owner 3 zzz [1 {a [true null x]} \"s\" ?y {#t {u 1}}]} version 2}");
    what("{users {owner 3 zzz [1 {a [true null x]} \"s\" ?y {#t {u 1}}]} version 2}", true);
    what("{users {owner 3 zzz {a}} version 2}", true);
    what("{users {owner 3 zzz [1 2} version 2}", true);
    what("{users {owner 3 zzz {a 1 b}} version 2}", true);
    what("{users {owner 3 zzz {[1] 2}} version 2}", true);
    what("{users {owner 3 zzz \"\\q\"} version 2}", true);
    what("{users {owner 3 zzz }} version 2}", true);
    what("{users {owner 3 zzz // note\n 1} // more\n version 2}", true);
    what("{version 5}");

    // The tags are the program's spellings.
    var c = cell { 0, 0, 0, 0, 0, 0, 0, 0, 0.0, 0.0, false, shape.dot };
    for text2 in ["{s #dot}", "{s #circ}", "{s #circle}", "{s dot}", "{s {#circ {r 2}}}", "{s {#circle {r 2}}}", "{s {#rect {w 1}}}",
                  "{s {#dot {}}}", "{s {#dot 1}}", "{s {#circ {r 2} x 1}}", "{s {circ {r 2}}}", "{s 4}", "{s {#rect {w 1 h 2.5}}}", "{s {#rect {w 1 h 2.5}}", "{s \"#dot\"}"] {
        let ok2, msg2 = dust::read(text2, c);
        print(if ok2 { "ok" } else { msg2 });
    }
    for text2 in ["{a 128}", "{a -129}", "{e -1}", "{f 65536}", "{g 4294967296}", "{c 2147483648}", "{h -1}", "{a 127 e 255 c -2147483648}",
                  "{a 007}", "{a \"1\"}", "{ok 1}", "{ok null}", "{x 1e400}", "{y 1e5}", "{x \"1\"}"] {
        let ok2, msg2 = dust::read(text2, c);
        print(if ok2 { "fits" } else { msg2 });
    }

    // Text fields: a quoted string, or a word that is not another kind of value.
    for text2 in ["{name Ada}", "{name \"Ada Lovelace\"}", "{name \"a\\u00e9\\n\"}", "{name 12}", "{name true}", "{name null}", "{name \"12\"}", "{name [a]}", "{name ?x}", "{name #_ada}", "{name \"\"}"] {
        name_of(text2);
    }

    // Random damage to valid typed text: an error or a value that writes out as text that reads back the same.
    var okcount = 0;
    var errcount = 0;
    var unstable = 0;
    for i in 3000 {
        random_table(r, t);
        text.clear();
        dust::write(text, t);
        if rand_int(r, 2) == 1 { pretty.clear(); dust::reformat(pretty, text, true); text.clear(); text.append(pretty); }
        let at = rand_int(r, text.len);
        let how = rand_int(r, 3);
        if how == 0 { text[at] = (rand_u64(r) % 128) as! u8; }
        else if how == 1 { text.pop_n(text.len - at); }
        else { for j in at..text.len - 1 { text[j] = text[j + 1]; } text.pop(); }
        if reread(text, back, again) {
            okcount += 1;
            var third: u8[>..] = [];
            var check = table { 0, [] };
            if !reread(again, check, third) || third != again { unstable += 1; print("UNSTABLE ", text, " | ", again, " | ", third); }
        } else { errcount += 1; }
    }
    print("damaged texts: ", if okcount > 100 { "many" } else { "few" }, " still read, ", if errcount > 1000 { "many" } else { "few" }, " errors, unstable: ", unstable);
}

fn main() {
    tree_properties();
    notation();
    typed();
}
