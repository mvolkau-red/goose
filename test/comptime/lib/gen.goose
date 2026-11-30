// The generators the #insert #run fixtures call. Each is an ordinary program
// that hands the text it makes to `emit`.
import std;
import os;
import comptime;

// `fn square(x: i64) -> i64`, written out.
fn make_square() {
    emit("fn square(x: i64) -> i64 { return x * x; }\n");
}

// `let <name>: i64[n] = [...];` and `let <name>_SUM`, from a file of numbers, one per line.
fn make_table(name: u8[:], path: u8[:]) {
    var text: u8[>..] = [];
    if !read_file(path, text) {
        var msg: u8[>..] = [];
        format(msg, "cannot read ", path);
        abort(msg);
    }
    var items: u8[>..] = [];
    var n = 0;
    var sum = 0;
    for line in split(text, '\n') {
        let v, ok = parse_int(trim(line));
        if !ok { continue; }
        if n > 0 { items.append(", "); }
        format(items, v);
        n += 1;
        sum += v;
    }
    var out: u8[>..] = [];
    format(out, "let ", name, ": i64[", n, "] = [", items, "];\n");
    format(out, "let ", name, "_SUM = ", sum, ";\n");
    emit(out);
}

// `struct <name>` with an i64 field for each word of `fields`.
fn make_struct(name: u8[:], fields: u8[:]) {
    var out: u8[>..] = [];
    format(out, "struct ", name, " {\n");
    for f in split(fields, ' ') { format(out, "    ", f, ": i64,\n"); }
    format(out, "}\n");
    emit(out);
}

// `fn fields_of_<S>() -> i64` for each struct parsed before the directive, from the table
// of declarations: the number of its fields.
fn make_field_counts() {
    var all: u8[>..] = [];
    decls(all);
    var out: u8[>..] = [];
    for row in split(all, '\n') {
        let cols = split(row, '\t');
        if cols.len < 2 || cols[0] != "struct" { continue; }
        var n = 0;
        for other in split(all, '\n') {
            let oc = split(other, '\t');
            if oc.len >= 2 && oc[0] == "field" && oc[1] == cols[1] { n += 1; }
        }
        format(out, "fn fields_of_", cols[1], "() -> i64 { return ", n, "; }\n");
    }
    emit(out);
}

// Text that has a directive of its own, which runs in turn.
fn make_nested() {
    emit("import .lib.gen;\n");
    emit("#insert #run make_square();\n");
}
