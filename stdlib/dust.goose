// DUST (docs/stdlib.md): JSON's value model in a notation people read and diff,
// `{name Ada age 36}`: a word is text unless it is a number, `true`, `false` or
// `null`; a map holds one member per line when it spans lines; a tag is a map
// of one member, `{#utc 1000}`, a variable is the word `?x`, a temporary id
// `#_ada`. Every value is a JSON value (a tag is an object with a key that
// starts with '#', a variable a string that starts with '?'), so the notation
// converts to JSON and back without loss.
//
// Three layers: a parser into the document tree that json parses to (Node and
// Value, so the tree is one type for both notations), a writer from it, in
// compact, pretty and JSON layouts; and `read<T>` and `write<T>`, which map the
// notation onto the caller's types through derive.goose, with no tree, and no
// allocation for a field: the text is read into the type where it stands.
//
// A subset of Stardust's notation: text with spaces is quoted, strings are
// JSON's ("...", the same escapes), and there are no comments but `//` to the
// end of the line.

namespace dust;

import std;
import swar;
import json;
import derive;

// --- lexical -----------------------------------------------------------------------

// A byte that ends a bare word: white space, a control byte, a bracket or a quote.
fn delimiter(c: u8) -> bool { return c <= ' ' || c == '{' || c == '}' || c == '[' || c == ']' || c == '"'; }

// pos past white space and `//` comments.
inline fn skip_space(text: u8[:], at: i64) -> i64 {
    // Nearly always the next byte is the one wanted.
    if at < text.len && text[at] > ' ' && text[at] != '/' { return at; }
    var pos = at;
    loop {
        pos = json::skip_space(text, pos);
        if pos + 1 < text.len && text[pos] == '/' && text[pos + 1] == '/' {
            let nl = find_byte(text[pos..], '\n');
            pos = if nl < 0 { text.len } else { pos + nl };
            continue;
        }
        return pos;
    }
}

// Whether text[from..to] has a line break.
pure fn has_newline(text: u8[:], from: i64, to: i64) -> bool {
    return find_byte(text[from..to], '\n') >= 0;
}

// 8-byte SWAR mask of bare-word delimiter lanes (<= ' ', '{', '}', '[', ']', '"').
pure fn delim_mask8(w: u64) -> u64 {
    return swar::lt8(w, swar::broadcast8(33))
         | swar::eq8(w, swar::broadcast8('{'))
         | swar::eq8(w, swar::broadcast8('}'))
         | swar::eq8(w, swar::broadcast8('['))
         | swar::eq8(w, swar::broadcast8(']'))
         | swar::eq8(w, swar::broadcast8('"'));
}

// The end of the bare word that starts at pos (8-byte SWAR scan).
fn word_end(text: u8[:], at: i64) -> i64 {
    var pos = at;
    while pos + 8 <= text.len {
        let m = delim_mask8(load_le64(text, pos));
        if m != 0 { return pos + swar::first_lane8(m); }
        pos += 8;
    }
    while pos < text.len && !delimiter(text[pos]) { pos++; }
    return pos;
}

enum Kind { Text, Null, Bool, Number }

// What the bare word text[at..end] is: a number when JSON reads all of it as one.
fn kind_of(text: u8[:], at: i64, end: i64) -> Kind {
    let w = text[at..end];
    if w.len == 4 {
        if w == "null" { return Kind.Null; }
        if w == "true" { return Kind.Bool; }
    } else if w.len == 5 && w == "false" {
        return Kind.Bool;
    }
    if at < end {
        let c = text[at];
        if (c == '-' || ascii::is_digit(c)) && json::scan_number(text, at).end == end { return Kind.Number; }
    }
    return Kind.Text;
}

// Whether s is written as a bare word and reads back as text.
fn bare_text(s: u8[:]) -> bool {
    if s.len == 0 || !bare_word(s) { return false; }
    if s.len > 1 && s[0] == '/' && s[1] == '/' { return false; }
    return kind_of(s, 0, s.len) == Kind.Text;
}

// Whether s has nothing in it that ends a bare word (8-byte SWAR).
fn bare_word(s: u8[:]) -> bool {
    var i: i64 = 0;
    while i + 8 <= s.len {
        if delim_mask8(load_le64(s, i)) != 0 { return false; }
        i += 8;
    }
    while i < s.len {
        if delimiter(s[i]) { return false; }
        i += 1;
    }
    return true;
}

// Whether s is a variable (`?x`) or a temporary id (`#_ada`), which are strings.
fn is_variable(s: u8[:]) -> bool { return s.len > 1 && s[0] == '?'; }
fn is_temp_id(s: u8[:]) -> bool { return s.len > 2 && s[0] == '#' && s[1] == '_'; }

// Whether n is a tag: an object of one member whose key starts with '#'.
fn is_tag(n: json::Node?) -> bool {
    guard n else { return false; }
    match n.val {
        Obj o => {
            let c .= n.first;
            guard c && o.count == 1 else { return false; }
            return c.key.len > 0 && c.key[0] == '#';
        },
        _ => { return false; },
    }
}

// --- the document tree -------------------------------------------------------------

// A container the parser is inside of: its node, its last child so far and how
// many it has, whether it is an object, and whether its members are one per line.
struct Open { node: json::Node?, last: json::Node?, count: i64, is_obj: bool, multi: bool }

fn parse_error(what: const u8[:], pos: i64) -> json::Node?, u8[>..] { return null, str("dust: ", what, " at byte ", pos); }

// Parses text into doc and returns the root, or null and a message naming the
// byte where the text stops being DUST. Strings with escapes are decoded onto
// `decoded`, which must not be touched while the tree is used. The tree is the
// one json::parse makes. A map that has a line break before its first member
// holds one member per line, and one that has not holds them all on one.
fn parse(text: u8[:], doc: json::Node[>..]&, decoded: u8[>..]&) -> json::Node?, u8[>..] {
    var pos = 0;
    var root:   json::Node? = null;
    var parent: json::Node? = null;     // the innermost container,
    var last:   json::Node? = null;     // its last child so far,
    var count = 0;                      // how many it has,
    var is_obj = false;                 // whether it is an object,
    var multi = false;                  // and whether its members are one per line
    var outer: Open[>..<] = [];         // the containers around it, innermost last

    // The string whose opening quote is at pos.
    fn string() -> const u8[:] {
        let start = pos + 1;
        let end, escaped = json::scan_string(text, start);
        if end >= 0 {
            pos = end + 1;
            if !escaped { return text[start..end]; }
            let s, ok = json::decode_string(text, start, end, decoded);
            if ok { return s; }
        }
        return parse_error("bad string", pos) from parse;
    }

    // The key of the object member at pos, after the white space from `before`.
    fn member_key(before: i64) -> const u8[:] {
        let nl = has_newline(text, before, pos);
        if last { guard nl == multi else { return parse_error("members are one per line or all on one", pos) from parse; } }
        else { multi = nl; }
        if text[pos] == '"' { return string(); }
        let end = word_end(text, pos);
        guard end > pos else { return parse_error("expected a key", pos) from parse; }
        let k = text[pos..end];
        pos = end;
        return k;
    }

    loop {
        let before = pos;
        pos = skip_space(text, pos);
        if parent == null && root != null {
            guard pos == text.len else { return parse_error("trailing input", pos); }
            return root, str("");
        }
        guard pos < text.len else {
            return parse_error(if parent { "unclosed container" } else { "unexpected end of input" }, pos);
        }
        var c = text[pos];
        if parent && c == (if is_obj { '}' } else { ']' }) {
            pos++;
            parent.val = if is_obj { json::Value.Obj { count: count } } else { json::Value.Arr { count: count } };
            let o = outer[outer.len - 1];
            outer.pop();
            parent .= o.node;
            last .= o.last;
            count = o.count;
            is_obj = o.is_obj;
            multi = o.multi;
            continue;
        }
        let key = if parent && is_obj { member_key(before) } else { "" };
        if parent && is_obj {
            pos = skip_space(text, pos);
            guard pos < text.len else { return parse_error("unexpected end of input", pos); }
            c = text[pos];
        }
        var val = json::Value.Null;
        if c == '{' { val = json::Value.Obj { count: 0 }; pos++; }
        else if c == '[' { val = json::Value.Arr { count: 0 }; pos++; }
        else if c == '"' { val = json::Value.Str { s: string() }; }
        else {
            let end = word_end(text, pos);
            guard end > pos else { return parse_error("expected a value", pos); }
            let w = text[pos..end];
            if w.len == 4 && w == "null" {
                val = json::Value.Null;
            } else if w.len == 4 && w == "true" {
                val = json::Value.Bool { v: true };
            } else if w.len == 5 && w == "false" {
                val = json::Value.Bool { v: false };
            } else if c == '-' || ascii::is_digit(c) {
                let n = json::scan_number(text, pos);
                if n.end == end {
                    val = if n.is_int { json::Value.Int { v: n.int } } else { json::Value.Num { v: n.value } };
                } else {
                    val = json::Value.Str { s: w };
                }
            } else {
                val = json::Value.Str { s: w };
            }
            pos = end;
        }
        let node .= doc.push(json::Node { next: null, first: null, key: key, val: val });
        if last { last.next .= node; } else if parent { parent.first .= node; } else { root .= node; }
        last .= node;
        count++;
        if c == '{' || c == '[' {
            outer.push(Open { node: parent, last: last, count: count, is_obj: is_obj, multi: multi });
            parent .= node;
            last .= null;
            count = 0;
            is_obj = c == '{';
        }
    }
}

// --- writing the tree --------------------------------------------------------------

// s as a key, or as text: a bare word where it reads back as one, else quoted.
fn format_key(out: u8[>..]&, s: u8[:]) {
    if s.len > 0 && bare_word(s) && !(s.len > 1 && s[0] == '/' && s[1] == '/') { out.append(s); }
    else { json::format_string(out, s); }
}

fn format_text(out: u8[>..]&, s: u8[:]) {
    if bare_text(s) { out.append(s); } else { json::format_string(out, s); }
}

// A container the writer is inside of: what follows its current child, whether it
// is an object, whether its members go one to a line, and whether none is written yet.
struct Pending { next: json::Node?, is_obj: bool, multi: bool, first: bool }

enum Layout { Compact, Pretty, Json }

// The number of children of n if they are all scalars, else -1.
fn scalars(n: json::Node&) -> i64 {
    var c = n.first;
    var count = 0;
    while c {
        match c.val {
            Arr => { return -1; },
            Obj => { return -1; },
            _ => {},
        }
        count++;
        c .= c.next;
    }
    return count;
}

// Whether a container is written on one line even when pretty: it is empty, or an
// array of scalars, or an object of one member that is a scalar, or a tag around a
// container that is itself written on one line: {#utc 1000}, {#circle {r 3}}.
fn flat(n: json::Node&, is_obj: bool) -> bool {
    let count = scalars(n);
    if count >= 0 { return !is_obj || count <= 1; }
    let c .= n.first;
    guard c && is_obj && c.next == null && c.key.len > 0 && c.key[0] == '#' else { return false; }
    let inner = scalars(c);
    match c.val {
        Arr => { return inner >= 0; },
        Obj => { return inner >= 0 && inner <= 1; },
        _ => { return false; },
    }
}

fn indent(out: u8[>..]&, depth: i64) {
    out.push('\n');
    for i in depth { out.append("  "); }
}

// Appends the tree under root as DUST, compact on one line or one member to a
// line, or as compact JSON. One loop over the nodes in text order, with the
// containers around the one it is in on a stack, so a deep tree cannot
// overflow the call stack.
fn write_tree(out: u8[>..]&, root: json::Node?, layout: Layout) {
    var stack: Pending[>..<] = [];
    var nxt = root;                 // the next child of the innermost container; the root
    var is_obj = false;             // is a container of one
    var multi = false;
    var first = true;
    var depth = 0;                  // the containers around that go one to a line
    let json = layout == Layout.Json;
    loop {
        if nxt == null {
            if stack.len == 0 { return; }
            // The innermost container ends.
            if multi { depth--; indent(out, depth); }
            out.push(if is_obj { '}' } else { ']' });
            let p = stack[stack.len - 1];
            stack.pop();
            nxt .= p.next;
            is_obj = p.is_obj;
            multi = p.multi;
            first = p.first;
            continue;
        }
        let n .= nxt;
        nxt .= n.next;
        if multi { indent(out, depth); }
        else if !first { out.push(if json { ',' } else { ' ' }); }
        first = false;
        if is_obj {
            if json { json::format_key(out, n.key); }
            else { format_key(out, n.key); out.push(' '); }
        }
        match n.val {
            Null => { out.append("null"); },
            Bool b => { json::format_bool(out, b.v); },
            Int i => { json::format_int(out, i.v); },
            Num x => { json::format_number(out, x.v); },
            Str t => { if json { json::format_string(out, t.s); } else { format_text(out, t.s); } },
            Arr a => {
                out.push('[');
                if n.first {
                    stack.push(Pending { next: nxt, is_obj: is_obj, multi: multi, first: first });
                    is_obj = false;
                    multi = layout == Layout.Pretty && !flat(n, false);
                    if multi { depth++; }
                    nxt .= n.first;
                    first = true;
                } else { out.push(']'); }
            },
            Obj o => {
                out.push('{');
                if n.first {
                    stack.push(Pending { next: nxt, is_obj: is_obj, multi: multi, first: first });
                    is_obj = true;
                    multi = layout == Layout.Pretty && !flat(n, true);
                    if multi { depth++; }
                    nxt .= n.first;
                    first = true;
                } else { out.push('}'); }
            },
        }
    }
}

// Reformats DUST text: parsed, then written compact or pretty. False and the
// message if the text is not DUST.
fn reformat(out: u8[>..]&, text: u8[:], pretty: bool) -> bool, u8[>..] {
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, msg = parse(text, doc, decoded);
    guard root else { return false, msg; }
    write_tree(out, root, if pretty { Layout.Pretty } else { Layout.Compact });
    return true, [];
}

// Converts DUST text to compact JSON, and JSON text to DUST.
fn to_json(out: u8[>..]&, text: u8[:]) -> bool, u8[>..] {
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, msg = parse(text, doc, decoded);
    guard root else { return false, msg; }
    write_tree(out, root, Layout.Json);
    return true, [];
}

fn from_json(out: u8[>..]&, text: u8[:], pretty: bool) -> bool, u8[>..] {
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, msg = json::parse(text, doc, decoded);
    guard root else { return false, msg; }
    write_tree(out, root, if pretty { Layout.Pretty } else { Layout.Compact });
    return true, [];
}

// --- reading into the caller's types -----------------------------------------------

// The step into a value that an error names: a key, or an index when it is >= 0.
struct Seg { key: const u8[:], index: i64 }

// A cursor over DUST text that reads straight into the caller's types (the
// format derive.goose's walks are given). `path` holds where the cursor is, the
// first 32 steps of it, for an error to name; the error is the one message, with
// the byte, and the cursor moves to the end of the text, so that every read
// after it fails and every loop ends. The message is last, a growable being a
// struct's last field.
struct Dust {
    text:         const u8[:],
    pos:          i64     = 0,
    depth:        i64     = 0,
    skip_unknown: bool    = false,
    path:         Seg[32] = [Seg { key: "", index: 0 }; 32],
    msg:          u8[>..] = [],
}

// Records "dust: <path>: <what> <detail> at byte <pos>" if it is the first error,
// and stops the reading.
fn fail(f: Dust&, what: const u8[:], detail: const u8[:]) {
    if f.msg.len == 0 {
        f.msg.append("dust: ");
        if f.depth == 0 { f.msg.push('.'); }
        for i in (if f.depth < 32 { f.depth } else { 32 }) {
            if f.path[i].index >= 0 {
                f.msg.push('[');
                format(f.msg, f.path[i].index);
                f.msg.push(']');
            } else {
                f.msg.push('.');
                f.msg.append(f.path[i].key);
            }
        }
        if f.depth > 32 { f.msg.append("..."); }
        f.msg.append(": ");
        f.msg.append(what);
        if detail.len > 0 { f.msg.push(' '); f.msg.append(detail); }
        f.msg.append(" at byte ");
        format(f.msg, f.pos);
    }
    f.pos = f.text.len;
}

// The next byte that is not white space or a comment, not consumed; 0 at the end.
fn peek(f: Dust&) -> u8 {
    f.pos = skip_space(f.text, f.pos);
    return if f.pos < f.text.len { f.text[f.pos] } else { 0 };
}

// Whether a number that ends at `end` is the whole word at the cursor: it is a number, and a
// word ends there, which saves finding the end of the word first.
fn number_ends(f: Dust&, end: i64) -> bool {
    return end > f.pos && (end == f.text.len || delimiter(f.text[end]));
}

// The integer in the word at the cursor, which is a number with neither a fraction nor an
// exponent, within lo..hi; the type's name for the errors.
fn read_ranged(f: Dust&, lo: i64, hi: i64, name: const u8[:]) -> i64 {
    peek(f);
    let n = json::scan_number(f.text, f.pos);
    if !number_ends(f, n.end) || !n.is_int { fail(f, "expected", name); return 0; }
    if n.int < lo || n.int > hi { fail(f, "out of range for", name); return 0; }
    f.pos = n.end;
    return n.int;
}

fn read_float(f: Dust&, max: f64, name: const u8[:]) -> f64 {
    peek(f);
    let n = json::scan_number(f.text, f.pos);
    if !number_ends(f, n.end) { fail(f, "expected", name); return 0.0; }
    // A float that overflows would be written as null, which does not read back.
    if n.value > max || n.value < -max { fail(f, "out of range for", name); return 0.0; }
    f.pos = n.end;
    return n.value;
}

fn ::read_value(f: dust::Dust&, v: i8&) { v = dust::read_ranged(f, -128, 127, "i8") as! i8; }
fn ::read_value(f: dust::Dust&, v: i16&) { v = dust::read_ranged(f, -32768, 32767, "i16") as! i16; }
fn ::read_value(f: dust::Dust&, v: i32&) { v = dust::read_ranged(f, -2147483648, 2147483647, "i32") as! i32; }
fn ::read_value(f: dust::Dust&, v: i64&) { v = dust::read_ranged(f, -9223372036854775807 - 1, 9223372036854775807, "i64"); }
fn ::read_value(f: dust::Dust&, v: u8&) { v = dust::read_ranged(f, 0, 255, "u8") as! u8; }
fn ::read_value(f: dust::Dust&, v: u16&) { v = dust::read_ranged(f, 0, 65535, "u16") as! u16; }
fn ::read_value(f: dust::Dust&, v: u32&) { v = dust::read_ranged(f, 0, 4294967295, "u32") as! u32; }
// shortcut: a u64 above the i64 range does not read, as in json; upgrade with a u64 scanner.
fn ::read_value(f: dust::Dust&, v: u64&) { v = dust::read_ranged(f, 0, 9223372036854775807, "u64") as! u64; }
fn ::read_value(f: dust::Dust&, v: f32&) { v = dust::read_float(f, 3.4028234663852886e38, "f32") as f32; }
fn ::read_value(f: dust::Dust&, v: f64&) { v = dust::read_float(f, 1.7976931348623157e308, "f64"); }

fn ::read_value(f: dust::Dust&, v: bool&) {
    dust::peek(f);
    let end = dust::word_end(f.text, f.pos);
    let w = f.text[f.pos..end];
    if w == "true" { v = true; } else if w == "false" { v = false; }
    else { dust::fail(f, "expected", "bool"); return; }
    f.pos = end;
}

// Text: a quoted string, decoded onto v where it has escapes, or a bare word that is not a
// number, a bool or null.
fn ::read_value(f: dust::Dust&, v: u8[>..]&) {
    v.clear();
    if dust::peek(f) == '"' {
        let start = f.pos + 1;
        let end, escaped = json::scan_string(f.text, start);
        if end < 0 { dust::fail(f, "bad string", ""); return; }
        if !escaped { v.append(f.text[start..end]); }
        else {
            let s, ok = json::decode_string(f.text, start, end, v);
            if !ok { dust::fail(f, "bad escape in string", ""); return; }
        }
        f.pos = end + 1;
        return;
    }
    let end = dust::word_end(f.text, f.pos);
    if end == f.pos || dust::kind_of(f.text, f.pos, end) != dust::Kind.Text { dust::fail(f, "expected", "text"); return; }
    v.append(f.text[f.pos..end]);
    f.pos = end;
}

// The key at the cursor (peek has found it) as written, escapes and all.
fn read_key(f: Dust&) -> const u8[:] {
    if f.pos < f.text.len && f.text[f.pos] == '"' {
        let start = f.pos + 1;
        let end, escaped = json::scan_string(f.text, start);
        if end < 0 || (escaped && !json::valid_escapes(f.text, start, end)) { fail(f, "bad string", ""); return ""; }
        f.pos = end + 1;
        return f.text[start..end];
    }
    let end = word_end(f.text, f.pos);
    if end == f.pos { fail(f, "expected a key", ""); return ""; }
    let k = f.text[f.pos..end];
    f.pos = end;
    return k;
}

// F(key) for each member of the map at the cursor. A map with a line break before its
// first member has one to a line, and one without has all on one.
fn ::visit_members<K>(f: dust::Dust&) {
    if dust::peek(f) != '{' { dust::fail(f, "expected", "a map"); return; }
    f.pos++;
    var first = true;
    var multi = false;
    loop {
        let before = f.pos;
        let c = dust::peek(f);
        if f.pos >= f.text.len { dust::fail(f, "unclosed map", ""); return; }
        if c == '}' { f.pos++; return; }
        let nl = dust::has_newline(f.text, before, f.pos);
        if first { multi = nl; first = false; }
        else if nl != multi { dust::fail(f, "members are one per line or all on one", ""); return; }
        let key = dust::read_key(f);
        if f.msg.len > 0 { return; }
        K(key);
    }
}

fn ::visit_elements<K>(f: dust::Dust&) {
    if dust::peek(f) != '[' { dust::fail(f, "expected", "an array"); return; }
    f.pos++;
    loop {
        let c = dust::peek(f);
        if f.pos >= f.text.len { dust::fail(f, "unclosed array", ""); return; }
        if c == ']' { f.pos++; return; }
        K();
    }
}

struct Item { close: u8, n: i64 }

// Passes over the value at the cursor, checking its brackets, strings and key and value
// pairs; not the layout of its maps.
fn skip(f: Dust&) {
    var open: Item[>..<] = [];
    loop {
        let c = peek(f);
        if f.pos >= f.text.len { fail(f, "unclosed container", ""); return; }
        let top = open.len - 1;
        if open.len > 0 && c == open[top].close {
            if c == '}' && open[top].n % 2 == 1 { fail(f, "expected a value", ""); return; }
            f.pos++;
            open.pop();
            if open.len == 0 { return; }
            open[open.len - 1].n++;
            continue;
        }
        if c == '{' || c == '[' {
            if open.len > 0 && open[top].close == '}' && open[top].n % 2 == 0 { fail(f, "expected a key", ""); return; }
            f.pos++;
            open.push(Item { close: if c == '{' { '}' } else { ']' }, n: 0 });
            continue;
        }
        if c == '"' {
            let end, escaped = json::scan_string(f.text, f.pos + 1);
            if end < 0 || (escaped && !json::valid_escapes(f.text, f.pos + 1, end)) { fail(f, "bad string", ""); return; }
            f.pos = end + 1;
        } else {
            let end = word_end(f.text, f.pos);
            if end == f.pos { fail(f, "expected a value", ""); return; }
            f.pos = end;
        }
        if open.len == 0 { return; }
        open[top].n++;
    }
}

fn ::unknown_member(f: dust::Dust&, key: const u8[:]) {
    if f.skip_unknown { dust::skip(f); } else { dust::fail(f, "unknown key", key); }
}

fn ::enter_member(f: dust::Dust&, name: u8[:]) {
    if f.depth < 32 { f.path[f.depth] = dust::Seg { key: name, index: -1 }; }
    f.depth++;
}
fn ::enter_element(f: dust::Dust&, i: i64) {
    if f.depth < 32 { f.path[f.depth] = dust::Seg { key: "", index: i }; }
    f.depth++;
}
fn ::leave(f: dust::Dust&) { f.depth--; }
fn ::read_error(f: dust::Dust&, what: const u8[:]) { dust::fail(f, what, ""); }

// A variant is a tag: `#name` alone, or `{#name {fields}}`. Its spelling is the program's
// own, `dust_tag(e)`: the Goose name of a variant is not a persistence identifier.
fn ::spell<E>(f: dust::Dust&, e: E&, name: u8[:]) -> u8[:] { return dust_tag(e); }

fn ::begin_variant(f: dust::Dust&, scratch: u8[>..]&) -> const u8[:], bool {
    let unit = dust::peek(f) != '{';
    if !unit { f.pos++; }
    dust::peek(f);
    let at = f.pos;
    let name = dust::read_key(f);
    if f.msg.len > 0 { return "", false; }
    if name.len == 0 || name[0] != '#' { f.pos = at; dust::fail(f, "expected a tag", ""); return "", false; }
    return name[1..], unit;
}

fn ::end_variant(f: dust::Dust&, unit: bool) {
    if dust::peek(f) == '}' { f.pos++; } else { dust::fail(f, "expected", "}"); }
}

// Reads a T from the text into v, which keeps the value it had where the text leaves a field
// out; a member that is not a field is an error, or is skipped with skip_unknown. True if the
// text was one DUST value of that shape, else false and the message, which names the path
// and the byte: `dust: .users[3].age: expected i64 at byte 57`.
fn read<T>(text: const u8[:], v: T&, skip_unknown: bool = false) -> bool, u8[>..] {
    var f = Dust { text: text, skip_unknown: skip_unknown, .. };
    read_value(f, v);
    if f.msg.len == 0 {
        peek(f);
        if f.pos < f.text.len { fail(f, "trailing input", ""); }
    }
    if f.msg.len > 0 { return false, copy(f.msg); }
    return true, [];
}

// --- writing from the caller's types ------------------------------------------------

struct Out { out: u8[>..]& }

// Appends v to out as DUST on one line; reformat(.., pretty: true) lays it out.
fn write<T>(out: u8[>..]&, v: T&) {
    var f = Out { out };
    write_value(f, v);
}

// shortcut: a tag with a quote, a backslash or a control byte is written escaped but read back as
// written, so it does not match; spellings are the program's constants, upgrade by decoding keys.
fn write_tag(out: u8[>..]&, tag: u8[:]) {
    if bare_word(tag) { out.push('#'); out.append(tag); }
    else { out.append("\"#"); json::format_escaped(out, tag); out.push('"'); }
}

fn ::write_value(f: dust::Out&, v: i8) { json::format_int(f.out, v); }
fn ::write_value(f: dust::Out&, v: i16) { json::format_int(f.out, v); }
fn ::write_value(f: dust::Out&, v: i32) { json::format_int(f.out, v); }
fn ::write_value(f: dust::Out&, v: i64) { json::format_int(f.out, v); }
fn ::write_value(f: dust::Out&, v: u8) { format(f.out, v); }
fn ::write_value(f: dust::Out&, v: u16) { format(f.out, v); }
fn ::write_value(f: dust::Out&, v: u32) { format(f.out, v); }
fn ::write_value(f: dust::Out&, v: u64) { format(f.out, v); }
fn ::write_value(f: dust::Out&, v: f32) { json::format_number(f.out, v); }
fn ::write_value(f: dust::Out&, v: f64) { json::format_number(f.out, v); }
fn ::write_value(f: dust::Out&, v: bool) { json::format_bool(f.out, v); }
fn ::write_value(f: dust::Out&, v: u8[>..]&) { dust::format_text(f.out, v); }
fn ::write_value(f: dust::Out&, v: u8[:]) { dust::format_text(f.out, v); }

fn ::spell<E>(f: dust::Out&, e: E&, name: u8[:]) -> u8[:] { return dust_tag(e); }
fn ::begin_object(f: dust::Out&) { f.out.push('{'); }
fn ::begin_member(f: dust::Out&, name: u8[:], first: bool) {
    if !first { f.out.push(' '); }
    dust::format_key(f.out, name);
    f.out.push(' ');
}
fn ::end_object(f: dust::Out&) { f.out.push('}'); }
fn ::begin_array(f: dust::Out&) { f.out.push('['); }
fn ::begin_element(f: dust::Out&, first: bool) { if !first { f.out.push(' '); } }
fn ::end_array(f: dust::Out&) { f.out.push(']'); }
fn ::write_unit(f: dust::Out&, tag: u8[:]) { dust::write_tag(f.out, tag); }
fn ::begin_tagged(f: dust::Out&, tag: u8[:]) { f.out.push('{'); dust::write_tag(f.out, tag); f.out.push(' '); }
fn ::end_tagged(f: dust::Out&) { f.out.push('}'); }
