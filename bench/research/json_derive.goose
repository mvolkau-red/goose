// json::read<T> and json::write<T> against the same read and write written by
// hand over the same text, a bag of 100000 items: ns per item. The hand-written
// reader is stdlib.md's "Reading into your own types" one.
//
//   goose bench/research/json_derive.goose
import json;
import derive;
import os;

struct item { id: i64, price: f64 }
fn ::read_value<F>(f: F&, v: item&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: item&) { derive::write_struct(f, v); }

struct bag { n: i64, items: item[>..] }
fn ::read_value<F>(f: F&, v: bag&) { derive::read_struct(f, v); }
fn ::write_value<F>(f: F&, v: bag&) { derive::write_struct(f, v); }

fn read_by_hand(text: u8[:], b: bag&) -> bool {
    var r = json::reader(text);
    b.items.clear();
    json::each_member(r) { key =>
        if key == "n" { b.n = json::read_int(r); }
        else if key == "items" {
            json::each_element(r) {
                var it = item { 0, 0.0 };
                json::each_member(r) { k =>
                    if k == "id" { it.id = json::read_int(r); }
                    else if k == "price" { it.price = json::read_number(r); }
                    else { json::skip(r); }
                };
                b.items.push(it);
            };
        } else { json::skip(r); }
    };
    return json::finish(r);
}

fn write_by_hand(out: u8[>..]&, b: bag&) {
    out.append("{\"n\":");
    json::format_int(out, b.n);
    out.append(",\"items\":[");
    for it, i in b.items {
        if i > 0 { out.push(','); }
        out.append("{\"id\":");
        json::format_int(out, it.id);
        out.append(",\"price\":");
        json::format_number(out, it.price);
        out.push('}');
    }
    out.append("]}");
}

fn main() {
    let n = 100000;
    let rounds = 20;
    var b = bag { 7, [] };
    for i in n { b.items.push(item { i * 37, (i % 1000) * 0.25 }); }
    var text: u8[>..] = [];
    json::write(text, b);
    var hand: u8[>..] = [];
    write_by_hand(hand, b);
    assert(text == hand);

    var got = bag { 0, [] };
    var t0 = clock_ns();
    for r in rounds { assert(read_by_hand(text, got)); }
    let read_hand = clock_ns() - t0;
    assert(got.items.len == n);
    t0 = clock_ns();
    for r in rounds { let ok, msg = json::read(text, got); assert(ok); }
    let read_derived = clock_ns() - t0;
    assert(got.items.len == n);

    var out: u8[>..] = [];
    t0 = clock_ns();
    for r in rounds { out.clear(); write_by_hand(out, b); }
    let write_hand = clock_ns() - t0;
    t0 = clock_ns();
    for r in rounds { out.clear(); json::write(out, b); }
    let write_derived = clock_ns() - t0;
    let per = n * rounds;
    print("read: by hand ", read_hand / per, " ns/item, derived ", read_derived / per, " ns/item");
    print("write: by hand ", write_hand / per, " ns/item, derived ", write_derived / per, " ns/item");
}
