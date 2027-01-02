// k3's gather with the one check k3 keeps, idx[i] (nothing says idx is as long as out), asserted away:
// the loop is then check-free and its arrays are one global (src, idx) against a parameter (out).
var src: f32[>..] = [];
type Ix = u32 in src;
var idx: Ix[>..] = [];
fn gather(out: f32[>..]&) {
    assert(idx.len == out.len);
    for i in out.len { out[i] = src[idx[i]]; }
}
fn main() {
    for i in 1000 { src.push(i); }
    for i in 1000 { idx.push((i * 7 % 1000) as Ix); }
    var o: f32[>..] = [];
    for i in 1000 { o.push(0.0); }
    gather(o);
    gather(o);
    print(o[3]);
}
