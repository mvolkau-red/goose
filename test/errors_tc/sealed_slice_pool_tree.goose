// error: cannot write p.nodes[p.tree.root].data[0]: field nodes of slice_pool is sealed
// The span tree of a slice pool is read-only to the program, whose reads of
// it stay open.
import slice_pool;
fn main() {
    var p = slice_pool<u8> {};
    p.nodes[p.tree.root].data[0] = 99;
}
