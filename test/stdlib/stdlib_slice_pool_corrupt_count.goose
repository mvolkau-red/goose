// runtime-debug: an entry count edited past what a node holds aborts in the runtime's span tree.
import slice_pool;
fn main() {
    var p = slice_pool<i64> {};
    let s = p.alloc_slice(2);
    p.free_slice(s);
    corrupt(p);
    p.alloc_slice(1);
}
// The bookkeeping is sealed: trusted code is the way to damage it.
trusted fn corrupt(p: slice_pool<i64>&) { p.nodes[p.tree.root].n = 40; }
