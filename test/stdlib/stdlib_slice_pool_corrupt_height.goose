// runtime-debug: a height edited past what any span tree reaches aborts in the runtime's.
import slice_pool;
fn main() {
    var p = slice_pool<i64> {};
    let s = p.alloc_slice(2);
    p.free_slice(s);
    corrupt(p);
    p.free_slice(p.alloc_slice(1));
}
// The bookkeeping is sealed: trusted code is the way to damage it.
trusted fn corrupt(p: slice_pool<i64>&) { p.tree.height = 1000; }
