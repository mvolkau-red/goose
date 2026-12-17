// runtime-debug: invalid slots abort before they can become unsafe references.
import slot_pool;
fn main() {
    var pool = slot_pool<i64> {};
    pool.alloc_index(1);
    corrupt(pool);
    pool.alloc_index(2);
    print("unreachable");
}
// The bookkeeping is sealed: trusted code is the way to damage it.
trusted fn corrupt(p: slot_pool<i64>&) { p.free_slots.push(99); }
