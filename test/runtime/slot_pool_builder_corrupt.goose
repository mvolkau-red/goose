// runtime-debug: a bad free index fails before the builder runs.
import slot_pool;
fn main() {
    var pool = slot_pool<i64> {};
    pool.alloc_ref(1);
    corrupt(pool);
    pool.alloc_with() { print("builder ran"); 2 };
}
// The bookkeeping is sealed: trusted code is the way to damage it.
trusted fn corrupt(p: slot_pool<i64>&) { p.free_slots.push(99); }
