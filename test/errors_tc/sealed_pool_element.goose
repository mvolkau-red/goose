// error: cannot write pool.free_slots[0]: field free_slots of slot_pool is sealed
// A sealed field is read-only all the way down.
import slot_pool;
var pool = slot_pool<i64> {};
fn main() {
    pool.free_slots[0] += 1;
}
