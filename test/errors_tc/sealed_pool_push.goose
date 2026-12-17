// error: cannot write pool.free_slots: field free_slots of slot_pool is sealed
// A pool's free list is the pool's: a slot is freed by release, not by
// pushing its index where nothing released it.
import slot_pool;
var pool = slot_pool<i64> {};
fn main() {
    pool.free_slots.push(0);
}
