// error: cannot write pool.free_slots: field free_slots of slot_pool is sealed
import slot_pool;
var pool = slot_pool<i64> {};
fn main() {
    pool.free_slots = [];
}
