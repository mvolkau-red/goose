// error: field free_slots of slot_pool is sealed
// A block is the text of the function it is written in, not of the function
// that runs it.
import slot_pool;
var pool = slot_pool<i64> {};
fn main() {
    pool.release_all() { pool.free_slots.push(it); };
}
