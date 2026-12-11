// error: field free_slots of slot_pool is sealed
import slot_pool;
fn wipe(p: slot_pool<i64>&) {
    p.free_slots.clear();
}
fn main() {
    var pool = slot_pool<i64> {};
    wipe(pool);
}
