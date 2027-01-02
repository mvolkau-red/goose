// error: field free_slots of slot_pool is sealed
// A copy of a sealed value is as sealed as the value.
import slot_pool;
var pool = slot_pool<i64> {};
fn main() {
    var mine = pool;
    mine.free_slots.pop();
}
