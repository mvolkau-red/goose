// error: field free_slots of slot_pool is sealed: it is given a value only by
import slot_pool;
var pool = slot_pool<i64> { free_slots: [3, 4] };
fn main() {
}
