// A sealed field is written only by the functions declared with its struct
// (in its file) and by trusted fns; every function reads it, and the fields
// not sealed are as open as ever (docs/design/ownership.md, "Fork changes").
import slot_pool;

// Declared here, so the functions below are declared with it.
struct Counter { sealed n: i64 = 0, note: i64 = 0, sealed log: i64[>..] = [] }

fn bump(c: Counter&) {
    c.n += 1;
    c.log.push(c.n);
}

fn reset(c: Counter&) {
    c.n = 0;
    c.log.clear();
}

var pool = slot_pool<i64> {};

// A trusted fn outside the pool's file is the way in that is written down.
trusted fn forget(h: linear i64&) {
    pool.free_slots.push(pool.items.index_of(h, "forget: not a slot of the pool"));
}

fn main() {
    var c = Counter {};
    bump(c);
    bump(c);
    c.note = 5;   // not sealed
    print(c.n, " ", c.log.len, " ", c.log[1], " ", c.note);
    var d = Counter {};
    print(d.n, " ", d.log.len);
    reset(c);
    print(c.n, " ", c.log.len);

    // The pool's items are open, its free list is sealed.
    pool.items.push(1);
    print(pool.items.len, " ", pool.free_slots.len);
    pool.items.pop();

    // Reads of a pool's fields are open, writes go through its operations.
    let h = pool.take(7);
    print(pool.items.len, " ", pool.free_slots.len, " ", h);
    pool.release(h);
    print(pool.items.len, " ", pool.free_slots.len);
    let g = pool.take(8);
    forget(g);
    print(pool.items.len, " ", pool.free_slots.len);
}
