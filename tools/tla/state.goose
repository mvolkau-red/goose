// The state the engine searches and the code that expands it reads and writes: nv slots, each a number.

var nv: i64 = 0;
var cur: i64[>..<] = [];     // the state being expanded
var nxt: i64[>..<] = [];     // the successor being built, -1 = unassigned
var initmode = false;        // unprimed variables are assigned (Init)
var check_deadlock = true;   // false when CHECK_DEADLOCK FALSE or --no-deadlock
var rng_state: u64 = 0x9e3779b97f4a7c15;

fn sim_next_u64() -> u64 {
    rng_state += 0x9e3779b97f4a7c15;
    var z = rng_state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}
