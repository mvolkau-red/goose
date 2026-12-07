// The state the engine searches and the code that expands it reads and writes: nv slots, each a number.

var nv: i64 = 0;
var cur: i64[>..<] = [];     // the state being expanded
var nxt: i64[>..<] = [];     // the successor being built, -1 = unassigned
var initmode = false;        // unprimed variables are assigned (Init)
