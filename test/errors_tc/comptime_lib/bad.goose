// A generator whose text does not typecheck, for the #insert #run error fixtures.
import std;
import comptime;

// A name that is nowhere declared.
fn emit_unknown() {
    emit("fn calls_nothing() -> i64 { return no_such_fn(1); }\n");
}

// The same, with a line map: the error is in a spec's line.
fn emit_mapped() {
    emit("//#line 7 \"Spec.tla\"\n");
    emit("fn calls_nothing() -> i64 { return no_such_fn(1); }\n");
}
