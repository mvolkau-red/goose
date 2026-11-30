// Generators that go wrong, for the #insert #run error fixtures.
import std;
import comptime;

fn abort_now() {
    emit("fn never() { }\n");
    abort("the generator gave up");
}

// Text that is not Goose.
fn emit_broken() {
    emit("fn ok() { }\n");
    emit("fn broken( { }\n");
}

// The generator's own input is wrong: the error is at the line of that input.
fn fail_at() {
    fail("no such action: Frobnicate", "Spec.tla", 12);
}
