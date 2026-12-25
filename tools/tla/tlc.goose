// Standalone `tlc` entrypoint wrapping `tlc_runner.goose` (also embedded inside `2->1` `gfork_tla.goose` via `__worker`).
import os, tlc_runner;

fn main() {
    tlc_main_argv(args());
}
