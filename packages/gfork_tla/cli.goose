// Stage 36B Track 3 + Stage 52A-3: Thin `goose run --cache packages/gfork_tla/cli.goose` entrypoint.
// Prebuilt `gfork_tla` (`tools/tla/gfork_tla.goose`) unifies `cli_main` + `tlc_runner` (`__worker`) in 1 binary!
import os, cli_main;

fn main() {
    gfork_tla_cli::cli_main_argv(args());
}
