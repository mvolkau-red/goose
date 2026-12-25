// Stage 52A-3 (`T4` 2->1 Unified `gfork_tla` Binary):
// Consolidates `cli` (`goose tla <verb>`) + `tlc` (`argv[0] __worker ...`) into ONE fast binary,
// keeping 8k-LOC `tla2goose` separate per `T4`'s single-TU compile-time kill gate!
import os, tlc_runner;
import gfork_tla.cli_main;

fn main() {
    let av = args();
    if av.len >= 2 && av[1] == "__worker" {
        var wav: u8[:][>..] = [av[0]];
        for i in 2..av.len { wav.push(av[i]); }
        tlc_main_argv(wav[..]);
        return;
    }
    gfork_tla_cli::cli_main_argv(av);
}
