// The standard library's `comptime` module (docs/goose_spec.md, compile-time
// execution): what a program run by `#insert #run f(args);` hands back to the
// compiler. The text goes in as the declarations the directive stands for.
// Run any other way, the same program prints it to standard output, so a
// generator is an ordinary program until it is put behind a `#run`:
// `goose gen.goose > spec.goose` and `#insert #run gen();` give the same text.

// Appends text to what the directive splices in. Call it as often as you like;
// the pieces join in order, so a piece need not be a whole declaration.
extern fn emit(text: const u8[:]) = "gs_ct_emit";

// Appends the declarations the compiler has parsed before the directive, one row per
// line, its columns separated by tabs (docs/goose_spec.md 11.4): `struct name`, `field owner
// name type`, `enum name`, `variant enum name`, `type name target`, `global kind name type`,
// `fn name params returns flags`, `requires fn clause`, `ensures fn clause`, with types as
// `--dump` writes them. Appends nothing where no compiler runs the program. A run that
// asked for them runs again whenever a row changes.
extern fn decls(out: u8[>..]&) = "gs_ct_decls";

// Ends the run with an error at a place of the generator's own input (a line of the
// specification, say) instead of one in the generator: the compiler reports
// `file:line: error: msg` as the primary error, with the directive as a note. Where no
// compiler runs the program, it prints that line to standard error and exits with 1.
extern fn fail(msg: const u8[:], file: const u8[:], line: i64) = "gs_ct_fail";
