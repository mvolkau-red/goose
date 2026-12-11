// Lightweight structured stderr logger with ISO-8601 timestamps and source location.
namespace log;

import std;
import os;
import time;

const LEVEL_DEBUG: i64 = 0;
const LEVEL_INFO:  i64 = 1;
const LEVEL_WARN:  i64 = 2;
const LEVEL_ERROR: i64 = 3;

var min_level: i64 = LEVEL_INFO;

fn set_level(lvl: i64) { min_level = lvl; }

pure fn level_name(lvl: i64) -> const u8[:] {
    match lvl {
        0 => "DEBUG",
        1 => "INFO",
        2 => "WARN",
        _ => "ERROR",
    }
}

fn emit(lvl: i64, msg: const u8[:], file: const u8[:] = "", line: i64 = 0) {
    if lvl < min_level { return; }
    var ts: u8[>..] = [];
    time::format_iso8601(ts, time_ns(), true);
    if file.len > 0 && line > 0 {
        eprint(ts, " [", level_name(lvl), "] ", file, ":", line, " ", msg);
    } else {
        eprint(ts, " [", level_name(lvl), "] ", msg);
    }
}

fn debug(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_DEBUG, msg, file, line); }
fn info(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_INFO, msg, file, line); }
fn warn(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_WARN, msg, file, line); }
fn error(msg: const u8[:], file: const u8[:] = "", line: i64 = 0) { emit(LEVEL_ERROR, msg, file, line); }
