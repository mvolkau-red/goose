// The sorts of bench/kostya's BWT: prefix doubling, each round a stable_sort of
// the suffix array by pairs of ranks, whose comparator loads what it compares.
// Round 1 is unsorted, later rounds nearly sorted. Prints the ms spent in
// stable_sort over all rounds (best of 3 runs, CPU time) and a checksum.
//
//   goose build bench/research/sb_bwt.goose -o sb_bwt && ./sb_bwt 200000 4
import std;
import os;

extern fn cpu_ticks() -> i64 = "clock";
fn cpu() -> f64 { cpu_ticks() / 1000000.0 }

struct RankPair { first: i32, second: i32 }

// Sorts the suffixes of a random text over `alphabet` letters; returns the ms spent sorting.
fn bwt_sorts(n: i64, alphabet: i64, check: i64&) -> f64 {
    var r = rng { 7 };
    var input: u8[>..] = [];
    for i in n { input.push(r.rand_int(alphabet) as u8); }
    var sa: i32[>..] = [];
    sa.resize(n, 0);
    var counts: i32[256] = [0; 256];
    for i in n { counts[input[i]] += 1; }
    var positions: i32[256] = [0; 256];
    var total: i32 = 0;
    for i in 256 {
        positions[i] = total;
        total += counts[i];
    }
    var temp_counts: i32[256] = [0; 256];
    for i in n {
        let byte = input[i];
        sa[positions[byte] + temp_counts[byte]] = i as i32;
        temp_counts[byte] += 1;
    }
    var rank: i32[>..] = [];
    rank.resize(n, 0);
    var current_rank: i32 = 0;
    var prev_char = input[sa[0]];
    for idx in sa {
        if input[idx] != prev_char {
            current_rank += 1;
            prev_char = input[idx];
        }
        rank[idx] = current_rank;
    }
    var spent = 0.0;
    var k = 1;
    while k < n {
        var pairs: RankPair[>..] = [];
        for i in n { pairs.push(RankPair { rank[i], rank[(i + k) % n] }); }
        let t = cpu();
        stable_sort(sa) { a, b =>
            let pa = pairs[a];
            let pb = pairs[b];
            if pa.first != pb.first { pa.first < pb.first } else { pa.second < pb.second }
        };
        spent += cpu() - t;
        var new_rank: i32[>..] = [];
        new_rank.resize(n, 0);
        new_rank[sa[0]] = 0;
        for i in 1..n {
            let prev = sa[i - 1];
            let curr = sa[i];
            new_rank[curr] = new_rank[prev] + (if pairs[prev] == pairs[curr] { 0 } else { 1 });
        }
        rank = copy(new_rank);
        k <<= 1;
    }
    check += sa[n / 2];
    return spent * 1000.0;
}

fn main() {
    let a = args();
    let n = parse_int(a[1]);
    let alphabet = parse_int(a[2]);
    var best = 1e18;
    var check = 0;
    for rep in 3 {
        let ms = bwt_sorts(n, alphabet, check);
        if ms < best { best = ms; }
    }
    var o: u8[>..] = [];
    format(o, "bwt stable_sort n=", n, " alphabet=", alphabet, " ms=");
    format_flt(o, best, 1);
    format(o, " check=", check, "\n");
    write_stdout(o);
}
