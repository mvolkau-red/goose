// Regular expressions (docs/stdlib.md), with the syntax and the semantics of
// the Rust `regex` crate: leftmost-first matching (the earliest match wins,
// and among the matches starting there the alternatives and repetitions are
// preferred in pattern order, `*?` and friends being lazy), unanchored
// search, and non-overlapping iteration.
//
// A pattern is parsed into a syntax tree and compiled to a Thompson NFA, the
// program, built in the shapes the crate's compiler builds, on which the
// order of preference depends. From it `compile` builds complete DFAs once,
// up front: a forward one, which finds where the leftmost-first match ends,
// and one over the reversed pattern, which walks back from that end to
// where the match starts. A search is then one table lookup per byte, and
// whenever the forward DFA is back in its start state a skip loop passes
// over the text where no match can start: one that tests two of the
// leading bytes every match has, or one that looks for a rare byte inside
// every match and walks back from it. Capture groups, which a DFA cannot
// see, come from their fixed places in the match where the pattern gives
// them one, and from a backtracker that runs over the match alone where not.
//
// The engine works on bytes: classes, `\d`, `\w`, `\s` and case folding are
// ASCII, which is what the crate's Unicode classes come to on ASCII text.
//
// The assertions are the crate's: `\A` and `\z` hold at the start and the
// end of the text, and so do `^` and `$`, except that under the `m` flag
// `^` holds after a `\n` as well and `$` before one (`$` alone does not hold
// before a final `\n`). `\b` holds between a word byte, `[0-9A-Za-z_]`, and
// a byte that is not one or an end of the text, and `\B` where `\b` does
// not. They look at the text around a search's start too: an iteration's
// second search does not take its start for the start of the text. Each
// looks at most one byte behind and one ahead, so a DFA can carry what it
// needs: in a pattern with assertions, a state also records the kind of
// the byte before it (none, `\n`, a word byte or another), and holds its
// assertions and its match over until the next byte, or the end of the
// text, settles them, as the crate's DFAs do. Patterns without assertions
// need none of this.
//
// Not supported: CRLF mode (?R), the other word boundaries (`\b{start}`,
// `\<` and the like), class set operations, and patterns whose NFA programs
// exceed MAX_INSTS instructions. Patterns whose DFAs exceed EAGER_MAX_STATES
// (256) compile cleanly via Hybrid Lazy-DFA (<= LAZY_MAX_STATES = 4096) with
// guaranteed O(N*M) PikeVM fallback (`regex::bake` remains eager <= MAX_STATES).
//
// Known differences: the crate factors a prefix that every alternative
// shares out of an alternation, `a*ab|a*c?` becoming `a*(?:ab|c?)`, which
// changes the leftmost-first match where that prefix can repeat (on "aab"
// the crate matches "aa"); here the pattern means what it says, as in Perl
// and RE2. And where the last groups of a pattern lie under a `{0}`, the
// crate leaves them out of a match's groups, where here they are there and
// take no part.

namespace regex;

import std;
import dictionary;
import search;

const MAX_STATES = 10000;        // per eager DFA (used by compile-time `bake`)
const EAGER_MAX_STATES = 256;    // fast eager DFA cap for `compile`; larger DFAs use Hybrid Lazy-DFA + PikeVM
const LAZY_MAX_STATES = 4096;    // bounded cache cap for Hybrid Lazy-DFA before PikeVM fallback
const LAZY_MAX_LISTS: i64 = 131072; // 512 KiB cap on stored NFA thread lists before PikeVM fallback
const LAZY_UNKNOWN: i32 = -1;
const LAZY_THRASH:  i32 = -2;
const LAZY_MATCH_BIT: i32 = 0x40000000; // packed in LazyDfa transition targets (0 idiv, 0 side loads!)
const LAZY_START_BIT: i32 = 0x20000000;
const LAZY_ROW_MASK:  i32 = 0x1FFFFFFF;
const BACKTRACK_MAX_BYTES: i64 = 262144; // 256 KiB packed bitset cap (2,097,152 bits) before PikeVM fallback
const MAX_WORK = 50000000;     // per DFA: its states' threads times its columns
const MAX_INSTS = 10000;       // per program
const MAX_PREFIX = 8;          // leading byte positions the prefix test considers
const MAX_REPEAT = 1000;       // the largest count a {n,m} may give

// --- the syntax tree ---------------------------------------------------------

// An assertion: `\A`, `\z`, `^` and `$` under (?m), `\b`, `\B`.
enum Look { TextStart, TextEnd, LineStart, LineEnd, Boundary, NotBoundary }

// The kinds of byte an assertion tells apart on either side of a position:
// none (the start or the end of the text), a newline, a word byte, another.
const AT_EDGE = 0;
const AT_NEWLINE = 1;
const AT_WORD = 2;
const AT_OTHER = 3;

// The kind of each byte: true `.rodata` const LUT (0 bytes in `gs_globals_t`, 0 worker init!).
const KINDS: u8[256] = [
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 3, 3, 3, 3, 3, // 0..15 ('\n'=10 -> AT_NEWLINE=1)
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 16..31
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 32..47
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, // 48..63 ('0'..'9' -> AT_WORD=2)
    3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 64..79 ('A'..'O')
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 2, // 80..95 ('P'..'Z', '_'=95)
    3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 96..111 ('a'..'o')
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, // 112..127 ('p'..'z')
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
];

fn kind(b: u8) -> i64 { KINDS[b] }

// The kind of byte before position i of the text, and at it.
fn kind_before(text: u8[:], i: i64) -> i64 { if i == 0 { AT_EDGE } else { kind(text[i - 1]) } }
fn kind_at(text: u8[:], i: i64) -> i64 { if i == text.len { AT_EDGE } else { kind(text[i]) } }

// Whether an assertion holds between bytes of these kinds.
fn holds(look: Look, before: i64, after: i64) -> bool {
    match look {
        TextStart => before == AT_EDGE,
        TextEnd => after == AT_EDGE,
        LineStart => before == AT_EDGE || before == AT_NEWLINE,
        LineEnd => after == AT_EDGE || after == AT_NEWLINE,
        Boundary => (before == AT_WORD) != (after == AT_WORD),
        NotBoundary => (before == AT_WORD) == (after == AT_WORD),
    }
}

// The assertion that holds on the reversed text where `look` holds on the
// text.
fn reversed(look: Look) -> Look {
    match look {
        TextStart => Look.TextEnd,
        TextEnd => Look.TextStart,
        LineStart => Look.LineEnd,
        LineEnd => Look.LineStart,
        Boundary => Look.Boundary,
        NotBoundary => Look.NotBoundary,
    }
}

// A node of the parsed pattern; children are indices into the node pool.
enum Node {
    Empty,
    Look { look: Look },                                    // matches the empty string where it holds
    Bytes { set: i32 },                                     // one byte of the set
    Cat { first: i32, second: i32 },
    Alt { first: i32, second: i32 },                        // first preferred
    Repeat { sub: i32, min: i32, max: i32, greedy: bool },  // max -1: unbounded
    Group { sub: i32, index: i32 },                         // a capture group
}

// --- the program ---------------------------------------------------------------

// An NFA instruction. A program is built back to front, from the match
// instruction at 0, so an instruction's successors are already in place
// when it is added; a loop patches its head afterwards.
enum Inst {
    Byte { set: i32, next: i32 },           // consume one byte of the set
    Split { first: i32, second: i32 },      // fork; the first thread is preferred
    Save { slot: i32, next: i32 },          // record the position in a capture slot
    Match,
    Look { look: Look, next: i32 },         // go on where the assertion holds
}

// A DFA over byte classes. States are numbered with the dead state first,
// then the match states, then, where a skip strategy takes over there, the
// start state, so a single comparison against `special` finds every state
// the search loop must look at. A state number is premultiplied by the
// number of classes: it is the offset of the state's row in `trans`.
//
// The DFA of a pattern with assertions reports a match a byte late: its
// match states are those entered from a position a match ends at. A row
// has a column more, `eoi`, taken at the end of the text, and there is a
// start state for each kind of byte before the start, in `starts`. States
// from which no match can be reached are the dead state, so a search for
// `\Aa` past the start ends at its first byte.
struct Dfa { start: i32, match_end: i32, special: i32, eoi: i32, starts: i32[4], trans: i32[] }

// How a search gets past text where no match can start, whenever the
// forward DFA is in its start state: by the prefix test, by the inner byte,
// to the next line start where every match starts at one, by SIMD Teddy
// multi-literal prefiltering, or not at all.
enum Skip { Scan, Prefix, PrefixLit, Inner, Line, Teddy }

// The prefix test: every match is at least `len` bytes long, and its bytes
// at offsets `at1` and `at2` lie in `set1` and `set2`, so a match can only
// start where both hold. at1 <= at2.
struct Prefilter { len: i64, at1: i64, at2: i64, set1: ByteSet, set2: ByteSet }

// Where a capture group lies in every match, if that is fixed: its start
// `start` bytes after the start of the match, or before its end with
// `start_back`, and likewise its end; -1 if not fixed.
struct Place { start: i64, start_back: bool, end: i64, end_back: bool }

struct Regex {
    groups:     i64,          // capture groups, group 0 being the whole match
    nullable:   bool,         // whether the empty string matches, assertions aside
    looks:      bool,         // whether the pattern has assertions
    placed:     bool,         // whether every group has a fixed place
    pure_teddy: bool,         // true when entire pattern is a pure multi-literal alternation (skips DFA!)
    lazy:       bool,         // true when eager DFA > EAGER_MAX_STATES -> uses Hybrid Lazy-DFA + PikeVM
    lit_anchor: u8,           // 1 = ^lit/\Alit, 2 = lit$/lit\z, 3 = ^lit$/\Alit\z (single-line)
    entry:      i32,          // where the program starts an anchored match
    head:       i32,          // where the forward unanchored program starts
    rentry:     i32,          // where the reverse anchored program starts
    classes:    u8[256],      // byte -> its column in the DFAs
    skip:       Skip,
    filter:     Prefilter,
    teddy:      search::Teddy,
    // The inner byte: every match has a byte of `inner` right after a part
    // that holds none, so a match can only start where the reverse DFA of
    // that part, `before`, run back from such a byte, matches. For the
    // line skip, the newline.
    inner:   ByteSet,
    fwd:     Dfa,            // unanchored and leftmost-first: finds match ends
    rev:     Dfa,            // the reversed pattern, anchored: finds match starts
    before:  Dfa,
    places:  Place[],
    prog:    Inst[],
    rprog:   Inst[],         // populated only when `lazy == true` (0 B overhead for eager patterns)
    sets:    (bool[256])[],
    literal:    u8[],        // non-empty when the entire pattern is an exact literal
    prefix_lit: u8[],        // non-empty (len >= 3) when every match starts with this exact prefix literal
}

// --- byte sets -----------------------------------------------------------------

fn add_range(s: bool[256]&, lo: u8, hi: u8) {
    for b in (lo as i64)..(hi as i64) + 1 { s[b] = true; }
}

// Adds the other case of every ASCII letter in the set.
fn fold_case(s: bool[256]&) {
    for b in ('A' as i64)..('Z' as i64) + 1 {
        let lower = b + 32;
        if s[b] || s[lower] { s[b] = true; s[lower] = true; }
    }
}

// The set of \d, \w or \s (named by the escape letter's lower case), or of
// their complements \D, \W and \S, added to s. False for any other letter.
fn add_perl_class(s: bool[256]&, c: u8) -> bool {
    var t: bool[256] = [false; 256];
    let lower = if c >= 'A' && c <= 'Z' { c + 32 } else { c };
    if lower == 'd' {
        add_range(t, '0', '9');
    } else if lower == 'w' {
        add_range(t, 'a', 'z');
        add_range(t, 'A', 'Z');
        add_range(t, '0', '9');
        t['_'] = true;
    } else if lower == 's' {
        add_range(t, '\t', '\r');       // \t \n \v \f \r
        t[' '] = true;
    } else {
        return false;
    }
    let negated = c != lower;
    for b in 256 { if t[b] != negated { s[b] = true; } }
    return true;
}

// The byte a one-character escape stands for: a control character, or an
// ASCII punctuation character taken literally. -1 for anything else.
fn escaped_byte(c: u8) -> i64 {
    if c == 'n' { return '\n'; }
    if c == 't' { return '\t'; }
    if c == 'r' { return '\r'; }
    if c == 'f' { return 0x0c; }
    if c == 'v' { return 0x0b; }
    if c >= 0x21 && c < 0x7f && !ascii::is_alnum(c) { return c; }
    return -1;
}

// --- compiling -------------------------------------------------------------------

// Compiles a pattern. A syntax error, or a pattern too large to compile,
// aborts with a message saying what and where, as unwrapping the crate's
// Regex::new would.
fn compile(pattern: u8[:]) -> Regex {
    var err: u8[>..] = [];
    return build(pattern, err, true, EAGER_MAX_STATES, true);
}

// Compiles a pattern that may be malformed: a syntax error, or a pattern too
// large to compile, appends its message to `err` and gives a regex that
// matches nothing.
fn compile(pattern: u8[:], err: u8[>..]&) -> Regex { build(pattern, err, false, EAGER_MAX_STATES, true) }

// A regex that matches nothing, as compile gives for a malformed pattern:
// its forward DFA starts in the dead state.
fn nothing() -> Regex {
    let dead = Dfa { start: 0, match_end: 1, special: 1, eoi: 0, starts: [0; 4], trans: [0] };
    let none: ByteSet = byte_set([false; 256]);
    return Regex {
        groups:  1, nullable: false, looks: false, placed: false, pure_teddy: false, lazy: false,
        lit_anchor: 0, entry: 0, head: 0, rentry: 0,
        classes: [0; 256],
        skip:    Skip.Scan,
        filter:  Prefilter { len: 0, at1: 0, at2: 0, set1: none, set2: none },
        teddy:   search::teddy_empty(), inner: none,
        fwd:     dead, rev: dead, before: dead, places: [], prog: [Inst.Match], rprog: [], sets: [], literal: [], prefix_lit: [],
    };
}

fn build(pattern: u8[:], err: u8[>..]&, aborts: bool, eager_limit: i64, allow_lazy: bool) -> Regex {
    var nodes: Node[>..]        = [];
    var sets:  (bool[256])[>..] = [];
    var pos = 0;
    var fold = false;           // (?i): letters match either case
    var dot_nl = false;         // (?s): `.` matches a newline too
    var lines = false;          // (?m): `^` and `$` hold at line ends too
    var looks = false;          // whether the pattern has an assertion
    var groups = 1;

    // Ends the compile at an error: aborts with the message where `aborts`
    // says so, and otherwise appends it to `err` and returns a regex that
    // matches nothing. The result type lets the parsing functions return it.
    fn stop(message: u8[:]) -> i32 {
        if aborts { abort(message); }
        err.append(message);
        return nothing() from build;
    }
    fn fail_at(what: u8[:], at: i64) -> i32 { stop(str("regex: ", what, " at offset ", at, " in ", pattern)) }
    fn fail(what: u8[:]) -> i32 { fail_at(what, pos) }

    fn add(n: Node) -> i32 {
        nodes.push(n);
        return (nodes.len - 1) as i32;
    }

    fn add_bytes(s: bool[256]) -> i32 {
        sets.push(s);
        return add(Node.Bytes { set: (sets.len - 1) as i32 });
    }

    fn more() -> bool { pos < pattern.len }

    fn assertion(look: Look) -> i32 {
        looks = true;
        return add(Node.Look { look: look });
    }

    fn literal(c: u8) -> i32 {
        var s: bool[256] = [false; 256];
        s[c] = true;
        if fold { fold_case(s); }
        return add_bytes(s);
    }

    // A decimal count of a repetition.
    fn number() -> i32 {
        let start = pos;
        var v = 0;
        while more() && ascii::is_digit(pattern[pos]) {
            v = v * 10 + (pattern[pos] - '0');
            guard v <= MAX_REPEAT else { return fail("repetition count too large"); }
            pos++;
        }
        guard pos > start else { return fail("expected a repetition count"); }
        return v as i32;
    }

    // The byte of an escape whose backslash is behind us, \xNN included.
    // Errors name the backslash.
    fn escape_byte() -> u8 {
        let at = pos - 1;
        guard more() else { return fail_at("trailing backslash", at) as! u8; }
        let c = pattern[pos];
        pos++;
        if c == 'x' {
            guard pos + 2 <= pattern.len && ascii::hex_value(pattern[pos]) >= 0 && ascii::hex_value(pattern[pos + 1]) >= 0 else {
                return fail_at("bad \\x escape", at) as! u8;
            }
            let v = ascii::hex_value(pattern[pos]) * 16 + ascii::hex_value(pattern[pos + 1]);
            pos += 2;
            return v as u8;
        }
        let b = escaped_byte(c);
        guard b >= 0 else { return fail_at("unsupported escape", at) as! u8; }
        return b as u8;
    }

    // A class, its `[` behind us: bytes, ranges and Perl classes, maybe
    // negated. A `]` first, or a `-` first or last, is literal.
    fn class() -> i32 {
        var s: bool[256] = [false; 256];
        var negated = false;
        if more() && pattern[pos] == '^' { negated = true; pos++; }
        var first = true;
        loop {
            guard more() else { return fail("unclosed class"); }
            let c = pattern[pos];
            if c == ']' && !first { pos++; break; }
            first = false;
            guard c != '[' else { return fail("nested classes are not supported"); }
            guard !((c == '&' || c == '-' || c == '~') && pos + 1 < pattern.len && pattern[pos + 1] == c) else {
                return fail("class set operations are not supported");
            }
            pos++;
            var lo = c;
            if c == '\\' {
                if more() && add_perl_class(s, pattern[pos]) { pos++; continue; }
                lo = escape_byte();
            }
            if pos + 1 < pattern.len && pattern[pos] == '-' && pattern[pos + 1] != ']' {
                pos++;
                guard pattern[pos] != '-' else { return fail("class set operations are not supported"); }
                var hi = pattern[pos];
                pos++;
                if hi == '\\' { hi = escape_byte(); }
                guard hi >= lo else { return fail("bad class range"); }
                add_range(s, lo, hi);
            } else {
                s[lo] = true;
            }
        }
        if fold { fold_case(s); }
        if negated { for &x in s { x = !x; } }
        return add_bytes(s);
    }

    // An escape outside a class: an assertion, a Perl class or a byte.
    fn escape() -> i32 {
        var s: bool[256] = [false; 256];
        if more() && add_perl_class(s, pattern[pos]) {
            pos++;
            return add_bytes(s);
        }
        if more() {
            let c = pattern[pos];
            if c == 'A' { pos++; return assertion(Look.TextStart); }
            if c == 'z' { pos++; return assertion(Look.TextEnd); }
            guard c != '<' && c != '>' else { return fail_at("unsupported word boundary", pos - 1); }
            if c == 'b' || c == 'B' {
                // \b{start} and the like are the crate's other word
                // boundaries; \b{2} is a repetition
                guard !(c == 'b' && pos + 2 < pattern.len && pattern[pos + 1] == '{'
                        && (ascii::is_alpha(pattern[pos + 2]) || pattern[pos + 2] == '-')) else {
                    return fail_at("unsupported word boundary", pos - 1);
                }
                pos++;
                return assertion(if c == 'b' { Look.Boundary } else { Look.NotBoundary });
            }
        }
        return literal(escape_byte());
    }

    // A group, its `(` behind us: capturing, non-capturing `(?:...)`, with
    // flags `(?i:...)`, or a bare flag setting `(?i)`, which holds to the end
    // of the group around it.
    recursive fn group() -> i32 {
        let outer_fold = fold;
        let outer_dot = dot_nl;
        let outer_lines = lines;
        var index = -1;
        if more() && pattern[pos] == '?' {
            pos++;
            if more() && (pattern[pos] == '<' || pattern[pos] == 'P') {
                // a named group: the name does not matter here
                while more() && pattern[pos] != '>' { pos++; }
                guard more() else { return fail("unclosed group name"); }
                pos++;
                index = groups;
                groups++;
            } else {
                var on = true;
                loop {
                    guard more() else { return fail("unclosed group"); }
                    let c = pattern[pos];
                    pos++;
                    if c == ')' { return add(Node.Empty); }
                    if c == ':' { break; }
                    if c == '-' { on = false; }
                    else if c == 'i' { fold = on; }
                    else if c == 's' { dot_nl = on; }
                    else if c == 'm' { lines = on; }
                    else { return fail_at("unsupported flag", pos - 1); }
                }
            }
        } else {
            index = groups;
            groups++;
        }
        let body = parse_alt();
        guard more() && pattern[pos] == ')' else { return fail("unclosed group"); }
        pos++;
        fold = outer_fold;
        dot_nl = outer_dot;
        lines = outer_lines;
        if index < 0 { return body; }
        return add(Node.Group { sub: body, index: index as i32 });
    }

    recursive fn parse_atom() -> i32 {
        let c = pattern[pos];
        guard c != '*' && c != '+' && c != '?' && c != '{' else { return fail("nothing to repeat"); }
        pos++;
        if c == '^' { return assertion(if lines { Look.LineStart } else { Look.TextStart }); }
        if c == '$' { return assertion(if lines { Look.LineEnd } else { Look.TextEnd }); }
        if c == '(' { return group(); }
        if c == '[' { return class(); }
        if c == '\\' { return escape(); }
        if c == '.' {
            var s: bool[256] = [true; 256];
            if !dot_nl { s['\n'] = false; }
            return add_bytes(s);
        }
        return literal(c);
    }

    // An atom and the repetition operators after it.
    recursive fn parse_repeat() -> i32 {
        var sub = parse_atom();
        while more() {
            let c = pattern[pos];
            var min: i32 = 0;
            var max: i32 = -1;
            if c == '*' {
                pos++;
            } else if c == '+' {
                min = 1;
                pos++;
            } else if c == '?' {
                max = 1;
                pos++;
            } else if c == '{' {
                pos++;
                min = number();
                max = min;
                if more() && pattern[pos] == ',' {
                    pos++;
                    max = if more() && pattern[pos] == '}' { -1 } else { number() };
                }
                guard more() && pattern[pos] == '}' else { return fail("unclosed repetition"); }
                guard max < 0 || max >= min else { return fail("bad repetition range"); }
                pos++;
            } else {
                break;
            }
            var greedy = true;
            if more() && pattern[pos] == '?' { greedy = false; pos++; }
            sub = add(Node.Repeat { sub: sub, min: min, max: max, greedy: greedy });
        }
        return sub;
    }

    recursive fn parse_cat() -> i32 {
        var seq = -1;
        while more() && pattern[pos] != '|' && pattern[pos] != ')' {
            let item = parse_repeat();
            seq = if seq < 0 { item } else { add(Node.Cat { first: seq as i32, second: item }) };
        }
        if seq < 0 { return add(Node.Empty); }
        return seq as i32;
    }

    recursive fn parse_alt() -> i32 {
        let first = parse_cat();
        if more() && pattern[pos] == '|' {
            pos++;
            let second = parse_alt();
            return add(Node.Alt { first: first, second: second });
        }
        return first;
    }

    fn push(prog: Inst[>..]&, i: Inst) -> i32 {
        if prog.len >= MAX_INSTS { stop(str("regex: the pattern is too large: ", pattern)); }
        prog.push(i);
        return (prog.len - 1) as i32;
    }

    // A repetition's choice between another round of `body` and leaving.
    fn choice(greedy: bool, body: i32, exit: i32) -> Inst {
        if greedy { Inst.Split { first: body, second: exit } } else { Inst.Split { first: exit, second: body } }
    }

    // Whether node n can match the empty string.
    recursive fn nullable(n: i32) -> bool {
        match nodes[n] {
            Empty => true,
            Look => true,
            Bytes => false,
            Cat c => nullable(c.first) && nullable(c.second),
            Alt a => nullable(a.first) || nullable(a.second),
            Group g => nullable(g.sub),
            Repeat r => r.min == 0 || nullable(r.sub),
        }
    }

    // Node n's instructions, continuing at `next`; returns their entry. The
    // reversed program matches the reversed strings and records no groups.
    recursive fn emit(prog: Inst[>..]&, n: i32, next: i32, reverse: bool) -> i32 {
        match nodes[n] {
            Empty => { return next; },
            Look l => { return push(prog, Inst.Look { look: if reverse { reversed(l.look) } else { l.look }, next: next }); },
            Bytes b => { return push(prog, Inst.Byte { set: b.set, next: next }); },
            Cat c => {
                if reverse { return emit(prog, c.second, emit(prog, c.first, next, reverse), reverse); }
                return emit(prog, c.first, emit(prog, c.second, next, reverse), reverse);
            },
            Alt a => {
                let first = emit(prog, a.first, next, reverse);
                let second = emit(prog, a.second, next, reverse);
                return push(prog, Inst.Split { first: first, second: second });
            },
            Group g => {
                if reverse { return emit(prog, g.sub, next, reverse); }
                let close = push(prog, Inst.Save { slot: 2 * g.index + 1, next: next });
                let body = emit(prog, g.sub, close, reverse);
                return push(prog, Inst.Save { slot: 2 * g.index, next: body });
            },
            // The shapes the regex crate's compiler gives repetitions: which
            // thread a leftmost-first match prefers depends on them where the
            // repeated expression can match the empty string.
            Repeat r => {
                var t = next;
                if r.max >= 0 {
                    // x{2,4} is xx(x(x)?)?
                    for k in r.max - r.min {
                        t = push(prog, choice(r.greedy, emit(prog, r.sub, t, reverse), next));
                    }
                    for k in r.min { t = emit(prog, r.sub, t, reverse); }
                    return t;
                }
                // x{n,} is x{n-1} and then x looping back to itself; x* is a
                // loop, or (x+)? where x can match the empty string.
                let head = push(prog, Inst.Match);      // patched below
                let body = emit(prog, r.sub, head, reverse);
                prog[head] = choice(r.greedy, body, next);
                if r.min == 0 {
                    if nullable(r.sub) { return push(prog, choice(r.greedy, body, next)); }
                    return head;
                }
                t = body;
                for k in r.min - 1 { t = emit(prog, r.sub, t, reverse); }
                return t;
            },
        }
    }

    // The length every match of node n has, or -1 if it varies.
    recursive fn fixed_len(n: i32) -> i64 {
        match nodes[n] {
            Empty => 0,
            Look => 0,
            Bytes => 1,
            Cat c => {
                let a = fixed_len(c.first);
                let b = fixed_len(c.second);
                if a < 0 || b < 0 { -1 } else { a + b }
            },
            Alt a => {
                let x = fixed_len(a.first);
                if x == fixed_len(a.second) { x } else { -1 }
            },
            Repeat r => {
                let x = fixed_len(r.sub);
                if r.min == r.max && x >= 0 { x * r.min } else { -1 }
            },
            Group g => fixed_len(g.sub),
        }
    }

    // Adds every byte node n can consume to s.
    recursive fn alphabet(n: i32, s: bool[256]&) {
        match nodes[n] {
            Empty => {},
            Look => {},
            Bytes b => { for c in 256 { if sets[b.set][c] { s[c] = true; } } },
            Cat c => { alphabet(c.first, s); alphabet(c.second, s); },
            Alt a => { alphabet(a.first, s); alphabet(a.second, s); },
            Repeat r => { if r.max != 0 { alphabet(r.sub, s); } },
            Group g => { alphabet(g.sub, s); },
        }
    }

    // Adds the bytes a match of node n can start with to s; true if it can
    // be empty, so that what follows it can start the match as well.
    recursive fn first_bytes(n: i32, s: bool[256]&) -> bool {
        match nodes[n] {
            Empty => true,
            Look => true,
            Bytes b => {
                for c in 256 { if sets[b.set][c] { s[c] = true; } }
                false
            },
            Cat c => if first_bytes(c.first, s) { first_bytes(c.second, s) } else { false },
            Alt a => {
                let x = first_bytes(a.first, s);
                let y = first_bytes(a.second, s);
                x || y
            },
            Repeat r => {
                if r.max == 0 { return true; }
                let empty = first_bytes(r.sub, s);
                empty || r.min == 0
            },
            Group g => first_bytes(g.sub, s),
        }
    }

    // The nodes a concatenation is made of, in order.
    recursive fn flatten(n: i32, out: i32[>..]&) {
        match nodes[n] {
            Cat c => { flatten(c.first, out); flatten(c.second, out); },
            _ => { out.push(n); },
        }
    }

    // Records the place of each group that every match of node n holds at
    // a fixed distance from the match's ends: n spans the match but for
    // `head` bytes at its start and `tail` at its end, each -1 if unknown.
    // Groups under an alternation or a repetition are left out: they need
    // not take part in a match, or take part more than once.
    recursive fn place(n: i32, head: i64, tail: i64, places: Place[>..]&) {
        match nodes[n] {
            Cat c => {
                let a = fixed_len(c.first);
                let b = fixed_len(c.second);
                place(c.first, head, if tail >= 0 && b >= 0 { tail + b } else { -1 }, places);
                place(c.second, if head >= 0 && a >= 0 { head + a } else { -1 }, tail, places);
            },
            Group g => {
                let len = fixed_len(g.sub);
                var p = Place { start: -1, start_back: false, end: -1, end_back: false };
                if head >= 0 {
                    p.start = head;
                } else if tail >= 0 && len >= 0 {
                    p.start = tail + len;
                    p.start_back = true;
                }
                if tail >= 0 {
                    p.end = tail;
                    p.end_back = true;
                } else if head >= 0 && len >= 0 {
                    p.end = head + len;
                }
                places[g.index] = p;
                place(g.sub, head, tail, places);
            },
            _ => {},
        }
    }

    // Whether every match of node n starts at the start of the text or, with
    // `lines`, at the start of a line.
    recursive fn anchored(n: i32, lines: bool) -> bool {
        match nodes[n] {
            Look l => l.look == Look.TextStart || (lines && l.look == Look.LineStart),
            Cat c => anchored(c.first, lines) || (fixed_len(c.first) == 0 && anchored(c.second, lines)),
            Alt a => anchored(a.first, lines) && anchored(a.second, lines),
            Repeat r => r.min > 0 && anchored(r.sub, lines),
            Group g => anchored(g.sub, lines),
            _ => false,
        }
    }

    recursive fn extract_lit(n: i32, out: u8[>..]&, la: u8&) -> bool {
        match nodes[n] {
            Empty => true,
            Look l => {
                match l.look {
                    TextStart => {
                        if out.len == 0 && (la & 2) == 0 {
                            la |= 1;
                            return true;
                        }
                        false
                    },
                    TextEnd => {
                        la |= 2;
                        true
                    },
                    _ => false,
                }
            },
            Bytes b => {
                if (la & 2) != 0 { return false; }
                var cnt = 0;
                var ch: u8 = 0;
                for c in 256 {
                    if sets[b.set][c] { cnt++; ch = c as! u8; }
                }
                if cnt != 1 { return false; }
                out.push(ch);
                true
            },
            Cat c => extract_lit(c.first, out, la) && extract_lit(c.second, out, la),
            Group g => extract_lit(g.sub, out, la),
            _ => false,
        }
    }

    // Extract leading literal prefixes from top-level alternations for SIMD Teddy prefiltering.
    // Sets `all_exact = false` if any alternative has non-literal trailing syntax (classes, quantifiers, assertions).
    recursive fn extract_alt_prefixes(n: i32, out_buf: u8[>..]&, out_offs: i64[>..]&, out_lens: i64[>..]&,
                                      all_exact: bool&) -> bool {
        match nodes[n] {
            Group g => { return extract_alt_prefixes(g.sub, out_buf, out_offs, out_lens, all_exact); },
            Alt a => {
                if !extract_alt_prefixes(a.first, out_buf, out_offs, out_lens, all_exact) { return false; }
                return extract_alt_prefixes(a.second, out_buf, out_offs, out_lens, all_exact);
            },
            _ => {
                if out_offs.len >= search::TEDDY_MAX_PATS { return false; }
                var lit: u8[>..] = [];
                var stack: i32[>..] = [n];
                while stack.len > 0 && lit.len < 64 {
                    let cur = stack[stack.len - 1];
                    stack.pop();
                    match nodes[cur] {
                        Empty => {},
                        Group g => { stack.push(g.sub); },
                        Cat c => { stack.push(c.second); stack.push(c.first); },
                        Bytes b => {
                            var single: i64 = -1;
                            var cnt: i64 = 0;
                            for ch in 0..256 {
                                if sets[b.set][ch] {
                                    single = ch;
                                    cnt += 1;
                                    if cnt > 1 { break; }
                                }
                            }
                            if cnt == 1 { lit.push(single as! u8); }
                            else { all_exact = false; break; }
                        },
                        _ => { all_exact = false; break; },
                    }
                }
                if stack.len > 0 { all_exact = false; }
                if lit.len < 2 { return false; }
                out_offs.push(out_buf.len);
                out_lens.push(lit.len);
                out_buf.append(lit[..]);
                return true;
            },
        }
    }

    let root = parse_alt();
    if more() { fail("unmatched )"); }

    var lit_buf:    u8[>..] = [];
    var lit_anchor: u8      = 0;
    if !extract_lit(root, lit_buf, lit_anchor) || lit_buf.len == 0 || (looks && lit_anchor == 0) {
        lit_buf.clear();
        lit_anchor = 0;
    }
    let is_lit = !looks && lit_buf.len > 0;
    let pre_no_dfa = is_lit || lit_anchor != 0;

    var tbuf:  u8[>..]            = [];
    var toffs: i64[>..]           = [];
    var tlens: i64[>..]           = [];
    var tpats: (const u8[:])[>..] = [];
    var all_exact                 = true;
    if !pre_no_dfa && !(looks && anchored(root, false)) {
        if extract_alt_prefixes(root, tbuf, toffs, tlens, all_exact) && toffs.len >= 2 {
            for i in 0..toffs.len {
                tpats.push(tbuf[toffs[i]..toffs[i] + tlens[i]]);
            }
        } else {
            all_exact = false;
        }
    } else {
        all_exact = false;
    }
    let has_teddy = tpats.len >= 2 && tpats.len <= search::TEDDY_MAX_PATS;
    let pure_teddy = has_teddy && all_exact && !looks;
    let no_dfa = pre_no_dfa || pure_teddy;

    var prog:  Inst[>..] = [];
    var rprog: Inst[>..] = [];
    let top = add(Node.Group { sub: root, index: 0 });
    let entry = emit(prog, top, push(prog, Inst.Match), false);
    let rentry = if no_dfa { 0 as i32 } else { emit(rprog, root, push(rprog, Inst.Match), true) };

    // The unanchored start: (?s:.)*? ahead of the pattern, lowest priority.
    sets.push([true; 256]);
    let head = push(prog, Inst.Match);
    let any = push(prog, Inst.Byte { set: (sets.len - 1) as i32, next: head });
    prog[head] = Inst.Split { first: entry, second: any };

    // The prefix test, and the inner byte: of the sets of bytes that can
    // start the rest of the pattern after a leading part of its
    // concatenation, the rarest one the leading part cannot consume.
    var prefix: (bool[256])[>..] = [];
    if !no_dfa && !has_teddy { prefix = prefix_sets(prog, sets, entry); }
    let filter, filter_share = choose_filter(prefix);
    var items: i32[>..] = [];
    var inner: bool[256] = [false; 256];
    var inner_share = 1.0;
    var inner_at = -1;
    if !no_dfa && !has_teddy {
        flatten(root, items);
        for t in 1..items.len {
            var before: bool[256] = [false; 256];
            for k in t { alphabet(items[k], before); }
            var start: bool[256] = [false; 256];
            var empty = true;
            for k in t..items.len {
                if !first_bytes(items[k], start) { empty = false; break; }
            }
            var share = 0.0;
            var disjoint = !empty;
            for c in 256 {
                if start[c] {
                    share += frequency(c as u8) / 100.0;
                    if before[c] { disjoint = false; }
                }
            }
            if disjoint && share < inner_share { inner = start; inner_share = share; inner_at = t; }
        }
    }
    // A skip loop pays where it lets through under a tenth of the
    // positions; the inner byte, each of whose hits costs a backward scan,
    // is taken only where it is several times rarer than the prefix test.
    // Where every match starts at a line start, the next newline is the
    // place to look, unless the prefix test is rarer still. The inner byte
    // is not used with assertions, which the part before it could hold.
    // Extract guaranteed exact leading literal prefix (`len >= 3`) from `prefix` sets
    // so patterns like `err_[0-9]+` skip at AVX2 rare-byte-pair `find_bytes` speed!
    var plit_buf: u8[>..] = [];
    if !no_dfa && !has_teddy && prefix.len >= 3 {
        for j in 0..prefix.len {
            var cnt: i64 = 0;
            var ch: u8 = 0;
            for b in 256 {
                if prefix[j][b] {
                    cnt += 1;
                    ch = b as u8;
                    if cnt > 1 { break; }
                }
            }
            if cnt == 1 { plit_buf.push(ch); } else { break; }
        }
        if plit_buf.len < 3 { plit_buf.clear(); }
    }
    var skip = Skip.Scan;
    var bprog: Inst[>..] = [];
    var bentry = push(bprog, Inst.Match);
    if has_teddy {
        skip = Skip.Teddy;
    } else if !no_dfa {
        if looks && anchored(root, false) {
            // one attempt, at the start of the text: no place to skip to
        } else if plit_buf.len >= 3 {
            skip = Skip.PrefixLit;
        } else if looks && anchored(root, true) && filter_share >= frequency('\n') / 100.0 {
            skip = Skip.Line;
            inner = [false; 256];
            inner['\n'] = true;
        } else if !looks && prefix.len > 0 && inner_at > 0 && inner_share < 0.1 && inner_share * 4.0 < filter_share {
            skip = Skip.Inner;
            var part = items[0];
            for k in 1..inner_at { part = add(Node.Cat { first: part, second: items[k] }); }
            bentry = emit(bprog, part, bentry, true);
        } else if filter_share < 0.1 {
            skip = Skip.Prefix;
        }
    }

    var places: Place[>..] = [];
    places.resize(groups, Place { start: -1, start_back: false, end: -1, end_back: false });
    place(top, 0, 0, places);
    var placed = true;
    for p in places { if p.start < 0 || p.end < 0 { placed = false; } }

    // The bytes the assertions tell apart get byte classes of their own.
    if looks && !no_dfa {
        var word: bool[256] = [false; 256];
        add_perl_class(word, 'w');
        var newline: bool[256] = [false; 256];
        newline['\n'] = true;
        sets.push(word);
        sets.push(newline);
    }
    let dead = Dfa { start: 0, match_end: 1, special: 1, eoi: 0, starts: [0; 4], trans: [0] };
    let classes = if no_dfa { [0 as u8; 256] } else { byte_classes(sets) };
    var before_too_big = false;
    let before_raw = if skip != Skip.Inner { copy(dead) }
                     else { build_dfa(bprog, sets, classes, bentry, false, false, looks, eager_limit, before_too_big) };
    if before_too_big {
        skip = if filter_share < 0.1 { Skip.Prefix } else { Skip.Scan };
    }
    let scans = skip != Skip.Scan;
    var too_big = false;
    let fwd_raw = if no_dfa { copy(dead) } else { build_dfa(prog, sets, classes, head, true, scans, looks, eager_limit, too_big) };
    let rev_raw = if no_dfa || too_big { copy(dead) } else { build_dfa(rprog, sets, classes, rentry, false, false, looks, eager_limit, too_big) };
    if too_big && !allow_lazy { stop(str("regex: the pattern's DFA would be too large: ", pattern)); }
    let use_lazy = too_big && allow_lazy && !no_dfa;
    let re = Regex {
        groups:     groups,
        nullable:   !no_dfa && !has_teddy && prefix.len == 0,
        looks:      looks,
        placed:     placed,
        pure_teddy: pure_teddy,
        lazy:       use_lazy,
        lit_anchor: lit_anchor,
        entry:      entry,
        head:       head,
        rentry:     rentry,
        classes:    classes,
        skip:       skip,
        filter:     filter,
        teddy:      if has_teddy { search::teddy_build(tpats[..]) } else { search::teddy_empty() },
        inner:      byte_set(inner),
        fwd:        if use_lazy { copy(dead) } else { copy(fwd_raw) },
        rev:        if use_lazy { copy(dead) } else { copy(rev_raw) },
        before:     if before_too_big { copy(dead) } else { copy(before_raw) },
        places:     copy(places),
        prog:       copy(prog),
        rprog:      if use_lazy { copy(rprog) } else { [] },
        sets:       copy(sets),
        literal:    copy(lit_buf),
        prefix_lit: copy(plit_buf),
    };
    return re;
}

// --- analysis --------------------------------------------------------------------

// The bytes each of a match's leading positions can hold: element j is the
// set of bytes at offset j, for every offset a match always reaches (up to
// MAX_PREFIX of them). Empty when the empty string matches.
fn prefix_sets(prog: Inst[:], sets: (bool[256])[:], entry: i32) -> (bool[256])[>..] {
    var out:   (bool[256])[>..] = [];
    var front: i32[>..]         = []; // the Byte instructions a thread can be at
    var next:  i32[>..]         = [];
    var seen:  i32[>..]         = [];
    seen.resize(prog.len, -1);
    var round: i32       = 0;
    var stack: i32[>..<] = [];

    // Adds the Byte instructions pc leads to without consuming a byte to
    // `next`; true if it can reach a match that way.
    fn reach(pc0: i32) -> bool {
        var matched = false;
        stack.push(pc0);
        while stack.len > 0 {
            let pc = stack.pop();
            if seen[pc] == round { continue; }
            seen[pc] = round;
            match prog[pc] {
                Byte => next.push(pc),
                Look l => stack.push(l.next),       // as if it held: the sets can only grow
                Split sp => { stack.push(sp.second); stack.push(sp.first); },
                Save sv => stack.push(sv.next),
                Match => { matched = true; },
            }
        }
        return matched;
    }

    if reach(entry) { return out; }
    while out.len < MAX_PREFIX {
        front.clear();
        front.append(next);
        next.clear();
        round++;
        var s: bool[256] = [false; 256];
        var matched = false;
        for pc in front {
            match prog[pc] {
                Byte b => {
                    for c in 256 { if sets[b.set][c] { s[c] = true; } }
                    if reach(b.next) { matched = true; }
                },
                _ => {},
            }
        }
        out.push(s);
        if matched { break; }
    }
    return out;
}

// A rough share, in percent, of a byte in typical text, prose, code and
// data alike: the digits rank with the letters, as in the byte-frequency
// table the regex crate picks its prefilter bytes by.
fn frequency(b: u8) -> f64 {
    if b == ' ' { return 15.0; }
    if b >= 'a' && b <= 'z' { return if position("etaoinsrhl", b) >= 0 { 5.0 } else { 1.0 }; }
    if b >= '0' && b <= '9' { return 2.0; }
    if b >= 'A' && b <= 'Z' { return 0.5; }
    if b == '\n' || position(""".,-/:;"'()=_""", b) >= 0 { return 1.0; }
    if b > ' ' && b < 0x7f { return 0.2; }
    return 0.05;
}

// The prefix test for these prefix sets: the pair of positions, or the one
// position, whose bytes are rarest by `frequency`, and the share of
// positions it is expected to let through.
fn choose_filter(prefix: (bool[256])[:]) -> Prefilter, f64 {
    var share: f64[>..] = [];
    for &s in prefix {
        var f = 0.0;
        for b in 256 { if s[b] { f += frequency(b as u8); } }
        share.push(f / 100.0);
    }
    var best = 1.0;
    var at1 = 0;
    var at2 = 0;
    for j in prefix.len {
        for k in j..prefix.len {
            let p = if j == k { share[j] } else { share[j] * share[k] };
            if p < best { best = p; at1 = j; at2 = k; }
        }
    }
    guard prefix.len > 0 else {
        let none = byte_set([false; 256]);
        return Prefilter { len: 0, at1: 0, at2: 0, set1: none, set2: none }, 1.0;
    }
    return Prefilter { len: prefix.len, at1: at1, at2: at2, set1: byte_set(prefix[at1]),
                       set2: byte_set(prefix[at2]) }, best;
}

// The byte classes of a program's sets: two bytes share a class when every
// set treats them alike, so a DFA needs a column per class rather than per
// byte. Classes are numbered in the order of their first byte.
fn byte_classes(sets: (bool[256])[:]) -> u8[256] {
    var classes: u8[256] = [0; 256];
    for &s in sets {
        var split: i32[512] = [-1; 512];    // (class, in s) -> refined class
        var n:     i32      = 0;
        for b in 256 {
            let k = classes[b] as i64 * 2 + (if s[b] { 1 } else { 0 });
            if split[k] < 0 { split[k] = n; n++; }
            classes[b] = split[k] as u8;
        }
    }
    return classes;
}

// --- the DFAs ----------------------------------------------------------------------

// The DFA of a program, by subset construction. A state is the
// priority-ordered list of the Byte instructions its threads wait at, and
// whether a thread has matched. With `leftmost` the list ends at the first
// match, which drops every thread of lower priority, as leftmost-first
// semantics wants; without it every thread runs on, so that the reverse DFA
// sees each place a match can start. `skip_start` makes the start state
// special, for a search that hands it to a skip loop. A DFA that would be too
// large to build sets `too_big` and comes back empty.
//
// With `looks`, the program has assertions, which the next byte settles:
// the list holds every instruction the threads reached, in the order they
// were reached, a state records the kind of byte before it, and `matched`
// says a thread matched where the state was entered from. A transition
// first settles the list at the state's position, knowing the bytes on
// either side, by following the threads again from the list in its order:
// an assertion that holds lets its thread on, a Byte steps over the byte
// into the next state's list, and a Match matches. The list must hold the
// instructions between as well, the order of preference depending on which
// thread reaches an instruction first.
fn compute_canon(prog: Inst[:]) -> i64[4] {
    var canon: i64[4] = [0, 1, 2, 3];
    for k in 1..4 {
        for j in k {
            var alike = true;
            for &inst in prog {
                match inst {
                    Look l => { for after in 4 { if holds(l.look, j, after) != holds(l.look, k, after) { alike = false; } } },
                    _ => {},
                }
            }
            if alike { canon[k] = canon[j]; break; }
        }
    }
    return canon;
}

fn build_dfa(prog: Inst[:], sets: (bool[256])[:], classes: u8[256], start_pc: i32,
             leftmost: bool, skip_start: bool, looks: bool, max_states: i64, too_big: bool&) -> Dfa {
    var reps: u8[>..] = [];         // the first byte of each class
    for b in 256 { if classes[b] == reps.len { reps.push(b as u8); } }
    let stride = reps.len;
    let columns = if looks { stride + 1 } else { stride };     // and the end of the text

    // The kinds of byte before a position that the program's assertions
    // tell apart: each kind stands for the first kind like it, so states
    // that differ only in kinds alike are one.
    let canon = compute_canon(prog);

    var lists:    i32[>..]  = [];   // every state's instructions, back to back
    var bounds:   i64[>..]  = [0];  // state k's are lists[bounds[k]..bounds[k + 1]]
    var matching: bool[>..] = [];
    var kinds:    i64[>..]  = [];   // the kind of byte before each state
    var keys:     u8[>..]   = [];   // the same lists, encoded as dictionary keys
    var index = dictionary<const u8[:], i32> {};
    var trans: i32[>..] = [];       // by state index, `columns` entries per state

    var list: i32[>..] = [];        // the state being made
    var matched = false;
    var before = AT_EDGE;
    var probe: u8[>..]  = [];
    var seen:  i32[>..] = [];
    seen.resize(prog.len, -1);
    var round: i32       = 0;
    var stack: i32[>..<] = [];
    // The settling of a state's list, at its own position, keeps apart
    // from the next state's: one instruction can wait at both.
    var here: i32[>..] = [];
    here.resize(prog.len, -1);
    var here_round: i32       = 0;
    var pending:    i32[>..<] = [];

    // Adds the threads pc leads to without consuming a byte, in priority
    // order; true if a match cut the list short. With `looks` a thread
    // waits at an assertion or a match for the next byte.
    fn follow(pc0: i32) -> bool {
        stack.push(pc0);
        while stack.len > 0 {
            let pc = stack.pop();
            if seen[pc] == round { continue; }
            seen[pc] = round;
            if looks { list.push(pc); }
            match prog[pc] {
                Byte => if !looks { list.push(pc); },
                Look => {},
                Split sp => { stack.push(sp.second); stack.push(sp.first); },
                Save sv => stack.push(sv.next),
                Match => {
                    if !looks { matched = true; }
                    if leftmost { stack.clear(); return true; }
                },
            }
        }
        return false;
    }

    // Follows the threads from pc0 again, at the position of a state with
    // bytes of kinds `kind_before` and `kind_after` on either side, stepping
    // their Bytes over class c (none at the end); true if a match cut the
    // lists short.
    fn settle(pc0: i32, kind_before: i64, kind_after: i64, c: i64) -> bool {
        pending.push(pc0);
        while pending.len > 0 {
            let pc = pending.pop();
            if here[pc] == here_round { continue; }
            here[pc] = here_round;
            match prog[pc] {
                Byte b => if c < stride && sets[b.set][reps[c]] && follow(b.next) { pending.clear(); return true; },
                Look l => if holds(l.look, kind_before, kind_after) { pending.push(l.next); },
                Split sp => { pending.push(sp.second); pending.push(sp.first); },
                Save sv => pending.push(sv.next),
                Match => {
                    matched = true;
                    if leftmost { pending.clear(); return true; }
                },
            }
        }
        return false;
    }

    // The state for `list`, `matched` and `before`, made if it is new.
    fn intern() -> i32 {
        // Without a thread at an assertion, the list comes to its Bytes and
        // Match, and the kind before does not matter.
        var kept = 0;
        if looks {
            var waits = false;
            for pc in list { match prog[pc] { Look => { waits = true; }, _ => {} } }
            if waits {
                kept = canon[before];
            } else {
                var n = 0;
                for pc in list {
                    match prog[pc] {
                        Byte => { list[n] = pc; n++; },
                        Match => { list[n] = pc; n++; },
                        _ => {},
                    }
                }
                list.resize(n, 0);
            }
        }
        probe.clear();
        for pc in list { format_uleb(probe, pc); }
        probe.push(if matched { 1 } else { 0 });
        probe.push(kept as u8);
        let known = index.get(probe);
        if known { return known; }
        let id = matching.len as i32;
        let k = keys.len;
        keys.append(probe);
        index.insert(keys[k..], id);
        lists.append(list);
        bounds.push(lists.len);
        matching.push(matched);
        kinds.push(kept);
        guard matching.len <= max_states && lists.len * columns <= MAX_WORK else {
            too_big = true;
            return Dfa { start: 0, match_end: 1, special: 1, eoi: 0, starts: [0; 4], trans: [0] } from build_dfa;
        }
        return id;
    }

    fn begin() {
        list.clear();
        matched = false;
        round++;
    }

    begin();
    intern();                       // 0: the dead state, with no threads
    var starts: i32[>..] = [];      // by the kind of byte before the start
    for b in (if looks { 4 } else { 1 }) {
        begin();
        follow(start_pc);
        before = b;
        starts.push(intern());
    }
    let start = starts[0];
    var k = 0;
    while k < matching.len {
        for c in columns {
            begin();
            if looks {
                here_round++;
                let after = if c == stride { AT_EDGE } else { kind(reps[c]) };
                for at in bounds[k]..bounds[k + 1] {
                    if settle(lists[at], kinds[k], after, c) { break; }
                }
                before = after;
            } else {
                for at in bounds[k]..bounds[k + 1] {
                    match prog[lists[at]] {
                        Byte b => if sets[b.set][reps[c]] && follow(b.next) { break; },
                        _ => {},
                    }
                }
            }
            trans.push(intern());
        }
        k++;
    }

    // With `looks`, the states no match can be reached from are dead: found
    // by walking the transitions back from the match states.
    var live: bool[>..] = [];
    live.resize(matching.len, true);
    if looks {
        for s in matching.len { live[s] = matching[s]; }
        var first: i64[>..] = [];       // state t's predecessors are from[first[t]..first[t + 1]]
        first.resize(matching.len + 1, 0);
        for t in trans { first[t + 1]++; }
        for t in matching.len { first[t + 1] += first[t]; }
        var fill: i64[>..] = copy(first);
        var from: i32[>..] = [];
        from.resize(trans.len, 0);
        for t, at in trans {
            from[fill[t]] = (at / columns) as i32;
            fill[t]++;
        }
        var work: i32[>..<] = [];
        for s in matching.len { if live[s] { work.push(s as i32); } }
        while work.len > 0 {
            let t = work.pop();
            for at in first[t]..first[t + 1] {
                let s = from[at];
                if !live[s] { live[s] = true; work.push(s); }
            }
        }
    }

    // Renumbered: the dead state, the match states, the start states if they
    // are special, then the rest. The states not live are the dead state.
    var placed: bool[>..] = [];
    placed.resize(matching.len, false);
    placed[0] = true;
    var order: i32[>..] = [0];
    for s in 1..matching.len { if matching[s] { order.push(s as i32); placed[s] = true; } }
    let match_end = order.len;
    if skip_start {
        for s in starts { if live[s] && !placed[s] { order.push(s); placed[s] = true; } }
    }
    let special = order.len;
    for s in 1..matching.len { if live[s] && !placed[s] { order.push(s as i32); } }
    var number: i32[>..] = [];
    number.resize(matching.len, 0);
    for old, new in order { number[old] = new as i32; }
    let width = columns as i32;
    var table: i32[>..] = [];
    for old in order {
        for c in columns { table.push(number[trans[old * columns + c]] * width); }
    }
    var numbered: i32[4] = [0; 4];
    for s, b in starts { numbered[b] = number[s] * width; }
    return Dfa {
        start:     number[start] * width,
        match_end: match_end as i32 * width,
        special:   special as i32 * width,
        eoi:       stride as i32,
        starts:    numbered,
        trans:     copy(table),
    };
}

// --- searching ----------------------------------------------------------------------

// The prefix test's next position at or after i where a match can start;
// text.len if there is none.
inline fn skip_prefix(f: Prefilter&, text: u8[:], i: i64) -> i64 requires i >= 0 {
    let fits = text.len - f.len + 1;    // the positions a match fits at
    guard i < fits else { return text.len; }
    // The first position from i on whose bytes at1 and at2 on pass the tests.
    let p = if f.at1 == f.at2 { find_any(text[i + f.at1..fits + f.at1], f.set1) }
            else { find_pair(text[i + f.at1..fits + f.at2], f.set1, f.at2 - f.at1, f.set2) };
    return if p >= 0 { i + p } else { text.len };
}

// The inner byte's next position at or after i where a match can start:
// where the part before an inner byte starts, found by running its reverse
// DFA back from the byte, no further than i or than the inner byte before.
fn skip_inner(re: Regex&, text: u8[:], i: i64) -> i64 requires i >= 0 {
    var lo = i;
    var q = i;
    while q < text.len {
        let k = find_any(text[q..], re.inner);
        if k < 0 { break; }
        q += k;
        let s = scan_back(re, re.before, text, lo, q);
        if s >= 0 { return s; }
        q++;
        lo = q;
    }
    return text.len;
}

fn skip_teddy(t: const search::Teddy&, text: const u8[:], i: i64) -> i64 {
    let p, _ = search::teddy_find(t, text, i);
    return if p >= 0 { p } else { text.len };
}

inline fn skip_prefix_lit(f: Prefilter&, lit: const u8[:], text: u8[:], i: i64) -> i64 {
    if lit.len == 0 { return skip_prefix(f, text, i); }
    let fits = text.len - max(f.len, lit.len) + 1;
    if i >= fits { return text.len; }
    let end = min(text.len, fits + lit.len - 1);
    let hit = find_bytes(text[i..end], lit);
    return if hit >= 0 && i + hit < fits { i + hit } else { text.len };
}

// Where the search goes on when the forward DFA is in its start state at
// i, which no match starts before: the first position a match can start at.
fn resume(re: Regex&, text: u8[:], i: i64) -> i64 {
    match re.skip {
        Prefix => skip_prefix(re.filter, text, i),
        PrefixLit => skip_prefix_lit(re.filter, re.prefix_lit, text, i),
        Inner => skip_inner(re, text, i),
        Teddy => skip_teddy(re.teddy, text, i),
        Scan => i,
        Line => i,      // find_end_looks takes the line skip itself
    }
}

// The line skip's next position at or after i where a match can start: the
// next line start, or text.len.
fn skip_line(re: Regex&, text: u8[:], i: i64) -> i64 {
    if i == 0 || text[i - 1] == '\n' { return i; }
    let k = find_any(text[i..], re.inner);
    return if k >= 0 { i + k + 1 } else { text.len };
}

pure fn anchored_lit_find(re: const Regex&, text: const u8[:], at: i64) -> i64, i64 {
    if at < 0 || at > text.len { return -1, -1; }
    let l = re.literal.len;
    if re.lit_anchor == 1 {
        if at == 0 && text.len >= l && text[..l] == re.literal { return 0, l; }
        return -1, -1;
    }
    if re.lit_anchor == 2 {
        if text.len >= l && text.len - l >= at && text[text.len - l..] == re.literal {
            return text.len - l, text.len;
        }
        return -1, -1;
    }
    if at == 0 && text.len == l && text == re.literal { return 0, l; }
    return -1, -1;
}

// --- Hybrid Lazy-DFA (<= LAZY_MAX_STATES, bit-tagged transitions, 0 idiv) & O(N*M) PikeVM Fallback ---

root struct LazyDfa {
    ready:      bool                         = false,
    thrashed:   bool                         = false,
    is_rev:     bool                         = false,
    stride:     i64                          = 0,
    columns:    i64                          = 0,
    n_states:   i64                          = 0,
    reps:       u8[256]                      = [0; 256],
    canon:      i64[4]                       = [0, 1, 2, 3],
    starts:     i32[4]                       = [0; 4],
    lists:      i32[>..]                     = [],
    bounds:     i64[>..]                     = [],
    state_tags: i32[>..]                     = [], // packed row | LAZY_MATCH_BIT | LAZY_START_BIT
    kinds:      i64[>..]                     = [],
    keys:       u8[>..]                      = [],
    index:      dictionary<const u8[:], i32> = dictionary<const u8[:], i32> {},
    trans:      i32[>..]                     = [],
    seen:       i32[>..]                     = [],
    here:       i32[>..]                     = [],
    round:      i32                          = 0,
    here_round: i32                          = 0,
    stack:      i32[>..<]                    = [],
    pending:    i32[>..<]                    = [],
    list:       i32[>..]                     = [],
    probe:      u8[>..]                      = [],
}

fn lazy_follow(prog: Inst[:], c: LazyDfa&, looks: bool, leftmost: bool, pc0: i32, matched: bool&) -> bool {
    c.stack.push(pc0);
    while c.stack.len > 0 {
        let pc = c.stack.pop();
        if c.seen[pc] == c.round { continue; }
        c.seen[pc] = c.round;
        if looks { c.list.push(pc); }
        match prog[pc] {
            Byte => if !looks { c.list.push(pc); },
            Look => {},
            Split sp => { c.stack.push(sp.second); c.stack.push(sp.first); },
            Save sv => c.stack.push(sv.next),
            Match => {
                if !looks { matched = true; }
                if leftmost { c.stack.clear(); return true; }
            },
        }
    }
    return false;
}

fn lazy_settle(prog: Inst[:], sets: (bool[256])[:], c: LazyDfa&,
               looks: bool, leftmost: bool, pc0: i32, kind_before: i64, kind_after: i64, col: i64,
               matched: bool&) -> bool {
    c.pending.push(pc0);
    while c.pending.len > 0 {
        let pc = c.pending.pop();
        if c.here[pc] == c.here_round { continue; }
        c.here[pc] = c.here_round;
        match prog[pc] {
            Byte b => if col < c.stride && sets[b.set][c.reps[col]] && lazy_follow(prog, c, looks, leftmost, b.next, matched) {
                c.pending.clear();
                return true;
            },
            Look l => if holds(l.look, kind_before, kind_after) { c.pending.push(l.next); },
            Split sp => { c.pending.push(sp.second); c.pending.push(sp.first); },
            Save sv => c.pending.push(sv.next),
            Match => {
                matched = true;
                if leftmost { c.pending.clear(); return true; }
            },
        }
    }
    return false;
}

fn lazy_intern(prog: Inst[:], c: LazyDfa&, looks: bool, matched: bool, before: i64) -> i32 {
    var kept: i64 = 0;
    if looks {
        var waits = false;
        for pc in c.list { match prog[pc] { Look => { waits = true; }, _ => {} } }
        if waits {
            kept = c.canon[before];
        } else {
            var n: i64 = 0;
            for pc in c.list {
                match prog[pc] {
                    Byte => { c.list[n] = pc; n += 1; },
                    Match => { c.list[n] = pc; n += 1; },
                    _ => {},
                }
            }
            c.list.resize(n, 0);
        }
    }
    c.probe.clear();
    for pc in c.list { format_uleb(c.probe, pc); }
    c.probe.push(if matched { 1 } else { 0 });
    c.probe.push(kept as u8);
    let known = c.index.get(c.probe);
    if known { return known; }
    if c.n_states >= LAZY_MAX_STATES || c.lists.len + c.list.len > LAZY_MAX_LISTS {
        c.thrashed = true;
        return LAZY_THRASH;
    }
    let id = c.n_states as i32;
    c.n_states += 1;
    let k = c.keys.len;
    c.keys.append(c.probe);
    c.index.insert(c.keys[k..], id);
    c.lists.append(c.list);
    c.bounds.push(c.lists.len);
    var tag = id * (c.columns as i32);
    if matched { tag |= LAZY_MATCH_BIT; }
    c.state_tags.push(tag);
    c.kinds.push(kept);
    let fill_val = if id == 0 { 0 as i32 } else { LAZY_UNKNOWN };
    for _ in 0..c.columns { c.trans.push(fill_val); }
    return id;
}

fn lazy_init(re: const Regex&, c: LazyDfa&, is_rev: bool) {
    if c.ready { return; }
    c.ready = true;
    c.thrashed = false;
    c.is_rev = is_rev;
    c.stride = 0;
    for b in 256 {
        if re.classes[b] == c.stride {
            c.reps[c.stride] = b as u8;
            c.stride += 1;
        }
    }
    c.columns = if re.looks { c.stride + 1 } else { c.stride };
    let prog = if is_rev { re.rprog[..] } else { re.prog[..] };
    if re.looks { c.canon = compute_canon(prog); }
    let start_pc = if is_rev { re.rentry } else { re.head };
    let leftmost = !is_rev;
    c.bounds.push(0);
    c.seen.resize(prog.len, -1);
    c.here.resize(prog.len, -1);
    c.round = 0;
    c.here_round = 0;
    // State 0: dead state (empty list, tag == 0, self-looping transitions = 0).
    c.list.clear();
    let _ = lazy_intern(prog, c, re.looks, false, AT_EDGE);
    let n_starts = if re.looks { 4 } else { 1 };
    for b in 0..n_starts {
        c.list.clear();
        c.round += 1;
        var matched = false;
        let _ = lazy_follow(prog, c, re.looks, leftmost, start_pc, matched);
        let sid = lazy_intern(prog, c, re.looks, matched, b);
        if sid < 0 { c.thrashed = true; return; }
        if !is_rev && re.skip != Skip.Scan && (c.state_tags[sid] & LAZY_MATCH_BIT) == 0 {
            c.state_tags[sid] |= LAZY_START_BIT;
        }
        c.starts[b] = c.state_tags[sid];
    }
}

fn lazy_step(re: const Regex&, c: LazyDfa&, s_tag: i32, col: i64) -> i32 {
    let row = s_tag & LAZY_ROW_MASK;
    let idx = row + col;
    let cached = c.trans[idx];
    if cached != LAZY_UNKNOWN { return cached; }
    let prog = if c.is_rev { re.rprog[..] } else { re.prog[..] };
    let leftmost = !c.is_rev;
    let sid = row / c.columns;
    c.list.clear();
    c.round += 1;
    var matched = false;
    var before: i64 = AT_EDGE;
    let b0 = c.bounds[sid];
    let b1 = c.bounds[sid + 1];
    if re.looks {
        c.here_round += 1;
        let after = if col == c.stride { AT_EDGE } else { kind(c.reps[col]) };
        for at in b0..b1 {
            if lazy_settle(prog, re.sets, c, true, leftmost, c.lists[at], c.kinds[sid], after, col, matched) {
                break;
            }
        }
        before = after;
    } else {
        for at in b0..b1 {
            match prog[c.lists[at]] {
                Byte b => if re.sets[b.set][c.reps[col]] && lazy_follow(prog, c, false, leftmost, b.next, matched) { break; },
                _ => {},
            }
        }
    }
    let next_sid = lazy_intern(prog, c, re.looks, matched, before);
    if next_sid < 0 { return LAZY_THRASH; }
    let next_tag = c.state_tags[next_sid];
    c.trans[idx] = next_tag;
    return next_tag;
}

enum PikeFrame { Visit { pc: i32 }, Unsave { slot: i32, old: i64 } }

// Guaranteed O(N * M) Thompson/Cox PikeVM fallback (used on Lazy-DFA cache thrash AND >256 KiB capture spans).
// Uses 2-buffer ping-pong (`pc0`/`pc1`, `sl0`/`sl1`) for zero per-byte thread list copying.
fn pikevm_exec(re: const Regex&, text: const u8[:], start_at: i64, end_limit: i64,
               anchored: bool, need_slots: bool, slots_out: i64[:]) -> i64, i64 {
    if start_at < 0 || end_limit > text.len || start_at > end_limit { return -1, -1; }
    let prog = re.prog;
    let sets = re.sets;
    let n_slots: i64 = if need_slots { 2 * re.groups } else { 2 };
    var pc0: i32[>..] = [];
    var pc1: i32[>..] = [];
    var sl0: i64[>..] = [];
    var sl1: i64[>..] = [];
    var tmp_slots: i64[>..] = [];
    tmp_slots.resize(n_slots, -1);
    var best_slots: i64[>..] = [];
    best_slots.resize(n_slots, -1);
    var seen: i32[>..] = [];
    seen.resize(prog.len, -1);
    var round: i32 = 0;
    var stack: PikeFrame[>..<] = [];
    var have_match = false;
    var best_start: i64 = -1;
    var best_end: i64 = -1;

    fn add_thread(pc_init: i32, pos: i64, dst_pc: i32[>..]&, dst_slots: i64[>..]&) -> bool {
        stack.push(PikeFrame.Visit { pc: pc_init });
        while stack.len > 0 {
            match stack.pop() {
                Unsave u => { tmp_slots[u.slot] = u.old; },
                Visit v => {
                    if seen[v.pc] == round { continue; }
                    seen[v.pc] = round;
                    match prog[v.pc] {
                        Byte => {
                            dst_pc.push(v.pc);
                            dst_slots.append(tmp_slots[..]);
                        },
                        Split sp => {
                            stack.push(PikeFrame.Visit { pc: sp.second });
                            stack.push(PikeFrame.Visit { pc: sp.first });
                        },
                        Save sv => {
                            if sv.slot < n_slots {
                                stack.push(PikeFrame.Unsave { slot: sv.slot, old: tmp_slots[sv.slot] });
                                tmp_slots[sv.slot] = pos;
                            }
                            stack.push(PikeFrame.Visit { pc: sv.next });
                        },
                        Look l => {
                            if holds(l.look, kind_before(text, pos), kind_at(text, pos)) {
                                stack.push(PikeFrame.Visit { pc: l.next });
                            }
                        },
                        Match => {
                            if !anchored || pos == end_limit {
                                best_slots[..].copy_from(tmp_slots[..]);
                                best_start = best_slots[0];
                                best_end = pos;
                                have_match = true;
                                while stack.len > 0 {
                                    match stack.pop() {
                                        Unsave u => { tmp_slots[u.slot] = u.old; },
                                        _ => {},
                                    }
                                }
                                return true;
                            }
                        },
                    }
                },
            }
        }
        return false;
    }

    fn step_pos(pos: i64, src_pc: i32[>..]&, src_sl: i64[>..]&, dst_pc: i32[>..]&, dst_sl: i64[>..]&) -> bool {
        if src_pc.len == 0 && (anchored || have_match) { return false; }
        let ch = text[pos];
        round += 1;
        dst_pc.clear();
        dst_sl.clear();
        var cut = false;
        for ti in 0..src_pc.len {
            match prog[src_pc[ti]] {
                Byte b => {
                    if sets[b.set][ch] {
                        let base = ti * n_slots;
                        tmp_slots[..].copy_from(src_sl[base..base + n_slots]);
                        if add_thread(b.next, pos + 1, dst_pc, dst_sl) {
                            cut = true;
                            break;
                        }
                    }
                },
                _ => {},
            }
        }
        if !cut && !anchored && !have_match {
            fill(tmp_slots[..], -1);
            let _ = add_thread(re.entry, pos + 1, dst_pc, dst_sl);
        }
        return true;
    }

    round += 1;
    fill(tmp_slots[..], -1);
    let _ = add_thread(re.entry, start_at, pc0, sl0);

    var use_0 = true;
    for pos in start_at..end_limit {
        let keep = if use_0 { step_pos(pos, pc0, sl0, pc1, sl1) } else { step_pos(pos, pc1, sl1, pc0, sl0) };
        if !keep { break; }
        use_0 = !use_0;
    }
    if have_match && need_slots {
        slots_out[..n_slots].copy_from(best_slots[..]);
    }
    return best_start, best_end;
}

inline fn pikevm_find(re: const Regex&, text: const u8[:], lo: i64, hi: i64) -> i64, i64 {
    var dummy: i64[2] = [-1, -1];
    return pikevm_exec(re, text, lo, hi, false, false, dummy[..]);
}

// Finds match end via bit-tagged Hybrid Lazy-DFA (0 idiv, 0 side-array loads per byte!).
// Sets `out_start >= 0` when falling back to PikeVM so callers can skip a redundant reverse scan.
fn find_end_lazy_cached(re: Regex&, c: LazyDfa&, text: u8[:], at: i64, out_start: i64&) -> i64 {
    out_start = -1;
    if !c.ready { lazy_init(re, c, false); }
    if c.thrashed {
        let ps, pe = pikevm_find(re, text, at, text.len);
        out_start = ps;
        return pe;
    }
    if re.looks {
        fn resume_l(i: i64) -> i64 {
            match re.skip {
                Prefix => skip_prefix(re.filter, text, i),
                PrefixLit => skip_prefix_lit(re.filter, re.prefix_lit, text, i),
                Line => skip_line(re, text, i),
                Teddy => skip_teddy(re.teddy, text, i),
                _ => i,
            }
        }
        var last: i64 = -1;
        var i = resume_l(at);
        var s = c.starts[kind_before(text, i)];
        while i < text.len {
            let col = re.classes[text[i]] as i64;
            var nxt = c.trans[(s & LAZY_ROW_MASK) + col];
            if nxt < 0 {
                nxt = lazy_step(re, c, s, col);
                if nxt == LAZY_THRASH {
                    let ps, pe = pikevm_find(re, text, at, text.len);
                    out_start = ps;
                    return pe;
                }
            }
            s = nxt;
            if s == 0 { return last; }
            if (s & LAZY_MATCH_BIT) != 0 {
                last = i;
            } else if (s & LAZY_START_BIT) != 0 {
                i = resume_l(i + 1);
                s = c.starts[kind_before(text, i)];
                continue;
            }
            i += 1;
        }
        var se = c.trans[(s & LAZY_ROW_MASK) + c.stride];
        if se < 0 {
            se = lazy_step(re, c, s, c.stride);
            if se == LAZY_THRASH {
                let ps, pe = pikevm_find(re, text, at, text.len);
                out_start = ps;
                return pe;
            }
        }
        if (se & LAZY_MATCH_BIT) != 0 { last = text.len; }
        return last;
    }
    let start_tag = c.starts[0];
    var s = start_tag;
    var last: i64 = -1;
    if re.nullable { last = at; }
    var i = resume(re, text, at);
    while i < text.len {
        let col = re.classes[text[i]] as i64;
        var nxt = c.trans[(s & LAZY_ROW_MASK) + col];
        if nxt < 0 {
            nxt = lazy_step(re, c, s, col);
            if nxt == LAZY_THRASH {
                let ps, pe = pikevm_find(re, text, at, text.len);
                out_start = ps;
                return pe;
            }
        }
        s = nxt;
        i += 1;
        if s == 0 { return last; }
        if (s & LAZY_START_BIT) != 0 {
            i = resume(re, text, i);
        } else if (s & LAZY_MATCH_BIT) != 0 {
            last = i;
        }
    }
    return last;
}

fn scan_back_lazy_cached(re: Regex&, c: LazyDfa&, text: u8[:], lo: i64, end: i64) -> i64 {
    if !c.ready { lazy_init(re, c, true); }
    if c.thrashed {
        let ps, _ = pikevm_find(re, text, lo, end);
        return ps;
    }
    if re.looks {
        var s = c.starts[kind_at(text, end)];
        var first: i64 = -1;
        var i = end;
        while i > lo {
            let col = re.classes[text[i - 1]] as i64;
            var nxt = c.trans[(s & LAZY_ROW_MASK) + col];
            if nxt < 0 {
                nxt = lazy_step(re, c, s, col);
                if nxt == LAZY_THRASH {
                    let ps, _ = pikevm_find(re, text, lo, end);
                    return ps;
                }
            }
            s = nxt;
            if s == 0 { return first; }
            if (s & LAZY_MATCH_BIT) != 0 { first = i; }
            i -= 1;
        }
        let ecol = if lo == 0 { c.stride } else { re.classes[text[lo - 1]] as i64 };
        var se = c.trans[(s & LAZY_ROW_MASK) + ecol];
        if se < 0 {
            se = lazy_step(re, c, s, ecol);
            if se == LAZY_THRASH {
                let ps, _ = pikevm_find(re, text, lo, end);
                return ps;
            }
        }
        if (se & LAZY_MATCH_BIT) != 0 { first = lo; }
        return first;
    }
    var s = c.starts[0];
    var first: i64 = -1;
    if (s & LAZY_MATCH_BIT) != 0 { first = end; }
    var i = end;
    while i > lo {
        let col = re.classes[text[i - 1]] as i64;
        var nxt = c.trans[(s & LAZY_ROW_MASK) + col];
        if nxt < 0 {
            nxt = lazy_step(re, c, s, col);
            if nxt == LAZY_THRASH {
                let ps, _ = pikevm_find(re, text, lo, end);
                return ps;
            }
        }
        s = nxt;
        i -= 1;
        if s == 0 { break; }
        if (s & LAZY_MATCH_BIT) != 0 { first = i; }
    }
    return first;
}

// The end of the leftmost-first match that starts at or after `at`, or -1.
fn find_end(re: Regex&, text: u8[:], at: i64) -> i64 {
    if re.lit_anchor != 0 {
        let _, e = anchored_lit_find(re, text, at);
        return e;
    }
    if re.lazy {
        var fc = LazyDfa {};
        var dummy_s: i64 = -1;
        return find_end_lazy_cached(re, fc, text, at, dummy_s);
    }
    if re.looks { return find_end_looks(re, text, at); }
    if re.literal.len > 0 {
        if at < 0 || at > text.len { return -1; }
        let p = find_bytes(text[at..], re.literal);
        return if p >= 0 { at + p + re.literal.len } else { -1 };
    }
    if re.pure_teddy {
        let p, pid = search::teddy_find(re.teddy, text, at);
        return if p >= 0 { p + re.teddy.pat_lens[pid] } else { -1 };
    }
    let trans = re.fwd.trans;
    let start = re.fwd.start;
    let special = re.fwd.special;
    var s = start;
    var last: i64 = -1;
    if re.nullable { last = at; }
    var i = resume(re, text, at);
    while i < text.len {
        s = trans[s + re.classes[text[i]]];
        i++;
        if s < special {
            if s >= re.fwd.match_end {
                // back at the start: no thread is alive but the search's own
                i = resume(re, text, i);
            } else if s == 0 {
                return last;
            } else {
                last = i;
            }
        }
    }
    return last;
}

// find_end for a pattern with assertions, whose DFA reports a match on the
// byte after it, or at the end of the text. After a skip, the start state
// is the one for the byte before where the search goes on. (It takes the
// skips itself, so that find_end stays resume's one caller, which inlines
// it.)
fn find_end_looks(re: Regex&, text: u8[:], at: i64) -> i64 {
    let trans = re.fwd.trans;
    let starts = re.fwd.starts;
    let match_end = re.fwd.match_end;
    let special = re.fwd.special;
    fn resume(i: i64) -> i64 {
        match re.skip {
            Prefix => skip_prefix(re.filter, text, i),
            PrefixLit => skip_prefix_lit(re.filter, re.prefix_lit, text, i),
            Line => skip_line(re, text, i),
            Teddy => skip_teddy(re.teddy, text, i),
            _ => i,         // the inner byte is not used with assertions
        }
    }
    var last: i64 = -1;
    var i = resume(at);
    var s = starts[kind_before(text, i)];
    while i < text.len {
        s = trans[s + re.classes[text[i]]];
        if s < special {
            if s == 0 { return last; }
            if s < match_end {
                last = i;
            } else {
                i = resume(i + 1);
                s = starts[kind_before(text, i)];
                continue;
            }
        }
        i++;
    }
    s = trans[s + re.fwd.eoi];
    if s != 0 && s < match_end { last = text.len; }
    return last;
}

// Where the reverse DFA d, run back from `end` no further than `lo`, last
// matches: the leftmost start of a match of its pattern that ends at
// `end`; -1 if there is none.
fn scan_back(re: Regex&, d: Dfa&, text: u8[:], lo: i64, end: i64) -> i64
    requires lo >= 0 && end <= text.len
{
    if re.looks { return scan_back_looks(re, d, text, lo, end); }
    let trans = d.trans;
    let match_end = d.match_end;
    var s = d.start;
    var first: i64 = -1;
    if s < match_end { first = end; }
    var i = end;
    while i > lo {
        s = trans[s + re.classes[text[i - 1]]];
        i--;
        if s < match_end {
            if s == 0 { break; }
            first = i;
        }
    }
    return first;
}

// scan_back for a pattern with assertions, whose DFA reports a match a
// byte late: the byte before `lo`, or the start of the text, settles
// whether a match starts at `lo`. The assertions see the text beyond `lo`
// and `end`, as the crate's do beyond a search's bounds.
fn scan_back_looks(re: Regex&, d: Dfa&, text: u8[:], lo: i64, end: i64) -> i64
    requires lo >= 0 && end <= text.len
{
    let trans = d.trans;
    let match_end = d.match_end;
    var s = d.starts[kind_at(text, end)];
    var first: i64 = -1;
    var i = end;
    while i > lo {
        s = trans[s + re.classes[text[i - 1]]];
        if s < match_end {
            if s == 0 { return first; }
            first = i;
        }
        i--;
    }
    s = trans[s + (if lo == 0 { d.eoi } else { re.classes[text[lo - 1]] as i32 })];
    if s != 0 && s < match_end { first = lo; }
    return first;
}

// Where the match that ends at `end`, and starts at or after `at`, starts.
fn find_start(re: Regex&, text: u8[:], at: i64, end: i64) -> i64 {
    if re.literal.len > 0 { return end - re.literal.len; }
    if re.pure_teddy {
        var best: i64 = -1;
        for pid in 0..re.teddy.n_pats {
            let po: i64 = re.teddy.pat_offs[pid];
            let pl: i64 = re.teddy.pat_lens[pid];
            let s = end - pl;
            if s >= at && text[s..end] == re.teddy.pats[po..po + pl] {
                if best < 0 || s < best { best = s; }
            }
        }
        return best;
    }
    if re.lazy {
        var rc = LazyDfa {};
        return scan_back_lazy_cached(re, rc, text, at, end);
    }
    return scan_back(re, re.rev, text, at, end);
}

// The leftmost-first match: where it starts and where it ends; -1, -1 if
// there is none.
fn find(re: Regex&, text: u8[:]) -> i64, i64 {
    return find_from(re, text, 0);
}

fn find_from(re: Regex&, text: u8[:], at: i64) -> i64, i64 {
    if at < 0 || at > text.len { return -1, -1; }
    if re.lit_anchor != 0 { return anchored_lit_find(re, text, at); }
    if re.pure_teddy {
        let p, pid = search::teddy_find(re.teddy, text, at);
        if p >= 0 { return p, p + re.teddy.pat_lens[pid]; }
        return -1, -1;
    }
    if re.lazy {
        var fc = LazyDfa {};
        var ps: i64 = -1;
        let e = find_end_lazy_cached(re, fc, text, at, ps);
        if e < 0 { return -1, -1; }
        if ps >= 0 { return ps, e; }
        var rc = LazyDfa {};
        return scan_back_lazy_cached(re, rc, text, at, e), e;
    }
    let e = find_end(re, text, at);
    if e < 0 { return -1, -1; }
    return find_start(re, text, at, e), e;
}

// Whether text holds a match, as the crate's is_match: the reverse DFA,
// which finds where a match starts, is not run.
fn matches(re: Regex&, text: u8[:]) -> bool { find_end(re, text, 0) >= 0 }
fn is_match(re: Regex&, text: u8[:]) -> bool { matches(re, text) }

// F(start, end) for every match, left to right, as the regex crate's
// find_iter yields them: no two overlap, and no empty match comes where the
// previous match ended.
fn each_match<F>(re: Regex&, text: u8[:]) {
    if re.pure_teddy {
        var at = 0;
        while at <= text.len {
            let s, pid = search::teddy_find(re.teddy, text, at);
            if s < 0 { break; }
            let e = s + re.teddy.pat_lens[pid];
            F(s, e);
            at = e;
        }
        return;
    }
    if re.lazy {
        var fc = LazyDfa {};
        var rc = LazyDfa {};
        var at = 0;
        var last_end = -1;
        while at <= text.len {
            var ps: i64 = -1;
            var e = find_end_lazy_cached(re, fc, text, at, ps);
            if e < 0 { break; }
            var s = if ps >= 0 { ps } else { scan_back_lazy_cached(re, rc, text, at, e) };
            if s < 0 { break; }
            if s == e && e == last_end {
                if at == text.len { break; }
                e = find_end_lazy_cached(re, fc, text, at + 1, ps);
                if e < 0 { break; }
                s = if ps >= 0 { ps } else { scan_back_lazy_cached(re, rc, text, at + 1, e) };
                if s < 0 { break; }
            }
            F(s, e);
            at = e;
            last_end = e;
        }
        return;
    }
    var at = 0;
    var last_end = -1;
    while at <= text.len {
        var e = find_end(re, text, at);
        if e < 0 { break; }
        var s = find_start(re, text, at, e);
        if s == e && e == last_end {
            if at == text.len { break; }
            e = find_end(re, text, at + 1);
            if e < 0 { break; }
            s = find_start(re, text, at + 1, e);
        }
        F(s, e);
        at = e;
        last_end = e;
    }
}

// F(part) for each slice of text between matches of re, left to right, as
// the crate's split yields them.
fn each_split<F>(re: Regex&, text: u8[:]) {
    var last = 0;
    each_match(re, text) { s, e =>
        F(text[last..s]);
        last = e;
    };
    F(text[last..]);
}

// The number of matches: what find_iter(text).count() counts. A match that
// cannot be empty is counted from its end alone, as the crate's count()
// does: only a match's start takes the reverse DFA.
fn count(re: Regex&, text: u8[:]) -> i64 {
    var n = 0;
    if re.nullable {
        each_match(re, text) { s, e => n++; };
        return n;
    }
    if re.lazy {
        var fc = LazyDfa {};
        var at = 0;
        var dummy_s: i64 = -1;
        loop {
            let e = find_end_lazy_cached(re, fc, text, at, dummy_s);
            if e < 0 { break; }
            n++;
            at = e;
        }
        return n;
    }
    var at = 0;
    loop {
        let e = find_end(re, text, at);
        if e < 0 { break; }
        n++;
        at = e;
    }
    return n;
}

// --- capture groups --------------------------------------------------------------------

// The capture groups of a match: group k spans slots[2k]..slots[2k + 1] of
// the text, or both are -1 if it took no part in the match. Group 0 is the
// match, and the others are numbered by their opening parentheses.
struct Captures { text: const u8[:], slots: const i64[:] }

// Group k's text; empty if the group took no part in the match.
fn group(c: Captures, k: i64) -> const u8[:] {
    let s = c.slots[2 * k];
    if s < 0 { return c.text[0..0]; }
    return c.text[s..c.slots[2 * k + 1]];
}

// A step of the backtracking search: a thread to explore, or a capture slot
// to restore when the search backs out of the thread that set it.
enum Frame { Explore { pc: i32, at: i64 }, Restore { slot: i32, old: i64 } }

// The capture slots of the leftmost-first match [start, end), by
// backtracking over the program from `start` in priority order using a
// <=256 KiB packed u64 bitset (8x smaller than bool[]), falling back to
// O(N * M) PikeVM whenever `prog.len * width` exceeds 2,097,152 bits!
fn backtrack(re: Regex&, text: u8[:], start: i64, end: i64, slots: i64[:], visited: u64[>..]&) {
    let prog = re.prog;
    let sets = re.sets;
    let width = end - start + 1;
    let max_bits = BACKTRACK_MAX_BYTES * 8;
    if width <= 0 || prog.len <= 0 || prog.len > max_bits / width {
        fill(slots, -1);
        let _, _ = pikevm_exec(re, text, start, end, true, true, slots);
        return;
    }
    let need_bits = prog.len * width;
    let need_words = (need_bits + 63) / 64;
    if visited.len < need_words { visited.resize(need_words, 0); }
    fill(visited[..need_words], 0);
    var stack: Frame[>..<] = [];
    fill(slots, -1);
    stack.push(Frame.Explore { pc: re.entry, at: start });
    while stack.len > 0 {
        match stack.pop() {
            Restore r => { slots[r.slot] = r.old; },
            Explore x => {
                var pc = x.pc;
                var i = x.at;
                loop {
                    let k = pc * width + (i - start);
                    let w = k >> 6;
                    let bit = (1 as u64) << ((k & 63) as! u64);
                    if (visited[w] & bit) != 0 { break; }
                    visited[w] |= bit;
                    match prog[pc] {
                        Byte b => {
                            guard i < end && sets[b.set][text[i]] else { break; }
                            pc = b.next;
                            i++;
                        },
                        Split sp => {
                            stack.push(Frame.Explore { pc: sp.second, at: i });
                            pc = sp.first;
                        },
                        Save sv => {
                            stack.push(Frame.Restore { slot: sv.slot, old: slots[sv.slot] });
                            slots[sv.slot] = i;
                            pc = sv.next;
                        },
                        Match => { return; },
                        Look l => {
                            guard holds(l.look, kind_before(text, i), kind_at(text, i)) else { break; }
                            pc = l.next;
                        },
                    }
                }
            },
        }
    }
}

// The capture slots of the match [start, end): from the groups' places
// where every group has a fixed one, and by bounded backtracking / PikeVM where not.
fn captures(re: Regex&, text: u8[:], start: i64, end: i64, slots: i64[:], visited: u64[>..]&) {
    guard re.placed else { backtrack(re, text, start, end, slots, visited); return; }
    for &p, k in re.places {
        slots[2 * k] = if p.start_back { end - p.start } else { start + p.start };
        slots[2 * k + 1] = if p.end_back { end - p.end } else { start + p.end };
    }
}

// F(captures) for every match each_match finds, as the crate's
// captures_iter yields them. The slots are reused from match to match.
fn each_captures<F>(re: Regex&, text: u8[:]) {
    var slots: i64[>..] = [];
    slots.resize(2 * re.groups, -1);
    var visited: u64[>..] = [];
    each_match(re, text) { s, e =>
        captures(re, text, s, e, slots, visited);
        F(Captures { text: text, slots: slots });
    };
}

// Appends text to out with every match replaced by F(captures), as the
// crate's replace_all with a closure: the text between matches stays as it
// is.
fn format_replaced<F>(out: u8[>..]&, re: Regex&, text: u8[:]) {
    var last = 0;
    each_captures(re, text) { caps =>
        out.append(text[last..caps.slots[0]]);
        out.append(F(caps));
        last = caps.slots[1];
    };
    out.append(text[last..]);
}

// Compile-time syntax validation for `regex"""..."""` tagged literals.
#const_check
pure fn check_quote(pat: const u8[:]) -> const u8[:] {
    var in_class = false;
    var class_len: i64 = 0;
    var parens:    i64 = 0;
    var prev_atom = false;
    var i: i64 = 0;
    while i < pat.len {
        let c = pat[i];
        if in_class {
            if c == 92 {
                if i + 1 >= pat.len { return "regex: trailing backslash in character class"; }
                i += 2;
                class_len += 1;
                continue;
            }
            if c == 93 && class_len > 0 {
                in_class = false;
                prev_atom = true;
                i += 1;
                continue;
            }
            class_len += 1;
            i += 1;
            continue;
        }
        if c == 92 {
            if i + 1 >= pat.len { return "regex: trailing backslash"; }
            prev_atom = true;
            i += 2;
            continue;
        }
        if c == 91 {
            in_class = true;
            class_len = 0;
            i += 1;
            if i < pat.len && pat[i] == 94 { i += 1; }
            continue;
        }
        if c == 40 {
            parens += 1;
            prev_atom = false;
            i += 1;
            if i < pat.len && pat[i] == 63 { i += 1; }
            continue;
        }
        if c == 41 {
            if parens == 0 { return "regex: unmatched ')'"; }
            parens -= 1;
            prev_atom = true;
            i += 1;
            continue;
        }
        if c == 42 || c == 43 || c == 63 {
            if !prev_atom { return "regex: quantifier without preceding atom"; }
            prev_atom = false;
            i += 1;
            if i < pat.len && pat[i] == 63 { i += 1; }
            continue;
        }
        if c == 124 {
            prev_atom = false;
            i += 1;
            continue;
        }
        if c == 94 || c == 36 {
            prev_atom = true;
            i += 1;
            continue;
        }
        prev_atom = true;
        i += 1;
    }
    if in_class { return "regex: unclosed '[' character class"; }
    if parens != 0 { return "regex: unclosed '(' group"; }
    return "";
}

// Entry point for `regex"""..."""` tagged literals; static patterns are
// checked at compile time via `check_quote`.
fn from_quote(pat: const u8[:]) -> Regex {
    var buf: u8[>..] = [];
    buf.append(pat);
    return compile(buf);
}

// Stage 43E (`CP-217`): Compile-time `.rodata` regex baker (with strict `<= 4 KiB` DSB cap!).
// Usage: `#insert #run emit(regex::bake("scan_iso", "[0-9]{4}-[0-9]{2}-[0-9]{2}"));`
// Emits `<fn_name>_find_end`, `<fn_name>_find`, `<fn_name>_is_match` with 0 runtime compile cost.
// Unrolled direct state-switch is emitted ONLY when `!re.looks && n_states <= 16 && trans.len <= 1024`;
// larger DFAs stay compact `.rodata` table-driven to protect the CPU µop cache (DSB).
fn bake_u8_const(out: u8[>..]&, name: const u8[:], vals: const u8[:]) {
    format(out, "const ", name, ": u8[", vals.len, "] = [");
    for i in 0..vals.len {
        if i > 0 { out.append(", "); }
        format(out, vals[i] as i64);
    }
    out.append("];\n");
}

fn bake_i32_const(out: u8[>..]&, name: const u8[:], vals: const i32[:]) {
    format(out, "const ", name, ": i32[", vals.len, "] = [");
    for i in 0..vals.len {
        if i > 0 { out.append(", "); }
        format(out, vals[i] as i64);
    }
    out.append("];\n");
}

fn bake_byteset_const(out: u8[>..]&, name: const u8[:], bs: const ByteSet&) {
    format(out, "const ", name, ": ByteSet = ByteSet { members: [");
    for i in 0..256 {
        if i > 0 { out.append(","); }
        out.append(if bs.members[i] { "true" } else { "false" });
    }
    format(out, "], kind: ", bs.kind as i64, ", invert: ", if bs.invert { "true" } else { "false" },
           ", bytes: [", bs.bytes[0] as i64, ", ", bs.bytes[1] as i64, ", ", bs.bytes[2] as i64, "], lo: [");
    for i in 0..16 {
        if i > 0 { out.append(","); }
        format(out, bs.lo[i] as i64);
    }
    out.append("], hi: [");
    for i in 0..16 {
        if i > 0 { out.append(","); }
        format(out, bs.hi[i] as i64);
    }
    out.append("] };\n");
}

fn bake(fn_name: const u8[:], pat: const u8[:]) -> u8[>..] {
    var err_b: u8[>..] = [];
    var pat_b: u8[>..] = [];
    pat_b.append(pat);
    let re = build(pat_b, err_b, true, MAX_STATES, false);
    var out: u8[>..] = [];
    let pfx = str("_rx_", fn_name, "_");

    // Fast path 1: Pure literal (unanchored or anchored, including empty anchored patterns like `^$`).
    if re.literal.len > 0 || re.lit_anchor != 0 {
        let ll = re.literal.len;
        if ll > 0 {
            bake_u8_const(out, str(pfx, "LIT"), re.literal[..]);
        }
        format(out, "fn ", fn_name, "_find(text: const u8[:], at: i64 = 0) -> i64, i64 {\n");
        format(out, "    if at < 0 || at > text.len { return -1, -1; }\n");
        if ll == 0 {
            if re.lit_anchor == 1 {
                out.append("    if at == 0 { return 0, 0; }\n    return -1, -1;\n}\n");
            } else if re.lit_anchor == 2 {
                out.append("    return text.len, text.len;\n}\n");
            } else if re.lit_anchor == 3 {
                out.append("    if at == 0 && text.len == 0 { return 0, 0; }\n    return -1, -1;\n}\n");
            } else {
                out.append("    return at, at;\n}\n");
            }
        } else if re.lit_anchor == 1 {
            format(out, "    if at == 0 && text.len >= ", ll, " && text[..", ll, "] == ", pfx, "LIT[..] { return 0, ", ll, "; }\n    return -1, -1;\n}\n");
        } else if re.lit_anchor == 2 {
            format(out, "    if text.len >= ", ll, " && text.len - ", ll, " >= at && text[text.len - ", ll, "..] == ", pfx, "LIT[..] { return text.len - ", ll, ", text.len; }\n    return -1, -1;\n}\n");
        } else if re.lit_anchor == 3 {
            format(out, "    if at == 0 && text.len == ", ll, " && text == ", pfx, "LIT[..] { return 0, ", ll, "; }\n    return -1, -1;\n}\n");
        } else {
            format(out, "    let p = find_bytes(text[at..], ", pfx, "LIT[..]);\n");
            format(out, "    if p >= 0 { return at + p, at + p + ", ll, "; }\n    return -1, -1;\n}\n");
        }
        format(out, "fn ", fn_name, "_find_end(text: const u8[:], at: i64 = 0) -> i64 { let _, e = ", fn_name, "_find(text, at); return e; }\n");
        format(out, "fn ", fn_name, "_is_match(text: const u8[:]) -> bool { let s, _ = ", fn_name, "_find(text, 0); return s >= 0; }\n");
        return out;
    }

    // Fast path 2: Pure Teddy multi-literal alternation.
    if re.pure_teddy {
        var pats: (const u8[:])[>..] = [];
        for i in 0..re.teddy.n_pats {
            let po = re.teddy.pat_offs[i] as i64;
            let pl = re.teddy.pat_lens[i] as i64;
            pats.push(re.teddy.pats[po..po + pl]);
        }
        let td_fn = str(pfx, "teddy");
        out.append(search::bake_teddy(td_fn[..], pats[..]));
        bake_i32_const(out, str(pfx, "PLENS"), re.teddy.pat_lens[..re.teddy.n_pats]);
        format(out, "fn ", fn_name, "_find(text: const u8[:], at: i64 = 0) -> i64, i64 {\n");
        format(out, "    let p, pid = ", td_fn, "(text, at);\n");
        format(out, "    if p >= 0 { return p, p + ", pfx, "PLENS[pid]; }\n    return -1, -1;\n}\n");
        format(out, "fn ", fn_name, "_find_end(text: const u8[:], at: i64 = 0) -> i64 { let _, e = ", fn_name, "_find(text, at); return e; }\n");
        format(out, "fn ", fn_name, "_is_match(text: const u8[:]) -> bool { let s, _ = ", fn_name, "_find(text, 0); return s >= 0; }\n");
        return out;
    }

    // General `.rodata` DFA baker (`CLASSES` + `FWD` + `REV`). Fail closed if DFA build failed!
    if re.fwd.trans.len == 0 || re.rev.trans.len == 0 || re.fwd.eoi == 0 {
        out.append("#assert false, \"regex::bake: pattern failed to compile to DFA\";\n");
        return out;
    }
    bake_u8_const(out, str(pfx, "CLS"), re.classes[..]);
    bake_i32_const(out, str(pfx, "REV"), re.rev.trans[..]);

    // `53C-WEB-PE-HYGIENE-V2` (EXP-W4): Specialize `re.skip` SIMD/find_bytes skip loops inside `regex::bake`
    // (respecting the `<= 4 KiB` DSB cap so we convert the 21.9x baked-DFA slowdown into a ~26x speedup!).
    var has_skip = false;
    let skip_fn = str(pfx, "skip");
    if re.skip == Skip.PrefixLit && re.prefix_lit.len > 0 {
        has_skip = true;
        bake_u8_const(out, str(pfx, "PLIT"), re.prefix_lit[..]);
        let min_len = max(re.filter.len, re.prefix_lit.len);
        let ll = re.prefix_lit.len;
        format(out, "inline fn ", skip_fn, "(text: const u8[:], i: i64) -> i64 {\n");
        format(out, "    let fits = text.len - ", min_len - 1, ";\n");
        out.append("    if i >= fits { return text.len; }\n");
        format(out, "    let end = min(text.len, fits + ", ll - 1, ");\n");
        format(out, "    let hit = find_bytes(text[i..end], ", pfx, "PLIT[..]);\n");
        out.append("    return if hit >= 0 && i + hit < fits { i + hit } else { text.len };\n}\n");
    } else if re.skip == Skip.Prefix && re.filter.len > 0 {
        has_skip = true;
        bake_byteset_const(out, str(pfx, "BS1"), re.filter.set1);
        if re.filter.at1 != re.filter.at2 {
            bake_byteset_const(out, str(pfx, "BS2"), re.filter.set2);
        }
        format(out, "inline fn ", skip_fn, "(text: const u8[:], i: i64) -> i64 {\n");
        format(out, "    let fits = text.len - ", re.filter.len - 1, ";\n");
        out.append("    if i >= fits { return text.len; }\n");
        if re.filter.at1 == re.filter.at2 {
            format(out, "    let p = find_any(text[i + ", re.filter.at1, "..fits + ", re.filter.at1, "], ", pfx, "BS1);\n");
        } else {
            format(out, "    let p = find_pair(text[i + ", re.filter.at1, "..fits + ", re.filter.at2, "], ", pfx, "BS1, ", re.filter.at2 - re.filter.at1, ", ", pfx, "BS2);\n");
        }
        out.append("    return if p >= 0 { i + p } else { text.len };\n}\n");
    } else if re.skip == Skip.Teddy && re.teddy.n_pats > 0 {
        has_skip = true;
        var pats: (const u8[:])[>..] = [];
        for i in 0..re.teddy.n_pats {
            let po = re.teddy.pat_offs[i] as i64;
            let pl = re.teddy.pat_lens[i] as i64;
            pats.push(re.teddy.pats[po..po + pl]);
        }
        let td_fn = str(pfx, "teddy");
        out.append(search::bake_teddy(td_fn[..], pats[..]));
        format(out, "inline fn ", skip_fn, "(text: const u8[:], i: i64) -> i64 {\n");
        format(out, "    let p, _ = ", td_fn, "(text, i);\n");
        out.append("    return if p >= 0 { p } else { text.len };\n}\n");
    } else if re.skip == Skip.Inner && !re.looks && re.before.trans.len > 0 && re.before.trans.len <= 1024 {
        has_skip = true;
        bake_byteset_const(out, str(pfx, "INNER"), re.inner);
        bake_i32_const(out, str(pfx, "BEFORE"), re.before.trans[..]);
        format(out, "inline fn ", skip_fn, "(text: const u8[:], i: i64) -> i64 {\n");
        out.append("    var lo = i;\n    var q = i;\n    while q < text.len {\n");
        format(out, "        let k = find_any(text[q..], ", pfx, "INNER);\n");
        out.append("        if k < 0 { break; }\n        q += k;\n");
        format(out, "        var bs: i32 = ", re.before.start as i64, ";\n");
        format(out, "        var first: i64 = if bs < ", re.before.match_end as i64, " { q } else { -1 };\n");
        out.append("        var j = q;\n        while j > lo {\n");
        format(out, "            bs = ", pfx, "BEFORE[bs + ", pfx, "CLS[text[j - 1]]];\n            j -= 1;\n");
        format(out, "            if bs < ", re.before.match_end as i64, " { if bs == 0 { break; } first = j; }\n");
        out.append("        }\n        if first >= 0 { return first; }\n        q += 1;\n        lo = q;\n    }\n    return text.len;\n}\n");
    } else if re.skip == Skip.Line && re.looks {
        has_skip = true;
        format(out, "inline fn ", skip_fn, "(text: const u8[:], i: i64) -> i64 {\n");
        out.append("    if i == 0 || text[i - 1] == '\\n' { return i; }\n");
        out.append("    let k = find_byte(text[i..], '\\n');\n");
        out.append("    return if k >= 0 { i + k + 1 } else { text.len };\n}\n");
    }

    let n_cols = (re.fwd.eoi as i64) + (if re.looks { 1 } else { 0 });
    let n_states = if n_cols > 0 { re.fwd.trans.len / n_cols } else { 0 };
    var nz_edges: i64 = 0;
    if !re.looks && n_states > 0 && n_states <= 16 && re.fwd.trans.len <= 1024 {
        for v in re.fwd.trans { if v != 0 { nz_edges += 1; } }
    }
    let use_switch = !re.looks && n_states > 0 && n_states <= 16 && re.fwd.trans.len <= 1024 && nz_edges <= 128;
    if !use_switch {
        bake_i32_const(out, str(pfx, "FWD"), re.fwd.trans[..]);
    }

    if re.looks {
        bake_i32_const(out, str(pfx, "FSTARTS"), re.fwd.starts[..]);
        bake_i32_const(out, str(pfx, "RSTARTS"), re.rev.starts[..]);
        format(out, "fn ", fn_name, "_find_end(text: const u8[:], at: i64 = 0) -> i64 {\n");
        out.append("    if at < 0 || at > text.len { return -1; }\n");
        out.append("    var last: i64 = -1;\n");
        if has_skip {
            format(out, "    var i = ", skip_fn, "(text, at);\n");
        } else {
            out.append("    var i = at;\n");
        }
        format(out, "    var s = ", pfx, "FSTARTS[if i == 0 { 0 } else { regex::KINDS[text[i - 1]] as i64 }];\n");
        out.append("    while i < text.len {\n");
        format(out, "        s = ", pfx, "FWD[s + ", pfx, "CLS[text[i]]];\n");
        if has_skip && re.fwd.special > re.fwd.match_end {
            format(out, "        if s < ", re.fwd.special as i64, " {\n");
            out.append("            if s == 0 { return last; }\n");
            format(out, "            if s < ", re.fwd.match_end as i64, " {\n                last = i;\n            } else {\n");
            format(out, "                i = ", skip_fn, "(text, i + 1);\n");
            format(out, "                s = ", pfx, "FSTARTS[if i == 0 { 0 } else { regex::KINDS[text[i - 1]] as i64 }];\n");
            out.append("                continue;\n            }\n        }\n");
        } else {
            format(out, "        if s < ", re.fwd.match_end as i64, " {\n            if s == 0 { return last; }\n            last = i;\n        }\n");
        }
        out.append("        i += 1;\n    }\n");
        format(out, "    s = ", pfx, "FWD[s + ", re.fwd.eoi as i64, "];\n");
        format(out, "    if s != 0 && s < ", re.fwd.match_end as i64, " { last = text.len; }\n    return last;\n}\n");
        format(out, "fn ", fn_name, "_find(text: const u8[:], at: i64 = 0) -> i64, i64 {\n");
        format(out, "    let e = ", fn_name, "_find_end(text, at);\n    if e < 0 { return -1, -1; }\n");
        format(out, "    var s = ", pfx, "RSTARTS[if e == text.len { 0 } else { regex::KINDS[text[e]] as i64 }];\n");
        out.append("    var first: i64 = -1;\n    var i = e;\n    while i > at {\n");
        format(out, "        s = ", pfx, "REV[s + ", pfx, "CLS[text[i - 1]]];\n");
        format(out, "        if s < ", re.rev.match_end as i64, " { if s == 0 { return first, e; } first = i; }\n");
        out.append("        i -= 1;\n    }\n");
        format(out, "    s = ", pfx, "REV[s + (if at == 0 { ", re.rev.eoi as i64, " } else { ", pfx, "CLS[text[at - 1]] as i32 })];\n");
        format(out, "    if s != 0 && s < ", re.rev.match_end as i64, " { first = at; }\n    return first, e;\n}\n");
    } else {
        let start_st = re.fwd.start / n_cols;
        let match_st = re.fwd.match_end / n_cols;
        let spec_st  = re.fwd.special / n_cols;
        format(out, "fn ", fn_name, "_find_end(text: const u8[:], at: i64 = 0) -> i64 {\n");
        out.append("    if at < 0 || at > text.len { return -1; }\n");
        format(out, "    var last: i64 = ", if re.nullable { "at" } else { "-1" }, ";\n");
        if has_skip {
            format(out, "    var i = ", skip_fn, "(text, at);\n");
        } else {
            out.append("    var i = at;\n");
        }
        if use_switch {
            format(out, "    var s: i32 = ", start_st, ";\n");
            out.append("    while i < text.len {\n");
            format(out, "        let c = ", pfx, "CLS[text[i]];\n");
            out.append("        s = match s {\n");
            for st in 1..n_states {
                format(out, "            ", st, " => match c {\n");
                for c in 0..n_cols {
                    let nxt = re.fwd.trans[st * n_cols + c] / n_cols;
                    if nxt != 0 {
                        format(out, "                ", c, " => ", nxt, ",\n");
                    }
                }
                out.append("                _ => 0,\n            },\n");
            }
            out.append("            _ => 0,\n        };\n        i += 1;\n");
            if has_skip && spec_st > match_st {
                format(out, "        if s < ", spec_st, " { if s >= ", match_st, " { i = ", skip_fn, "(text, i); } else if s == 0 { return last; } else { last = i; } }\n");
            } else {
                format(out, "        if s < ", match_st, " { if s == 0 { return last; } last = i; }\n");
            }
            out.append("    }\n    return last;\n}\n");
        } else {
            format(out, "    var s: i32 = ", re.fwd.start as i64, ";\n");
            out.append("    while i < text.len {\n");
            format(out, "        s = ", pfx, "FWD[s + ", pfx, "CLS[text[i]]];\n        i += 1;\n");
            if has_skip && re.fwd.special > re.fwd.match_end {
                format(out, "        if s < ", re.fwd.special as i64, " { if s >= ", re.fwd.match_end as i64, " { i = ", skip_fn, "(text, i); } else if s == 0 { return last; } else { last = i; } }\n");
            } else {
                format(out, "        if s < ", re.fwd.match_end as i64, " { if s == 0 { return last; } last = i; }\n");
            }
            out.append("    }\n    return last;\n}\n");
        }
        format(out, "fn ", fn_name, "_find(text: const u8[:], at: i64 = 0) -> i64, i64 {\n");
        format(out, "    let e = ", fn_name, "_find_end(text, at);\n    if e < 0 { return -1, -1; }\n");
        format(out, "    var s: i32 = ", re.rev.start as i64, ";\n");
        format(out, "    var first: i64 = if s < ", re.rev.match_end as i64, " { e } else { -1 };\n");
        out.append("    var i = e;\n    while i > at {\n");
        format(out, "        s = ", pfx, "REV[s + ", pfx, "CLS[text[i - 1]]];\n        i -= 1;\n");
        format(out, "        if s < ", re.rev.match_end as i64, " { if s == 0 { break; } first = i; }\n");
        out.append("    }\n    return first, e;\n}\n");
    }
    format(out, "fn ", fn_name, "_is_match(text: const u8[:]) -> bool { return ", fn_name, "_find_end(text, 0) >= 0; }\n");
    return out;
}
