// Goose compiler — thin interface header for compile-time execution & query driver
// (Phase 39 Step 0: decouples `src/main.cpp` from 4.5k-LOC `comptime.h` + `query.h`).
#pragma once

namespace goose {

struct ComptimeTraceEntry {
    string label;
    double ms = 0.0;
    int64_t rss_mb = 0;
    const char *mode = "jit";   // "jit", "native", "cached"
    int rc = 0;
};

struct ComptimeStats {
    int runs = 0, hits = 0, pure = 0;   // pure: runs and hits whose generator is a pure fn (purity.h)
    double ms = 0;
    vector<ComptimeTraceEntry> trace_entries;
};

struct ComptimeEnv {
    vector<string> stdlibdirs;
    string exe;
    string dumpdir;              // --dump-comptime: where each run's text is written, else beside the file.
    ComptimeStats *stats = nullptr;
    Ast *outer = nullptr;        // The program being parsed: where errors, warnings and nested runs go.
    double limit = 0;            // CPU seconds a run may use; 0 for unlimited (CLI default).
    int64_t steps = 0;           // --comptime-steps: deterministic tick limit (0 = wall-clock only).
    bool cacheonly = false;      // The editor's: use a result that is kept, run nothing.
    bool strict = false;         // --comptime-strict: a read of a file no #import_file declares is an error.
    // --comptime-pure: a generator may call only pure functions and the compiler's hooks
    // (comptime.emit, decls, fail). It reads no file and the clock, so the cache key is complete.
    bool pureonly = false;
    int64_t mem_mb = -1;         // --comptime-mem: RSS cap in MiB (-1 = auto 80% host RAM, 0 = unlimited).
    int64_t stack_depth = 4096;  // --comptime-stack-depth: call-depth infinite-recursion cap (0 = unlimited).
    bool trace = false;          // --comptime-trace: print start/progress/done lines to stderr.
    bool native_opt = false;     // --comptime-opt: run #check #run as cached native --release binary.
    map<string, string> *stale_fallback = nullptr; // LSP last-good `#insert #run` cache (prevents vanishing symbols mid-edit).
    vector<string> cdefines;     // -D defines forwarded to #comptime(native) child builds & cache keys.
    SourceProvider overlay = {}; // --overlay REL=PATH virtual file overrides (read-only, thread-safe).
};

void PrintComptimeTraceSummary(const ComptimeStats &st);
uint64_t ComptimeHash(uint64_t h, string_view s);
string ComptimeHashHex(string_view text);
string HashFnClosureForCas(Ast &ast, const SFunction *root, bool pure_only);
bool HashComptimeSourceGraph(const string &vtext, const string &vpath, const string &dir,
                             const vector<string> &stdlibdirs, const string &exedir,
                             string &out_hex);
void EvaluateComptimeNotes(Ast &ast, const ComptimeEnv &env);
string RunComptime(Ast::ComptimeRequest &rq, string &name, const ComptimeEnv &env);
void RunComptimeBatch(vector<Ast::BatchBakeItem> &items, const ComptimeEnv &env);
void InstallEditorComptime(Ast &ast, const vector<string> &stdlibdirs, const string &exe,
                           map<string, string> *stale_fallback = nullptr);
void RunConstChecks(Ast &ast, const ComptimeEnv &env);
int RunExpects(Ast &ast, const ComptimeEnv &env);
bool RunCheckDirectives(Ast &ast, const Purity &purity, const ComptimeEnv &env,
                        bool frozen = false, set<size_t> *mutated_checks = nullptr);
int RunCodemod(Ast &ast, const Purity &purity, const string &codemod_path,
               const ComptimeEnv &env, bool check_only, FILE *msgs);

int RunQueryValidity(Ast &ast, const string &fn_pat, const string &sources_csv,
                     const string &invalidators_csv, const string &fmt, FILE *out);
int RunQueryEffects(Ast &ast, const Purity &purity,
                    const string &fn_pat, const string &req_csv,
                    const string &fmt, FILE *out, bool assumptions = false);
int RunQueryGoals(Ast &ast, const string &fmt, FILE *out);
int RunQueryTables(const Ast &ast, const Purity &purity, const string &table_csv,
                   bool has_table_opt, const string &fmt, FILE *out);
int RunQueryCache(const Ast *ast, const string &filename, const string &fmt, FILE *out);

struct UnslopConfig {
    string fn_pat = "*";
    int budget = -1;
    int per_file_cap = -1;
    string diff_base;
    string format = "text";
    bool fail_on_proven = false;
    bool is_query = false;
    string level = "proven";   // "proven", "advisory", "structural", "deep"
};

enum class RepairSafety : uint8_t {
    Lossless = 0,
    BehaviorPreserving = 1,
    Advisory = 2,
};

struct UnslopFinding {
    string fix_id;
    string rule;
    string taxon;
    string tier;
    string proof_kind;
    string file;
    int fileidx = -1;
    int line = 0;
    int col = 0;
    int end_line = 0;
    string fn;
    string sym;
    string msg;
    string suggestion;
    string edit_kind;
    int impact = 1;
    bool safe_edit = true;
    RepairSafety safety = RepairSafety::Lossless;
};

struct UnslopReport {
    string root_file;
    int total = 0;
    int proven = 0;
    vector<UnslopFinding> findings;
    bool truncated = false;
};

struct TodoDbgHit {
    string kind;   // "todo" or "dbg"
    int fileidx = -1;
    string file;
    int line = 1;
    int col = 1;
    string fn;
    string detail;
};

struct UnslopSpanEdit {
    int fileidx = -1;
    size_t start = 0;
    size_t end = 0;
    string repl;
};

bool TryUnslopCasPreTc(const Ast &ast, const UnslopConfig &cfg, UnslopReport &rep, bool library = false);
UnslopReport RunUnslopPreOpt(Ast &ast, const Purity &purity, const UnslopConfig &cfg, bool library = false);
void FinalizeUnslopFindings(const UnslopConfig &cfg, vector<UnslopFinding> &all, UnslopReport &rep);
int EmitUnslopReport(const UnslopReport &rep, const UnslopConfig &cfg, FILE *out);
void BeginUnslopDiffBatch();
void EndUnslopDiffBatch();
vector<TodoDbgHit> ScanTodoAborts(const Ast &ast);
vector<UnslopSpanEdit> CollectUnslopSpanEdits(const Ast &ast, const UnslopReport &rep);

}  // namespace goose
