// Goose compiler — thin pass entry declarations shared across translation
// units so driver/LSP/pass TUs compile independently without pulling in
// other passes' full implementations.
#pragma once

namespace goose {

const char *CompilerVersion();
const char *CompilerSemHash();

// Unified worker-thread cap across all compiler thread pools (parser, codegen, Z3, parallel test runner).
// Honors `GOOSE_JOBS` when set (>= 1) so nested child `goose` invocations never oversubscribe (`8x8=64`).
inline unsigned EffectiveCompilerJobs(size_t task_count, unsigned max_cap = 8u) {
    unsigned hw = std::thread::hardware_concurrency();
    size_t cap = std::min<size_t>(hw ? (size_t)hw : 4u, (size_t)max_cap);
    if (auto gj = getenv("GOOSE_JOBS"); gj && *gj) {
        int j = atoi(gj);
        if (j >= 1) cap = (size_t)j;
    }
    if (task_count > 0) cap = std::min<size_t>(cap, task_count);
    return (unsigned)std::max<size_t>(1u, cap);
}

// An `import a.b.c;` (path a/b/c.goose relative to the importing file's
// package root, §11.1), `import .a.b;` (relative to the importing file), or
// `import name from "source";` (a package: declared by the root file,
// required by any other, docs/design/packages.md §4).
struct Import {
    string path;                     // Slash-separated, no extension.
    bool relative = false;           // Leading dot form.
    string source;                   // The `from` string, "" for none.
    Line line;                       // Of `import`.
    Line end;                        // One past its `;`.
    bool comptimeonly = false;       // `#import`: for the programs of `#run`s alone.
    bool is_platform = false;        // `#platform name;`: resolves root/platform -> pkg -> stdlib/platform.
};

struct FnSpec;

struct ShardSpecRange {
    FnSpec *sp = nullptr;
    size_t off = 0;
    size_t len = 0;
};

struct ShardedProgram {
    string common_h;
    string main_c;
    vector<pair<string, string>> shards;
    vector<int> shard_fileidx;
    vector<vector<ShardSpecRange>> shard_specs;
    vector<string> proto_lines;
};

struct FnBodySpan {
    string name;
    size_t open_off = 0;
    size_t close_off = 0;
};

enum RecheckStatus { RECHECK_OK = 0, RECHECK_ERROR = 1, RECHECK_FALLBACK = 2 };

struct Purity;

// Summarized effects of a specialization, produced by BCE and consumed by Z3.
struct BceEffects {
    set<int> params, grown, intparams;
    set<VarDef *> vars, grownvars, intvars;
    bool opaque = false, intopaque = false;
    bool operator==(const BceEffects &o) const {
        return params == o.params && intparams == o.intparams && vars == o.vars &&
               intvars == o.intvars && opaque == o.opaque && intopaque == o.intopaque &&
               grown == o.grown && grownvars == o.grownvars;
    }
    void Merge(const BceEffects &o) {
        params.insert(o.params.begin(), o.params.end());
        grown.insert(o.grown.begin(), o.grown.end());
        grownvars.insert(o.grownvars.begin(), o.grownvars.end());
        intparams.insert(o.intparams.begin(), o.intparams.end());
        vars.insert(o.vars.begin(), o.vars.end());
        intvars.insert(o.intvars.begin(), o.intvars.end());
        opaque = opaque || o.opaque;
        intopaque = intopaque || o.intopaque;
    }
};

struct BceHotCheck {
    int file = 0, line = 0, depth = 0;
    const char *kind = "";
};

struct BceWitnessEdge {
    int from = 0, to = 0;
    int64_t w = 0;
    uint8_t prov = 1;  // `CP-025`: 1=fact, 2=len_ge0, 3=len_cap, 4=tmp_ival, 5=int_range, 6=ge0, 7=index_bound, 8=lelen, 9=extern_ensures
};

struct BceSubProof {
    string kind;   // "shortest_path", "neg_cycle", "cond_proved"
    int src = 0, dst = 0;
    int64_t bound = 0;
    vector<BceWitnessEdge> edges;
};

struct BceClaim {
    string kind;
    string fn_name;
    int file = 0, line = 0, col = 0;
    vector<BceSubProof> subproofs;
};

struct BceCheckfreeFail {
    Line line;
    string why, msg;
    vector<Diagnostic::Related> related;
    const Node *node = nullptr;
    vector<const Node *> nodes;
};

struct BceLoopInfo {
    ForLoop *f = nullptr;
    string why;
};

struct BceSummary {
    map<FnSpec *, BceEffects> effects;
    map<FnSpec *, int> nsites;
    set<FnSpec *> opaquesites;
    map<pair<int, int>, pair<int, int>> lineout;
    vector<BceHotCheck> hotchecks;
    set<const Node *> hotnodes;   // Kept Index/SliceExpr/Call nodes at loopdepth >= 1
    vector<BceClaim> claims;      // Stage 38A: dual-Farkas witnesses when `--verdict=claims|full`
    vector<BceCheckfreeFail> checkfreefails;  // Step 42-0 (G3): deferred for post-Z3 checkfree discharge
    vector<BceLoopInfo> loops;    // Upstream LoopDeps verdicts for --bce-lines & --reverse-independent
    int idxelided = 0, idxtotal = 0;
    int slelided = 0, sltotal = 0;
    int abelided = 0, abtotal = 0;
    int popelided = 0, assertelided = 0, nochkelided = 0;
    int annotation_fails = 0;
    bool claims_no_abort = false;
};

struct BceSession;
struct BceSessionDeleter { void operator()(BceSession *p) const; };
using BceSessionPtr = unique_ptr<BceSession, BceSessionDeleter>;

struct Json;

constexpr int DEFAULTOPTLEVEL = 2;

struct OptStats {
    int inlined = 0, basecases = 0, folded = 0, propagated = 0, tailloops = 0, reassociated = 0;
};

struct Z3RunConfig {
    int z3bounds = 0;   // 0: off, 1: all kept checks, 2: hot (loopdepth >= 1) only
    bool report = false;
    bool test = false;
    bool mutate = false;
    bool stats = false;
    bool require_proved = false;
    bool elide_all = false;
    bool verdict = false;
    string verdict_format = "text";   // "text", "json", "sarif"
    FILE *msgs = nullptr;
    string verdict_mode;              // "", "audit", "claims", "full"
    string audit_json;
    unsigned z3_rlimit = 2000000;
    bool z3_stats = false;
    int z3_stats_top = 0;             // CP-172: `--z3-stats --top=N` (0 = show all)
    unsigned z3_quake = 0;
    string spec_lock_expected;
    string dump_smt_dir;        // `CP-141`: --dump-smt=<dir> (empty = disabled, 0 ns)
    bool fast_escalated_only = false; // `53B-FAST-ITER`: check only escalated GPU/checkfree/alg/#secret specs
    bool check_refute_user = false;   // `53C-VERIF-P999-SOUNDS`: fail plain `goose check` on refuted user contracts/sealed invs
    struct ExtraVerdictItem {
        string rule;
        string level;
        int file = -1;
        int line = 1;
        int col = 1;
        string msg;
    };
    int unslop_proven = 0;
    int todo_dbg_count = 0;
    vector<ExtraVerdictItem> extra_items;
    string *cert_json_out = nullptr;   // Stage 48A: populated on PASS for `goose build --verdict=full` `.note.gfork.cert`
    string fp_contract;                // CP-185: "off"|"fast" bound into `gfork.cert.v1`
    string hw_leaves_receipt_blake3;   // CP-185: optional 64-hex `verify_hw_leaves` receipt digest bound into `gfork.cert.v1`
};

struct FormatResult {
    bool ok = false;
    string text;
    vector<Diagnostic> diags;
    string internal;
};

struct TextChange {
    size_t start, end;
    string text;
};

// Frontend & formatter (tu_parser.cpp)
vector<Import> ParseFileTop(Ast &ast, const string &filename, const string &source, int fileidx,
                            function<int(const string &, string, Line)> addsource,
                            string_view filens = {},
                            const unordered_map<string_view, string_view> *nsaliases = nullptr,
                            bool is_sub = false,
                            const vector<CachedToken> *ctoks = nullptr,
                            const vector<string> *csvals = nullptr);
uint64_t ScanFileInterface(const string &source, const string &filename, vector<FnBodySpan> &spans);
Block *ParseFnBodyAt(Ast &ast, const string &filename, const string &sub_src, int fileidx,
                     int start_line, SFunction *sf);
Node *ParseStandaloneExpr(Ast &ast, const string &src);
bool InjectContractClause(Ast &ast, SFunction *sf, bool is_ensures, const string &expr,
                          int origin_fileidx = -1);
bool InjectShadowWrapper(Ast &ast, SFunction *sf, const string &ref_name,
                         int origin_fileidx = -1, const string &fallback_name = "",
                         uint64_t sample_every = 64);
bool InstrumentFnBody(Ast &ast, SFunction *sf, const string &before_code, const string &after_code,
                      int origin_fileidx = -1);
void ResolveTypeNames(Ast &ast, size_t start_type = 0);
string SuggestTypeName(const Ast &ast, const TypeName *nm, const vector<GenericParam> *generics);
unique_ptr<Ast> ReparseForViews(Ast &old);
FormatResult Format(string_view input, const string &filename, bool verify_idempotent = false,
                    vector<pair<size_t, size_t>> *spans = nullptr, bool strip_semis = false);
vector<TextChange> LineChanges(string_view from, string_view to, int limit = 2000);
int RunFormat(const vector<string> &args);

// Typechecker (tu_tc_types.cpp)
void TypeCheckProgram(Ast &ast, bool library = false, bool nomain = false, bool skip_unreached = false);
Ast &TypeCheckProgram(unique_ptr<Ast> &tree, bool library = false, bool nomain = false,
                      const function<void()> &reindex = {});
RecheckStatus RecheckSingleFnSpec(Ast &ast, FnSpec *sp, Block *new_body);
void ResetTypeCheckState(Ast &ast);

// Optimizer & static checks (tu_optimize.cpp)
void RunParCheck(Ast &ast);
struct Purity;
struct SFunction;
struct AuditSnapshot {
    struct GlobalSnap {
        int fileidx = -1;
        int line = 1;
        int col = 1;
        string name;
        set<FnSpec *> callees;
        uint32_t direct_mask = 0;
    };
    set<SFunction *> found;
    set<FnSpec *> reached_specs;
    map<FnSpec *, FnSpec *> call_parent;
    vector<GlobalSnap> global_snaps;
};
AuditSnapshot CaptureAuditSnapshot(Ast &ast);
void RunAuditReport(Ast &ast, FILE *msgs, const string &format = "text");
string RunAuditReportJson(Ast &ast);
void RunAuditPolicy(Ast &ast, const string &policy_path, const Purity *purity = nullptr,
                    const AuditSnapshot *snap = nullptr);
OptStats RunOptimizer(Ast &ast, int optlevel, string *dumpspecs = nullptr, bool fast = false,
                      int opt_limit = -1, int *opt_used = nullptr);

// Bounds-check elimination & Claims (tu_bce.cpp)
map<FnSpec *, BceEffects> RunBceRefuteAll(Ast &ast, bool strict_no_extern_bce = false,
                                          bool skip_stdlib_internal = false);
BceSummary RunBcePass(Ast &ast, bool verify_annotations, bool collect_claims = false,
                      bool defer_checkfree = false, int opt_limit = -1, int *opt_used = nullptr,
                      bool strict_no_extern_bce = false,
                      const unordered_set<FnSpec *> *scope_specs = nullptr,
                      bool explain = false, map<FnSpec *, BceEffects> *written = nullptr,
                      BceSessionPtr *session_out = nullptr, bool skip_run = false);
void ThrowUnresolvedCheckfree(Ast &ast, const BceSummary &bce);
void BceRefuseAborts(BceSession *sess, const vector<AbortSite> &aborts, bool throw_on_fail = true);
vector<AbortSite> CollectCodeGenAborts(Ast &ast);
void BceEmitClaims(BceSession *sess, const vector<AbortSite> &aborts, int optlevel,
                   bool claims, bool claimsjson, FILE *claimsout,
                   const string &claimssince, const Json *earlier);
Json LoadClaimsReport(const string &path);
struct ComptimeClaimInfo {
    int64_t kept_checks = 0;
    int64_t simd_loops = 0;
    bool abort_free = false;
    bool bounds_free = false;
};
unordered_map<const SFunction *, ComptimeClaimInfo> CollectComptimeClaims(const Ast &ast);

// Z3 contract prover (tu_z3.cpp)
struct Z3Session;
struct Z3SessionDeleter { void operator()(Z3Session *p) const; };
using Z3SessionPtr = unique_ptr<Z3Session, Z3SessionDeleter>;
Z3SessionPtr Z3SnapshotContracts(Ast &ast, Purity &purity, bool report, FILE *msgs,
                                 unsigned rlimit = 2000000);
int Z3VerifyContracts(Ast &ast, Z3SessionPtr &sess, Purity &purity, const BceSummary *bce,
                      const Z3RunConfig &cfg);
int Z3CheckChcFile(const char *path, unsigned rlimit, FILE *out);
int Z3ProveTlaFile(const char *path, unsigned max_k, unsigned bmc_depth, unsigned rlimit,
                   const string &format, FILE *out);
bool Z3EnsureDllLoaded();

// Language server & API doc printer (tu_lsp.cpp)
int RunLsp(const string &exe, const vector<string> &args);
string DescribeApi(Ast &ast, string_view name, int indexfile = 0, bool shortname = false);

}  // namespace goose
