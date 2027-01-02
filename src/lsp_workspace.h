// Goose compiler — the language server's workspace
// (docs/implementation.md §12): the documents the editor has open, served to the
// compiler before the disk; the roots, which are the programs analyzed
// (the entry files the editor configured, and the open files none of
// those reaches); when each is analyzed again; and the diagnostics
// published for a root's files.
#pragma once

namespace goose {

// In main.cpp.
vector<string> StdlibDirs(const string &stdlibdir, const string &exe);
void InstallEditorComptime(Ast &ast, const vector<string> &stdlibdirs, const string &exe,
                           map<string, string> *stale_fallback);
void RunEditorChecks(Ast &ast, const Purity &purity, const vector<string> &stdlibdirs, const string &exe);
vector<tuple<int, size_t, size_t, string>> RunLspUnslopEdits(Ast &ast, const Purity &purity);
void ParseProgram(Ast &ast, const string &rootpath, const vector<string> &stdlibdirs,
                  const string &exedir, const SourceProvider &sources,
                  const SourceProvider &overlay);
int RunOnCompilerStack(const function<int()> &fn);

struct Document {
    string path;        // Canonical.
    string text;
};

// A diagnostic as the protocol's JSON. Its key, the range, severity and
// message it starts with, is what two roots' reports of one error in a
// file both reach share; the related lines after it, an instantiation
// chain, may differ by root.
struct PublishedDiagnostic {
    string json;
    size_t keylen = 0;
    string_view Key() const { return string_view(json).substr(0, keylen); }
};

struct Root {
    string path, key;               // CanonicalPath and PathKey.
    bool configured = false;        // An entry file the editor configured, else an open file.
    unique_ptr<Analysis> analysis;  // The latest that got past resolution, which queries read.
    set<string> files;              // Keys of the files the latest attempt reached.
    set<string> searched;           // Includes missing modules and paths tried before a fallback.
    // The diagnostics the latest attempt gave each file it reached, by
    // URI, an empty list for one it found none in.
    map<string, vector<PublishedDiagnostic>> published;
    map<string, vector<PublishedDiagnostic>> tier2_published; // Async background Tier-2 Z3 diagnostics.
    uint64_t tier2_gen = 0;
    map<string, string> last_good_inserts; // Last cached `#insert #run` text per site (prevents vanishing symbols mid-edit).
    bool dirty = true;
    bool analysiscurrent = false;
    chrono::steady_clock::time_point due;

    // Whether the root is the file or its latest attempt reached it.
    bool Reaches(const string &k) const { return k == key || files.count(k) > 0; }
    bool DependsOn(const string &k) const { return Reaches(k) || searched.count(k) > 0; }
};

struct Workspace {
    Transport &rpc;
    string exe;
    vector<string> stdlibdirs;
    map<string, Document> open;     // By PathKey.
    struct DiskCacheEntry {
        filesystem::file_time_type mtime;
        uintmax_t size = 0;
        string text;
    };
    unordered_map<string, DiskCacheEntry> diskcache;
    vector<unique_ptr<Root>> roots;
    // The commands the client runs itself, which code lenses may name: the
    // protocol has no way to ask, so its initialization options list them
    // (`commands`).
    set<string> clientcommands;
    // The refresh requests the client takes (`workspace/codeLens/refresh`,
    // `workspace/semanticTokens/refresh`, `workspace/inlayHint/refresh`),
    // and the id of the last request the server sent.
    vector<string> refreshes;
    int64_t requests = 0;
    bool effect_inlays = false;  // Opt-in `!` call-site effect inlay hints (`goose.effectInlays`).
    // How long after the last change to a root's files it is analyzed again.
    static constexpr int DEBOUNCE_MS = 150;
    // The analyses let go of, and the thread that frees them (Reap).
    mutex reapm;
    condition_variable reapcv;
    deque<unique_ptr<Analysis>> reapq;
    bool reapstop = false;
    thread reaper;

    // `54A-Z3-DBC-CHECK-DEEP`: Async cancellable Tier-2 background Z3 worker over immutable
    // open-file snapshots. Only the main LSP thread touches `roots` or calls `rpc.Send`.
    struct Tier2Job {
        string root_key, root_path;
        uint64_t gen = 0;
        map<string, string> open_snap;
        vector<string> stdlibdirs;
        shared_ptr<atomic<bool>> cancel;
    };
    struct Tier2Result {
        string root_key;
        uint64_t gen = 0;
        map<string, vector<PublishedDiagnostic>> diags;
        bool has_badges = false;
    };
    mutable mutex tier2_m;
    condition_variable tier2_cv;
    deque<Tier2Job> tier2_q;
    deque<Tier2Result> tier2_done;
    string tier2_active_key;
    shared_ptr<atomic<bool>> tier2_active_cancel;
    bool tier2_stop = false;
    thread tier2_worker;

    Workspace(Transport &r, const string &e, const string &stdlib) : rpc(r), exe(e) {
        stdlibdirs = StdlibDirs(stdlib, exe);
    }

    ~Workspace() {
        {
            lock_guard<mutex> lock(tier2_m);
            tier2_stop = true;
            tier2_q.clear();
            if (tier2_active_cancel) tier2_active_cancel->store(true, memory_order_relaxed);
        }
        tier2_cv.notify_all();
        if (tier2_worker.joinable()) tier2_worker.join();
        {
            lock_guard<mutex> lock(reapm);
            reapstop = true;
        }
        reapcv.notify_all();
        if (reaper.joinable()) reaper.join();
    }

    void CancelTier2(Root &r) {
        r.tier2_gen++;
        r.tier2_published.clear();
        lock_guard<mutex> lock(tier2_m);
        tier2_q.erase(remove_if(tier2_q.begin(), tier2_q.end(),
                                [&](const Tier2Job &j) { return j.root_key == r.key; }),
                      tier2_q.end());
        if (tier2_active_key == r.key && tier2_active_cancel)
            tier2_active_cancel->store(true, memory_order_relaxed);
    }

    void ScheduleTier2(Root &r, const Analysis &an) {
        if (!an.ast || !an.ast->errors.empty()) return;
        bool has_z3_work = false;
        for (auto sf : an.ast->functions) {
            if (!sf || an.ast->StdlibFile(sf->line.fileidx)) continue;
            if (sf->clause || sf->promise || !sf->requires_.empty() || !sf->ensures_.empty() ||
                sf->checkfree || sf->abortfree || Ast::IsGpuKernel(sf) ||
                HasNote(sf->notes, "associative") || HasNote(sf->notes, "commutative") || HasNote(sf->notes, "monoid")) {
                has_z3_work = true;
                break;
            }
            if (sf->body) {
                function<void(Node *)> scan_linv = [&](Node *x) {
                    if (!x || has_z3_work) return;
                    if (auto ie = Is<IfExpr>(x); ie && ie->contract == 3) { has_z3_work = true; return; }
                    x->Children(scan_linv);
                };
                scan_linv(sf->body);
                if (has_z3_work) break;
            }
        }
        if (!has_z3_work) {
            for (auto st : an.ast->structs)
                if (st && st->issealed && !st->invariants.empty() && !an.ast->StdlibFile(st->line.fileidx)) {
                    has_z3_work = true;
                    break;
                }
        }
        if (!has_z3_work) return;
        Tier2Job job;
        job.root_key = r.key;
        job.root_path = r.path;
        job.gen = ++r.tier2_gen;
        for (auto &[k, doc] : open) job.open_snap[k] = doc.text;
        job.stdlibdirs = stdlibdirs;
        job.cancel = make_shared<atomic<bool>>(false);
        lock_guard<mutex> lock(tier2_m);
        tier2_q.erase(remove_if(tier2_q.begin(), tier2_q.end(),
                                [&](const Tier2Job &j) { return j.root_key == r.key; }),
                      tier2_q.end());
        if (tier2_active_key == r.key && tier2_active_cancel)
            tier2_active_cancel->store(true, memory_order_relaxed);
        tier2_q.push_back(std::move(job));
        if (!tier2_worker.joinable()) tier2_worker = thread([this] { Tier2WorkerLoop(); });
        tier2_cv.notify_one();
    }

    void Tier2WorkerLoop() {
        for (;;) {
            Tier2Job job;
            {
                unique_lock<mutex> lock(tier2_m);
                tier2_cv.wait(lock, [&] { return tier2_stop || !tier2_q.empty(); });
                if (tier2_stop) return;
                job = std::move(tier2_q.front());
                tier2_q.pop_front();
                tier2_active_key = job.root_key;
                tier2_active_cancel = job.cancel;
            }
            Tier2Result res;
            res.root_key = job.root_key;
            res.gen = job.gen;
            bool completed = false;
            if (!job.cancel->load(memory_order_relaxed)) {
                auto an = make_unique<Analysis>();
                an->ast = make_unique<Ast>();
                an->ast->cancel = job.cancel.get();
                an->ast->sink = [&](const Diagnostic &d) { an->diags.push_back(d); };
                unordered_map<string, string> disk_snap;
                SourceProvider sources = [&](const string &path) -> const string * {
                    auto key = PathKey(path);
                    if (auto it = job.open_snap.find(key); it != job.open_snap.end()) return &it->second;
                    for (auto &sd : job.stdlibdirs) {
                        auto sk = PathKey(sd);
                        if (!sk.empty() && key.rfind(sk, 0) == 0 &&
                            (key.size() == sk.size() || key[sk.size()] == '/' || key[sk.size()] == '\\'))
                            return nullptr;
                    }
                    if (auto dit = disk_snap.find(key); dit != disk_snap.end()) return &dit->second;
                    string buf;
                    if (!LoadSource(CanonicalPath(path), buf)) return nullptr;
                    return &disk_snap.emplace(key, std::move(buf)).first->second;
                };
                try {
                    RunOnCompilerStack([&]() -> int {
                        InstallEditorComptime(*an->ast, job.stdlibdirs, exe, nullptr);
                        ParseProgram(*an->ast, job.root_path, job.stdlibdirs, DirOf(exe), sources, {});
                        ResolveTypeNames(*an->ast);
                        auto &ast = TypeCheckProgram(an->ast, false, true);
                        if (!ast.errors.empty()) return 0;
                        RunParCheck(ast);
                        if (!ast.errors.empty()) return 0;
                        Purity purity(ast);
                        purity.Run();
                        if (!ast.errors.empty()) return 0;
                        auto written = RunBceRefuteAll(ast);
                        ast.SnapshotPreOptFnHashes();
                        auto zsess = Z3SnapshotContracts(ast, purity, false, nullptr, 500000u);
                        RunOptimizer(ast, 0);
                        auto bce = RunBcePass(ast, false, false, true, -1, nullptr, false, nullptr,
                                              false, &written, nullptr);
                        Z3RunConfig zcfg;
                        zcfg.z3_rlimit = 500000u;
                        zcfg.fast_escalated_only = false;
                        zcfg.check_refute_user = true;
                        zcfg.msgs = nullptr;
                        Z3VerifyContracts(ast, zsess, purity, &bce, zcfg);
                        return 0;
                    });
                    completed = !job.cancel->load(memory_order_relaxed);
                } catch (Cancelled &) {
                    completed = false;
                } catch (CompileError &) {
                    completed = false;
                } catch (const std::exception &) {
                    completed = false;
                }
                if (completed && an->ast && !an->ast->sources.empty()) {
                    an->IndexFiles();
                    map<int, vector<const Diagnostic *>> perfile;
                    for (auto &d : an->diags)
                        if (d.where.fileidx >= 0 && d.where.fileidx < (int)an->ast->sources.size() && d.where.line > 0)
                            perfile[d.where.fileidx].push_back(&d);
                    for (auto &[fi, dlist] : perfile) {
                        auto &out_d = res.diags[an->files[(size_t)fi].uri];
                        for (auto d : dlist) out_d.push_back(RenderDiagnostic(*d, *an, fi));
                    }
                    res.has_badges = true;
                }
            }
            {
                lock_guard<mutex> lock(tier2_m);
                tier2_active_key.clear();
                tier2_active_cancel.reset();
                if (completed && !tier2_stop) tier2_done.push_back(std::move(res));
            }
        }
    }

    bool DrainTier2() {
        deque<Tier2Result> ready;
        {
            lock_guard<mutex> lock(tier2_m);
            if (tier2_done.empty()) return false;
            ready.swap(tier2_done);
        }
        bool any = false;
        bool need_inlay_refresh = false;
        for (auto &res : ready) {
            auto r = FindRoot(res.root_key);
            if (!r || r->dirty || r->tier2_gen != res.gen) continue;
            set<string> touched;
            for (auto &[uri, _] : r->tier2_published) touched.insert(uri);
            for (auto &[uri, _] : res.diags) touched.insert(uri);
            r->tier2_published = std::move(res.diags);
            for (auto &uri : touched) PublishDiagnostics(uri);
            if (res.has_badges) need_inlay_refresh = true;
            any = true;
        }
        if (need_inlay_refresh) {
            for (auto &method : refreshes)
                if (method == "workspace/inlayHint/refresh") Request(method);
        }
        return any;
    }

    // Frees an analysis a root no longer reads, on a thread of its own: a
    // large program's tree takes a tenth of the time to free that it took
    // to check, and the requests that follow a root's analysis (the
    // editor's refreshes among them) or a close would otherwise wait for
    // it. The Ast owns everything it frees, so the next analysis can run
    // meanwhile.
    void Reap(unique_ptr<Analysis> old) {
        if (!old) return;
        lock_guard<mutex> lock(reapm);
        reapq.push_back(std::move(old));
        if (!reaper.joinable())
            reaper = thread([this] {
                unique_lock<mutex> lock(reapm);
                for (;;) {
                    reapcv.wait(lock, [&] { return reapstop || !reapq.empty(); });
                    if (reapq.empty()) return;
                    auto a = std::move(reapq.front());
                    reapq.pop_front();
                    lock.unlock();
                    a.reset();
                    lock.lock();
                }
            });
        reapcv.notify_all();
    }

    // The editor's options: `entryFiles`, the programs to analyze, and
    // `stdlib`, the standard library's directory.
    void Configure(const Json *options) {
        if (!options || options->kind != Json::OBJECT) return;
        if (auto lib = options->Get("stdlib"); lib && lib->kind == Json::STRING && !lib->str.empty())
            stdlibdirs = StdlibDirs(lib->str, exe);
        if (auto ei = options->Get("effectInlays"); ei && ei->kind == Json::BOOL)
            effect_inlays = ei->b;
        if (auto entries = options->Get("entryFiles"); entries && entries->kind == Json::ARRAY) {
            set<string> keep;
            for (auto &e : entries->arr) {
                if (e.kind != Json::STRING || e.str.empty()) continue;
                auto key = PathKey(e.str);
                keep.insert(key);
                if (auto r = FindRoot(key)) r->configured = true;
                else AddRoot(e.str, true);
            }
            for (auto &r : roots)
                if (r->configured && !keep.count(r->key)) r->configured = false;
            PruneUnreached();
        }
        for (auto &r : roots) Dirty(*r, 0);
    }

    Root *FindRoot(const string &key) {
        for (auto &r : roots) if (r->key == key) return r.get();
        return nullptr;
    }

    Root *AddRoot(const string &path, bool configured) {
        auto r = make_unique<Root>();
        r->path = CanonicalPath(path);
        r->key = PathKey(path);
        r->configured = configured;
        Dirty(*r, 0);
        roots.push_back(std::move(r));
        return roots.back().get();
    }

    // A root goes; the files it reached keep the diagnostics the other
    // roots reaching them gave.
    void RemoveRoot(Root *root) {
        auto it = find_if(roots.begin(), roots.end(), [&](const unique_ptr<Root> &r) { return r.get() == root; });
        if (it == roots.end()) return;
        CancelTier2(**it);
        auto gone = std::move(*it);
        roots.erase(it);
        Reap(std::move(gone->analysis));
        for (auto &[uri, diags] : gone->published) PublishDiagnostics(uri);
    }

    bool Reached(const string &key) const {
        for (auto &r : roots) if (r->Reaches(key)) return true;
        return false;
    }

    // Every open file no root reaches becomes a root of its own: one just
    // opened, or one whose root went or stopped reaching it.
    void RootOpenFiles() {
        for (auto &[key, doc] : open) if (!Reached(key)) AddRoot(doc.path, false);
    }

    // An open-file root is dropped where a root reaches its file, which is
    // then checked as part of that program; where a root no longer
    // configured is open, it stays as an open file's root, else it goes.
    // An open file that only the roots gone reached gets a root again.
    void PruneUnreached() {
        for (size_t i = 0; i < roots.size();) {
            auto &r = *roots[i];
            auto reached = false;
            for (auto &o : roots) if (o.get() != &r && o->Reaches(r.key)) reached = true;
            if (!r.configured && (reached || !open.count(r.key))) RemoveRoot(&r);
            else i++;
        }
        RootOpenFiles();
    }

    void Dirty(Root &r, int delayms) {
        CancelTier2(r);
        r.dirty = true;
        r.due = chrono::steady_clock::now() + chrono::milliseconds(delayms);
    }

    static bool AnalyzedTextMatches(const Root &r, const string &key, const string &text) {
        if (!r.analysiscurrent || !r.analysis || !r.analysis->ast) return false;
        auto f = r.analysis->FileOf(key);
        if (f < 0 || (size_t)f >= r.analysis->ast->sources.size()) return false;
        string_view sv(text);
        if (sv.size() >= 3 && sv.compare(0, 3, "\xEF\xBB\xBF") == 0) sv.remove_prefix(3);
        return sv == *r.analysis->ast->sources[(size_t)f].second;
    }

    // A file changed: every root reaching it is analyzed again; an open
    // file no root reaches becomes a root of its own.
    void Touch(const string &key) {
        for (auto &r : roots) if (r->Reaches(key)) Dirty(*r, DEBOUNCE_MS);
        RootOpenFiles();
    }

    // Watch events can repair an incomplete analysis. Closing an overlay
    // can affect only roots that reached or searched for that file.
    void TouchFromDisk(const string &path, const string &key, bool closing = false) {
        auto affected = [&](const unique_ptr<Root> &r) {
            return r->DependsOn(key) || (!closing && !r->analysiscurrent);
        };
        if (any_of(roots.begin(), roots.end(), affected)) {
            string disk;
            auto hasdisk = LoadSource(CanonicalPath(path), disk);
            for (auto &r : roots)
                if (affected(r) && (!r->dirty || r->analysis) &&
                    (!hasdisk || !AnalyzedTextMatches(*r, key, disk)))
                    Dirty(*r, DEBOUNCE_MS);
        }
        RootOpenFiles();
    }

    void Open(const string &uri, const string &text) {
        auto path = PathOfUri(uri);
        if (path.empty()) return;
        auto canon = CanonicalPath(path);
        auto key = PathKey(path);
        open[key] = Document { canon, text };
        for (auto &r : roots)
            if (r->DependsOn(key) && (!r->dirty || r->analysis) && !AnalyzedTextMatches(*r, key, text))
                Dirty(*r, DEBOUNCE_MS);
        RootOpenFiles();
        auto anydirty = false;
        for (auto &r : roots)
            if (r->Reaches(key) && r->dirty) { anydirty = true; break; }
        if (!anydirty) PublishDiagnostics(UriOfPath(canon));
    }

    // An incremental edit: the range (protocol positions) in `text` that
    // `replacement` replaces. Mutates `text` in place (clamped like OffsetOfPosition)
    // and returns true if the text actually changed.
    static bool SpliceInPlace(string &text, const Json &range, const string &replacement) {
        TextIndex t;
        t.Index(text);
        auto pos = [&](const Json *p) {
            return t.OffsetOfPosition(JsonInt(p ? p->Get("line") : nullptr), JsonInt(p ? p->Get("character") : nullptr));
        };
        auto from = range.kind == Json::OBJECT ? pos(range.Get("start")) : 0;
        auto to = range.kind == Json::OBJECT ? pos(range.Get("end")) : text.size();
        from = min(from, text.size());
        to = min(max(to, from), text.size());
        if (to - from == replacement.size() &&
            string_view(text).substr(from, to - from) == replacement)
            return false;
        text.replace(from, to - from, replacement);
        return true;
    }

    // Applies one didChange notification: every incremental edit (one with
    // a range) spliced into the overlay text in order, else the last full
    // text (textDocumentSync Full, and a client that batches a save behind
    // its edits), so that a client sending fragments never reads as the
    // whole file.
    void ChangeEdits(const string &uri, const Json &changes) {
        if (changes.kind != Json::ARRAY || changes.arr.empty()) return;
        auto key = PathKeyOfUri(uri);
        auto it = open.find(key);
        if (it == open.end()) return;
        auto changed = false;
        for (auto &c : changes.arr) {
            if (c.kind != Json::OBJECT) continue;
            if (auto r = c.Get("range"); r && r->kind == Json::OBJECT) {
                if (SpliceInPlace(it->second.text, *r, JsonStr(c.Get("text"))))
                    changed = true;
            } else {
                auto next = JsonStr(c.Get("text"));
                if (next != it->second.text) {
                    it->second.text = std::move(next);
                    changed = true;
                }
            }
        }
        if (changed) Touch(key);
    }

    void Close(const string &uri) {
        auto path = PathOfUri(uri);
        if (path.empty()) return;
        auto key = PathKey(path);
        open.erase(key);
        if (auto r = FindRoot(key); r && !r->configured) RemoveRoot(r);
        TouchFromDisk(path, key, true);   // Its text is the disk's again.
    }

    // The next moment an analysis is due, if any root is dirty (or a Tier-2 Z3 result is ready).
    optional<chrono::steady_clock::time_point> NextDue() const {
        optional<chrono::steady_clock::time_point> due;
        if (auto r = FirstDue()) due = r->due;
        lock_guard<mutex> lock(tier2_m);
        if (!tier2_done.empty()) return chrono::steady_clock::now();
        if (tier2_active_cancel || !tier2_q.empty()) {
            auto poll = chrono::steady_clock::now() + chrono::milliseconds(25);
            if (!due || poll < *due) due = poll;
        }
        return due;
    }

    // The dirty root due first, if any. Prefer configured roots that have
    // never been analyzed yet so they can prune open-file roots before those
    // run standalone.
    const Root *FirstDue() const {
        const Root *next = nullptr;
        auto better = [](const Root &cand, const Root &cur) {
            auto cpri = cand.configured && !cand.analysis;
            auto rpri = cur.configured && !cur.analysis;
            if (cpri != rpri) return cpri;
            return cand.due < cur.due;
        };
        for (auto &r : roots)
            if (r->dirty && (!next || better(*r, *next))) next = r.get();
        return next;
    }
    Root *FirstDue() { return const_cast<Root *>(static_cast<const Workspace *>(this)->FirstDue()); }

    // Analyzes the dirty root due first, if its time has come, and drains completed Tier-2 Z3 jobs.
    bool AnalyzeDue() {
        bool drained = DrainTier2();
        auto next = FirstDue();
        if (!next || next->due > chrono::steady_clock::now()) return drained;
        Analyze(*next);
        return true;
    }

    // Analyzes every dirty root now, its debounce not waited out, so that a
    // request is answered from the documents as they stand when it arrives
    // rather than from the analysis before their last change, or from none
    // yet. A change arriving after the request cancels none of these: the
    // request asks about the text before it.
    void Settle() {
        DrainTier2();
        while (auto next = FirstDue()) Analyze(*next, false);
        DrainTier2();
    }

    // The text of a file as the editor has it, else cached from disk when
    // unchanged (mtime + size match), else null to let ParseProgram report
    // missing files as usual.
    const string *TextOf(const string &path) {
        auto key = PathKey(path);
        if (auto it = open.find(key); it != open.end()) return &it->second.text;
        std::error_code ec;
        auto mt = filesystem::last_write_time(path, ec);
        if (ec) {
            diskcache.erase(key);
            return nullptr;
        }
        auto sz = filesystem::file_size(path, ec);
        if (ec) {
            diskcache.erase(key);
            return nullptr;
        }
        auto cit = diskcache.find(key);
        if (cit != diskcache.end() && cit->second.mtime == mt && cit->second.size == sz)
            return &cit->second.text;
        string buf;
        if (!LoadSource(path, buf)) {
            diskcache.erase(key);
            return nullptr;
        }
        if (diskcache.size() >= 512) diskcache.clear();
        auto &e = diskcache[key];
        e.mtime = mt;
        e.size = sz;
        e.text = std::move(buf);
        return &e.text;
    }
    // One analysis of a root: the whole program as `check` sees it, from
    // the editor's buffers, fetching nothing. Its diagnostics are
    // published for every file it reached; one that got past resolution
    // replaces the analysis queries read. A cancelled one leaves the root
    // dirty for the next; one not cancellable runs to its end.
    void Analyze(Root &r, bool cancellable = true) {
        auto an = make_unique<Analysis>();
        an->ast = make_unique<Ast>();
        an->ast->cancel = cancellable ? &rpc.cancel : nullptr;
        an->ast->exemplars = true;
        an->ast->sink = [&](const Diagnostic &d) { an->diags.push_back(d); };
        set<string> searched;
        SourceProvider sources = [&](const string &path) -> const string * {
            auto key = PathKey(path);
            searched.insert(key);
            if (auto it = open.find(key); it != open.end()) return &it->second.text;
            for (auto &sd : stdlibdirs) {
                auto sk = PathKey(sd);
                if (!sk.empty() && key.rfind(sk, 0) == 0 &&
                    (key.size() == sk.size() || key[sk.size()] == '/' || key[sk.size()] == '\\'))
                    return nullptr; // Let ParseProgram use zero-copy pre-lexed StdlibFileCache!
            }
            return TextOf(path);
        };
        auto complete = false;   // Every import was found, and every file parsed.
        try {
            RunOnCompilerStack([&]() -> int {
                // The parser and the checker go on past the errors they
                // recover from, which the sink collects; the passes after
                // the check want a program without any.
                InstallEditorComptime(*an->ast, stdlibdirs, exe, &r.last_good_inserts);
                ParseProgram(*an->ast, r.path, stdlibdirs, DirOf(exe), sources, {});
                ResolveTypeNames(*an->ast);
                an->parsed = true;
                complete = an->ast->errors.empty();
                // The source's indexes stand on the tree as written, which
                // the check rewrites where it checks in place (a global's
                // initializer); the clones' on the tree as the checker left
                // it: the optimizer then rewrites the bodies, inlining calls
                // and dropping constants, and the nodes the features read
                // with them.
                an->IndexSource();
                auto &ast = TypeCheckProgram(an->ast, false, true, [&] {
                    Analysis fresh;
                    fresh.ast = std::move(an->ast);
                    fresh.diags = std::move(an->diags);
                    fresh.parsed = true;
                    *an = std::move(fresh);
                    an->IndexSource();
                });
                an->Build();
                if (!ast.errors.empty()) return 0;
                RunParCheck(ast);
                if (!ast.errors.empty()) return 0;
                Purity purity(ast);
                purity.Run();
                for (auto &[sp, _] : purity.impure)
                    if (sp && sp->sf) an->impure_fns.insert(sp->sf);
                for (auto f : ast.functions) {
                    if (f->isextern && !f->ispure) an->impure_fns.insert(f);
                    if (auto m = purity.EffectsOfFn(f)) an->fn_effects[f] = m;
                }
                if (!ast.errors.empty()) return 0;
                an->unslop_edits = RunLspUnslopEdits(ast, purity);
                RunEditorChecks(ast, purity, stdlibdirs, exe);
                if (!ast.errors.empty()) return 0;
                auto written = RunBceRefuteAll(ast);
                // Only run Optimizer + BCE in the editor when a `checkfree`/`abortfree`
                // or user `requires` clause exists (~3x faster edits).
                auto has_claims = any_of(ast.fnspecs.begin(), ast.fnspecs.end(),
                                         [&](const FnSpec *sp) {
                                             return sp && sp->body && sp->sf &&
                                                    (sp->sf->checkfree ||
                                                     (sp->sf->clause && !ast.StdlibFile(sp->sf->line.fileidx)));
                                         });
                if (has_claims) {
                    ast.SnapshotPreOptFnHashes();
                    RunOptimizer(ast, DEFAULTOPTLEVEL);
                    BceSessionPtr bsess;
                    auto bce = RunBcePass(ast, false, false, true, -1, nullptr, false, nullptr,
                                          false, &written, &bsess);
                    if (bce.claims_no_abort) {
                        auto aborts = CollectCodeGenAborts(ast);
                        BceRefuseAborts(bsess.get(), aborts, true);
                    } else if (!bce.checkfreefails.empty()) {
                        ThrowUnresolvedCheckfree(ast, bce);
                    }
                }
                return 0;
            });
        } catch (CompileError &e) {
            if (e.diags.empty()) {
                Diagnostic d;
                d.message = d.text = e.msg;
                an->diags.push_back(std::move(d));
            } else {
                an->diags.insert(an->diags.end(), e.diags.begin(), e.diags.end());
            }
        } catch (Cancelled &) {
            return;
        }
        r.dirty = false;
        r.analysiscurrent = complete;
        r.searched = std::move(searched);
        r.files.clear();
        for (auto &[path, text] : an->ast->sources) r.files.insert(PathKey(path));
        if (r.last_good_inserts.size() > 256) {
            for (auto it = r.last_good_inserts.begin(); it != r.last_good_inserts.end(); ) {
                auto hash = it->first.rfind('#');
                string fkey = hash == string::npos ? it->first : PathKey(it->first.substr(0, hash));
                if (!r.files.count(fkey)) it = r.last_good_inserts.erase(it);
                else ++it;
            }
        }
        if (!an->indexed) an->IndexFiles();
        Publish(r, *an);
        if (an->parsed || !r.analysis) {
            if (!an->built) an->Build();
            ScheduleTier2(r, *an);
            Reap(std::move(r.analysis));
            r.analysis = std::move(an);
            // An editor asks for lenses, semantic tokens and inlay hints as
            // a file opens or changes, which may be before the analysis
            // answering it, and asks again only when told to.
            for (auto &method : refreshes) Request(method);
        }
        PruneUnreached();
    }

    // A request of the server's without parameters; the reply is ignored.
    void Request(const string &method) {
        JsonOut j;
        j.BeginObject();
        j.Member("jsonrpc", "2.0");
        j.Member("id", ++requests);
        j.Member("method", method);
        j.EndObject();
        rpc.Send(j.s);
    }

    // Where a file's queries are answered from: the analysis of the first
    // root (the configured ones first) that reached it.
    bool Locate(const string &key, Analysis *&an, int &fileidx) {
        for (auto configured : { true, false })
            for (auto &r : roots) {
                if (r->configured != configured || !r->analysis) continue;
                auto f = r->analysis->FileOf(key);
                if (f < 0) continue;
                an = r->analysis.get();
                fileidx = f;
                return true;
            }
        return false;
    }

    // --- diagnostics -----------------------------------------------------

    // A place as the protocol's range: where the compiler gave no end, the
    // name at the start, or one byte; where no column, the line's text.
    static void WriteRangeOf(JsonOut &j, const DiagLoc &w, const TextIndex &t) {
        auto line = max(0, w.line - 1);
        auto ltext = t.LineText(line);
        size_t sc = 0, ec = 0;
        auto eline = line;
        if (w.col > 0) {
            sc = min((size_t)(w.col - 1), ltext.size());
            if (w.endline > 0) {
                eline = max(0, w.endline - 1);
                ec = min((size_t)max(0, w.endcol - 1), t.LineText(eline).size());
            } else {
                auto len = t.NameLengthAt(t.linestarts[(size_t)min(line, t.Lines() - 1)] + sc);
                ec = min(sc + max<size_t>(len, 1), ltext.size());
                if (ec < sc) ec = sc;
            }
        } else {
            auto first = ltext.find_first_not_of(" \t");
            sc = first == string_view::npos ? 0 : first;
            ec = ltext.size();
        }
        j.Key("range");
        j.BeginObject();
        j.Key("start");
        j.BeginObject();
        j.Member("line", (int64_t)line);
        j.Member("character", (int64_t)ProtocolCol(ltext, sc));
        j.EndObject();
        j.Key("end");
        j.BeginObject();
        j.Member("line", (int64_t)eline);
        j.Member("character", (int64_t)ProtocolCol(t.LineText(eline), ec));
        j.EndObject();
        j.EndObject();
    }

    static PublishedDiagnostic RenderDiagnostic(const Diagnostic &d, const Analysis &an, int fileidx) {
        auto &files = an.files;
        JsonOut j;
        j.BeginObject();
        DiagLoc where = d.where;
        if (where.fileidx != fileidx) where = DiagLoc { fileidx, 1, 0, 0, 0 };
        WriteRangeOf(j, where, files[(size_t)fileidx].text);
        j.Member("severity", (int64_t)(d.warning ? 2 : 1));
        if (!d.code.empty()) j.Member("code", d.code);
        j.Member("source", "goose");
        // The related lines at no known place stay part of the message.
        auto message = d.message;
        for (auto &r : d.related)
            if (r.where.fileidx < 0 || r.where.fileidx >= (int)files.size() || r.where.line <= 0)
                Append(message, "\n", r.message);
        j.Member("message", message);
        PublishedDiagnostic p;
        p.keylen = j.s.size();
        auto any = false;
        for (auto &r : d.related) {
            if (r.where.fileidx < 0 || r.where.fileidx >= (int)files.size() || r.where.line <= 0) continue;
            if (!any) {
                j.Key("relatedInformation");
                j.BeginArray();
                any = true;
            }
            j.BeginObject();
            j.Key("location");
            j.BeginObject();
            j.Member("uri", files[(size_t)r.where.fileidx].uri);
            WriteRangeOf(j, r.where, files[(size_t)r.where.fileidx].text);
            j.EndObject();
            j.Member("message", r.message);
            j.EndObject();
        }
        if (any) j.EndArray();
        j.EndObject();
        p.json = std::move(j.s);
        return p;
    }

    // A file's diagnostics, as every root reaching it last gave them: what
    // they report alike once, and an empty list, so the editor drops the
    // ones before, where they give none or no root reaches the file.
    void PublishDiagnostics(const string &uri) {
        JsonOut j;
        j.BeginObject();
        j.Member("jsonrpc", "2.0");
        j.Member("method", "textDocument/publishDiagnostics");
        j.Key("params");
        j.BeginObject();
        j.Member("uri", uri);
        j.Key("diagnostics");
        j.BeginArray();
        set<string_view> seen;
        for (auto &r : roots) {
            if (auto it = r->published.find(uri); it != r->published.end())
                for (auto &d : it->second)
                    if (seen.insert(d.Key()).second) j.Raw(d.json);
            if (auto it = r->tier2_published.find(uri); it != r->tier2_published.end())
                for (auto &d : it->second)
                    if (seen.insert(d.Key()).second) j.Raw(d.json);
        }
        j.EndArray();
        j.EndObject();
        j.EndObject();
        rpc.Send(j.s);
    }

    // The attempt's diagnostics replace those of the root's last attempt,
    // and every file either of them reached is published again.
    // Diagnostics, like locations, go under the URI the server spells for
    // a file (UriOfPath), whatever spelling the editor opened it by. A
    // diagnostic at no place in the program (a file that cannot be opened)
    // is reported at the root file's first line.
    void Publish(Root &r, const Analysis &an) {
        auto &ast = *an.ast;
        map<int, vector<const Diagnostic *>> perfile;
        vector<const Diagnostic *> nowhere;
        for (auto &d : an.diags) {
            if (d.where.fileidx >= 0 && d.where.fileidx < (int)ast.sources.size() && d.where.line > 0)
                perfile[d.where.fileidx].push_back(&d);
            else nowhere.push_back(&d);
        }
        map<string, vector<PublishedDiagnostic>> published;
        for (size_t i = 0; i < ast.sources.size(); i++) {
            auto &diags = published[an.files[i].uri];
            for (auto d : perfile[(int)i]) diags.push_back(RenderDiagnostic(*d, an, (int)i));
            if (i == 0) for (auto d : nowhere) diags.push_back(RenderDiagnostic(*d, an, 0));
        }
        if (ast.sources.empty() && !nowhere.empty()) {
            // The root itself could not be read: its message, at its first line.
            auto &diags = published[UriOfPath(r.path)];
            for (auto d : nowhere) {
                JsonOut j;
                j.BeginObject();
                j.Key("range");
                j.Raw("{\"start\":{\"line\":0,\"character\":0},\"end\":{\"line\":0,\"character\":0}}");
                j.Member("severity", (int64_t)(d->warning ? 2 : 1));
                j.Member("source", "goose");
                j.Member("message", d->message);
                j.EndObject();
                diags.push_back({ j.s, j.s.size() });
            }
        }
        swap(r.published, published);
        for (auto &[uri, diags] : r.published) PublishDiagnostics(uri);
        for (auto &[uri, diags] : published) if (!r.published.count(uri)) PublishDiagnostics(uri);
    }
};

}  // namespace goose
