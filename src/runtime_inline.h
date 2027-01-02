// Goose compiler — embedded runtime sources (generated into src/runtime_inline.cpp).
#pragma once

namespace goose {

struct RuntimeFile {
    const char *name;
    string_view text;
};

extern const RuntimeFile runtime_files[];
extern const size_t runtime_files_count;
extern const string_view runtime_lanes_text;

inline span<const RuntimeFile> RuntimeFiles() {
    return { runtime_files, runtime_files_count };
}

inline string_view RuntimeFileText(string_view name) {
    if (name == "runtime_lanes.h") return runtime_lanes_text;
    for (auto &rf : RuntimeFiles())
        if (string_view(rf.name) == name) return rf.text;
    return {};
}

}  // namespace goose
