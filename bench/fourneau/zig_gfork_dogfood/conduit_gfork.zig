//! Stage 35C External Zig Dogfood: drop-in `fourneau-zig` Conduit adapter
//! backed by Gfork's static C-ABI library (`libconduit_gfork.a` + `conduit_gfork.h`)
//! built via `goose build --release --cpu=x86-64-v3 --static-lib --header`.
//!
//! Each Zig shard thread calls `goose_thread_attach()` once during `Db.open`,
//! hydrating its isolated thread-local Hot/Cold `soa` `GforkRecords` store with
//! zero global locks, and serves every `/api/articles*` route in 1 C-ABI call.

const std = @import("std");
const c = @import("conduit_gfork_c");

pub const Answer = struct {
    status: u16,
    body: []const u8,
};

pub const Method = enum { get, post, other };

pub fn initProcess() void {
    c.goose_init(0, null);
}

pub fn deinitProcess() void {
    c.goose_exit();
}

fn toSlice(s: []const u8) c.sl_u8 {
    return .{
        .data = if (s.len > 0) @constCast(s.ptr) else @constCast(@as([*]const u8, "")),
        .len = @intCast(s.len),
    };
}

pub const Db = struct {
    pub fn open(path: [:0]const u8) !Db {
        c.goose_thread_attach();
        errdefer c.goose_thread_detach();
        if (c.gfork_conduit_load_sqlite(toSlice(path)) == 0) {
            std.debug.print("conduit_gfork: failed to load {s}\n", .{path});
            return error.GforkLoadFailed;
        }
        return .{};
    }

    pub fn deinit(self: *Db) void {
        _ = self;
        c.goose_thread_detach();
    }
};

fn extractToken(authorization: ?[]const u8) []const u8 {
    const value = authorization orelse return "";
    if (!std.mem.startsWith(u8, value, "Token ")) return "";
    return value["Token ".len..];
}

fn queryInt(query: []const u8, name: []const u8, fallback: i64) i64 {
    if (query.len < 1) return fallback;
    var pairs = std.mem.splitScalar(u8, query[1..], '&');
    while (pairs.next()) |pair| {
        const equals = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..equals], name)) continue;
        return std.fmt.parseInt(i64, pair[equals + 1 ..], 10) catch fallback;
    }
    return fallback;
}

fn copyReply(ptr: ?[*]const u8, len: c.gs_i64, out: []u8) Answer {
    const raw = c.gfork_conduit_last_status();
    const status: u16 = if (raw >= 100 and raw <= 599) @intCast(raw) else 500;
    if (ptr == null or len <= 0) return .{ .status = status, .body = "" };
    const n: usize = @intCast(len);
    if (n > out.len) return .{ .status = 500, .body = "{\"errors\":{\"body\":[\"too large\"]}}" };
    @memcpy(out[0..n], ptr.?[0..n]);
    return .{ .status = status, .body = out[0..n] };
}

pub fn answer(
    db: *Db,
    method: Method,
    target: []const u8,
    authorization: ?[]const u8,
    body: []const u8,
    out: []u8,
) ?Answer {
    _ = db;
    const path_end = std.mem.indexOfScalar(u8, target, '?') orelse target.len;
    const path = target[0..path_end];
    const prefix = "/api/articles";
    if (!std.mem.startsWith(u8, path, prefix)) return null;

    const rest = path[prefix.len..];
    const query = target[path_end..];
    const tok = extractToken(authorization);
    var out_len: c.gs_i64 = 0;

    if (rest.len == 0) {
        if (method != .get) return .{ .status = 404, .body = "{\"errors\":{\"body\":[\"not found\"]}}" };
        const limit = std.math.clamp(queryInt(query, "limit", 20), 0, 100);
        const offset = std.math.clamp(queryInt(query, "offset", 0), 0, 1 << 30);
        const p = c.gfork_conduit_list_articles(limit, offset, toSlice(tok), &out_len);
        return copyReply(p, out_len, out);
    }

    if (rest[0] != '/') return .{ .status = 404, .body = "{\"errors\":{\"body\":[\"not found\"]}}" };
    var parts = std.mem.splitScalar(u8, rest[1..], '/');
    const slug = parts.next().?;
    const action = parts.next();
    if (parts.next() != null) return .{ .status = 404, .body = "{\"errors\":{\"body\":[\"not found\"]}}" };

    if (action == null and method == .get) {
        const p = c.gfork_conduit_get_article(toSlice(slug), toSlice(tok), &out_len);
        return copyReply(p, out_len, out);
    }

    if (action != null and method == .post) {
        if (std.mem.eql(u8, action.?, "favorite")) {
            const p = c.gfork_conduit_favorite(toSlice(slug), toSlice(tok), &out_len);
            return copyReply(p, out_len, out);
        }
        if (std.mem.eql(u8, action.?, "comments")) {
            // Match Conduit auth-before-body order: missing/invalid token returns 401 before 422.
            if (tok.len == 0) {
                const p = c.gfork_conduit_add_comment(toSlice(slug), toSlice(""), toSlice(""), &out_len);
                return copyReply(p, out_len, out);
            }
            var buf: [24 * 1024]u8 = undefined;
            var fixed: std.heap.FixedBufferAllocator = .init(&buf);
            const parsed = std.json.parseFromSliceLeaky(
                struct { comment: struct { body: []const u8 } },
                fixed.allocator(),
                body,
                .{ .ignore_unknown_fields = true },
            ) catch |err| {
                if (err == error.OutOfMemory) {
                    return .{ .status = 413, .body = "{\"errors\":{\"body\":[\"body too large\"]}}" };
                }
                const p = c.gfork_conduit_add_comment(toSlice(slug), toSlice(tok), toSlice(""), &out_len);
                return copyReply(p, out_len, out);
            };
            const p = c.gfork_conduit_add_comment(
                toSlice(slug),
                toSlice(tok),
                toSlice(parsed.comment.body),
                &out_len,
            );
            return copyReply(p, out_len, out);
        }
    }

    return .{ .status = 404, .body = "{\"errors\":{\"body\":[\"not found\"]}}" };
}
