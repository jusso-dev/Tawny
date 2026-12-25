//! Does a rule still work when a host gets its events from another sensor?
//!
//! Every sensor sends the same event types with the same field names, so a
//! rule needs no edit. But sensors do not fill the same fields: Security 4688
//! has no parent command line or file hash, and WESP reports a user's SID and
//! not the name. A rule on a field nobody fills never fires and says nothing.
//!
//! `assess` compares the fields a rule reads with the fields a host profile
//! fills (schemas/events/sensors.json, checked against the agent's mappers by
//! the agent's tests):
//!   full     every field is there
//!   partial  it can fire, but some fields are missing. With `exclusions_lost`
//!            a missing field is in an exclusion, so expect more false alarms.
//!   blind    it can never fire
const std = @import("std");
const ast = @import("ast.zig");
const sigma = @import("sigma.zig");
const tawny_rule = @import("tawny_rule.zig");

pub const catalog_json = @embedFile("sensors.json");

pub const Fit = enum { full, partial, blind };

pub const Profile = struct {
    id: []const u8,
    label: []const u8,
    platform: []const u8,
    /// `shipping`, or `planned` for a sensor that is not built.
    status: []const u8,
    sensors: []const []const u8,
};

const Sensor = struct {
    id: []const u8,
    events: std.json.ObjectMap,
    enrich: ?std.json.ObjectMap,
};

pub const Result = struct {
    fit: Fit,
    missing: []const []const u8 = &.{},
    exclusions_lost: bool = false,
};

/// Fields one event type arrives with.
const Fields = struct {
    native: ?std.json.Value,
    added: ?std.json.Value,

    fn has(self: Fields, path: []const u8) bool {
        return listHas(self.native, path) or listHas(self.added, path);
    }

    /// The path itself or anything under it (`process.hashes`).
    fn listHas(list: ?std.json.Value, path: []const u8) bool {
        const l = list orelse return false;
        for (l.array.items) |f| {
            const name = f.string;
            if (!std.mem.startsWith(u8, name, path)) continue;
            if (name.len == path.len or name[path.len] == '.') return true;
        }
        return false;
    }
};

/// Fields on every event from a Windows log channel, outside the catalogue.
const envelope = [_][]const u8{ "sensor", "channel", "event_id", "record_id", "ts" };

pub const Catalog = struct {
    sensors: []const Sensor,
    profiles: []const Profile,
    /// Event types Tawny gathers itself on every host.
    collectors: []const []const u8,

    pub fn load(arena: std.mem.Allocator) !Catalog {
        const doc = try std.json.parseFromSliceLeaky(std.json.Value, arena, catalog_json, .{});
        const list = doc.object.get("sensors").?.array.items;
        const sensors = try arena.alloc(Sensor, list.len);
        for (list, sensors) |v, *s| s.* = .{
            .id = v.object.get("id").?.string,
            .events = v.object.get("events").?.object,
            .enrich = if (v.object.get("enrich")) |e| e.object else null,
        };
        const profiles = try std.json.parseFromValueLeaky([]const Profile, arena, doc.object.get("profiles").?, .{ .ignore_unknown_fields = true });
        const collectors = try std.json.parseFromValueLeaky([]const []const u8, arena, doc.object.get("collectors").?, .{});
        return .{ .sensors = sensors, .profiles = profiles, .collectors = collectors };
    }

    fn fromCollector(self: Catalog, event_type: []const u8) bool {
        for (self.collectors) |c| if (std.mem.eql(u8, c, event_type)) return true;
        return false;
    }

    /// Is `event_type` one the catalogue knows? A rule on any other type can't
    /// be judged.
    pub fn knows(self: Catalog, event_type: []const u8) bool {
        if (self.fromCollector(event_type)) return true;
        for (self.sensors) |s| if (s.events.contains(event_type)) return true;
        return false;
    }

    pub fn profile(self: Catalog, id: []const u8) ?Profile {
        for (self.profiles) |p| if (std.mem.eql(u8, p.id, id)) return p;
        return null;
    }

    /// The first sensor in the profile that sends the type is its source, as
    /// on the agent: 4688 is dropped while Sysmon delivers.
    fn fields(self: Catalog, p: Profile, event_type: []const u8, enriched: bool) ?Fields {
        for (p.sensors) |id| for (self.sensors) |s| {
            if (!std.mem.eql(u8, s.id, id)) continue;
            const native = s.events.get(event_type) orelse continue;
            return .{ .native = native, .added = if (enriched) if (s.enrich) |e| e.get(event_type) else null else null };
        };
        return null;
    }

    /// `enriched` counts the fields a planned sensor would need the agent to
    /// add. Shipping sensors have none.
    pub fn assess(self: Catalog, arena: std.mem.Allocator, p: Profile, rule: tawny_rule.Rule, enriched: bool) !Result {
        var w: Walk = .{ .arena = arena };
        const can_fire = switch (rule) {
            .atomic => |r| try self.part(&w, p, r.event_type, r.expr, &.{}, enriched),
            .threshold => |r| blk: {
                const ok = try self.part(&w, p, r.event_type, r.expr, r.by, enriched);
                const d = r.distinct orelse break :blk ok;
                break :blk try self.part(&w, p, r.event_type, .{ .constant = true }, &.{d}, enriched) and ok;
            },
            .sequence => |r| blk: {
                var ok = true;
                for (r.steps) |s| ok = try self.part(&w, p, s.event_type, s.expr, s.by, enriched) and ok;
                break :blk ok;
            },
        };
        return .{
            .fit = if (!can_fire) .blind else if (w.missing.items.len == 0) .full else .partial,
            .missing = w.missing.items,
            .exclusions_lost = can_fire and w.exclusions_lost,
        };
    }

    /// One event type of a rule: can its condition ever be true, and is every
    /// `by` key there? An event without a key is ignored, so a missing key
    /// means the rule never fires.
    fn part(self: Catalog, w: *Walk, p: Profile, event_type: []const u8, expr: ast.Node, by: []const []const u8, enriched: bool) !bool {
        // The same on every host, so the sensor makes no difference.
        if (self.fromCollector(event_type)) return true;
        w.fields = self.fields(p, event_type, enriched) orelse {
            try w.note(try std.fmt.allocPrint(w.arena, "{s} events", .{event_type}));
            return false;
        };
        var ok = (try w.eval(expr, false)).can_match;
        for (by) |key| {
            if (std.mem.eql(u8, key, "agent_id") or w.has(key)) continue;
            try w.note(key);
            ok = false;
        }
        return ok;
    }
};

const Walk = struct {
    arena: std.mem.Allocator,
    fields: Fields = undefined,
    missing: std.ArrayList([]const u8) = .empty,
    exclusions_lost: bool = false,

    /// What an expression can come out as, over all events of this shape.
    const Out = struct { can_match: bool, can_fail: bool };

    fn has(self: *const Walk, path: []const u8) bool {
        for (envelope) |e| if (std.mem.eql(u8, e, path)) return true;
        return self.fields.has(path);
    }

    fn note(self: *Walk, what: []const u8) !void {
        for (self.missing.items) |m| if (std.mem.eql(u8, m, what)) return;
        try self.missing.append(self.arena, what);
    }

    fn eval(self: *Walk, node: ast.Node, negated: bool) error{OutOfMemory}!Out {
        switch (node) {
            .constant => |b| return .{ .can_match = b, .can_fail = !b },
            .not => |inner| {
                const o = try self.eval(inner.*, !negated);
                return .{ .can_match = o.can_fail, .can_fail = o.can_match };
            },
            .all_of => |items| {
                var o: Out = .{ .can_match = true, .can_fail = false };
                for (items) |it| {
                    const x = try self.eval(it, negated);
                    o.can_match = o.can_match and x.can_match;
                    o.can_fail = o.can_fail or x.can_fail;
                }
                return o;
            },
            .any_of => |items| {
                var o: Out = .{ .can_match = false, .can_fail = true };
                for (items) |it| {
                    const x = try self.eval(it, negated);
                    o.can_match = o.can_match or x.can_match;
                    o.can_fail = o.can_fail and x.can_fail;
                }
                return o;
            },
            .pred => |p| {
                const first = self.has(p.field.path);
                // DOMAIN\user from two fields still compares with one half.
                const second = if (p.field.join) |j| self.has(j) else true;
                const there = if (p.field.join != null) first or second else first;
                if (!first) try self.note(p.field.path);
                if (p.field.join) |j| if (!second) try self.note(j);
                if ((!first or !second) and negated) self.exclusions_lost = true;
                return .{ .can_match = there, .can_fail = true };
            },
        }
    }
};

// ---------------------------------------------------------------------------
// Tests

const testing = std.testing;
const builtin = @import("builtin.zig");

const Env = struct {
    arena: std.heap.ArenaAllocator,
    map: *sigma.FieldMap = undefined,
    cat: Catalog = undefined,

    fn start(self: *Env) !void {
        const a = self.arena.allocator();
        self.map = try a.create(sigma.FieldMap);
        self.map.* = try sigma.FieldMap.load(a);
        self.cat = try Catalog.load(a);
    }

    fn fit(self: *Env, profile_id: []const u8, yaml_text: []const u8, enriched: bool) !Result {
        const a = self.arena.allocator();
        const c = try sigma.compile(a, self.map, yaml_text);
        if (c.status == .rejected) {
            std.debug.print("rejected: {s}\n", .{c.reason});
            return error.Rejected;
        }
        return self.cat.assess(a, self.cat.profile(profile_id).?, .{ .atomic = .{ .event_type = c.event_type.?, .expr = c.expr } }, enriched);
    }
};

test "fit tells full, partial and blind apart" {
    var env: Env = .{ .arena = .init(testing.allocator) };
    defer env.arena.deinit();
    try env.start();
    const head = "title: t\nlogsource: {product: windows, category: process_creation}\ndetection:\n";

    const image = head ++ "  s:\n    Image|endswith: '\\whoami.exe'\n  condition: s\n";
    try testing.expectEqual(Fit.full, (try env.fit("windows_sysmon", image, true)).fit);
    try testing.expectEqual(Fit.full, (try env.fit("windows_eventlog", image, true)).fit);
    try testing.expectEqual(Fit.full, (try env.fit("windows_wesp", image, false)).fit);

    // 4688 has no parent command line, so this can never fire there.
    const parent = head ++ "  s:\n    ParentCommandLine|contains: 'x'\n  condition: s\n";
    try testing.expectEqual(Fit.full, (try env.fit("windows_sysmon", parent, true)).fit);
    const blind = try env.fit("windows_eventlog", parent, true);
    try testing.expectEqual(Fit.blind, blind.fit);
    try testing.expectEqualStrings("parent.command_line", blind.missing[0]);

    // One of two alternatives left: partial, and no exclusion is involved.
    const either = head ++ "  s:\n    - Image|endswith: '\\a.exe'\n    - OriginalFileName: 'a.exe'\n  condition: s\n";
    const p = try env.fit("windows_eventlog", either, true);
    try testing.expectEqual(Fit.partial, p.fit);
    try testing.expect(!p.exclusions_lost);
    // WESP reports no version resource; the agent would have to read it.
    try testing.expectEqual(Fit.partial, (try env.fit("windows_wesp", either, false)).fit);
    try testing.expectEqual(Fit.full, (try env.fit("windows_wesp", either, true)).fit);

    // A missing field in the exclusion: still fires, with more noise.
    const filtered = head ++ "  s:\n    Image|endswith: '\\a.exe'\n  f:\n    ParentCommandLine|contains: 'ok'\n  condition: s and not f\n";
    const n = try env.fit("windows_eventlog", filtered, true);
    try testing.expectEqual(Fit.partial, n.fit);
    try testing.expect(n.exclusions_lost);

    // The type is not sent at all.
    const access = "title: t\nlogsource: {product: windows, category: process_access}\ndetection:\n  s:\n    TargetImage|endswith: '\\lsass.exe'\n  condition: s\n";
    const none = try env.fit("windows_eventlog", access, true);
    try testing.expectEqual(Fit.blind, none.fit);
    try testing.expectEqualStrings("process_access events", none.missing[0]);

    // Tawny's own collectors run on every host. An unknown type is not judged.
    const a = env.arena.allocator();
    const snap: tawny_rule.Rule = .{ .atomic = .{ .event_type = "network_snapshot", .expr = .{ .pred = .{ .field = .{ .path = "connections.remote_address" }, .op = .exists } } } };
    try testing.expectEqual(Fit.full, (try env.cat.assess(a, env.cat.profile("windows_eventlog").?, snap, true)).fit);
    try testing.expect(env.cat.knows("network_snapshot") and env.cat.knows("process_start"));
    try testing.expect(!env.cat.knows("made_up"));
}

test "embedded sensor catalogue matches schemas/events" {
    const text = std.Io.Dir.cwd().readFileAlloc(testing.io, "../schemas/events/sensors.json", testing.allocator, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => return, // not run from server/
        else => return err,
    };
    defer testing.allocator.free(text);
    try testing.expectEqualStrings(text, catalog_json);
}

const report_path = "../docs/sensor-rule-compatibility.md";
const sigma_dir = "../rules/sigma/sigmahq/rules/windows/process_creation";

const Column = struct { profile: []const u8, enriched: bool, head: []const u8 };
const columns = [_]Column{
    .{ .profile = "windows_sysmon", .enriched = true, .head = "With Sysmon" },
    .{ .profile = "windows_eventlog", .enriched = true, .head = "Without Sysmon" },
    .{ .profile = "windows_wesp", .enriched = false, .head = "WESP alone (planned)" },
    .{ .profile = "windows_wesp", .enriched = true, .head = "WESP plus agent lookups (planned)" },
};

test "sensor compatibility: built-in rules and the SigmaHQ snapshot" {
    const io = testing.io;
    var env: Env = .{ .arena = .init(testing.allocator) };
    defer env.arena.deinit();
    try env.start();
    const a = env.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    try w.writeAll(
        \\# Detection rules on each Windows sensor
        \\
        \\Generated by `server/src/detect/sensor_fit.zig`. Do not edit by hand. To refresh, from `server/`:
        \\
        \\```sh
        \\TAWNY_SIGMA_COMPAT_WRITE=1 zig test src/main.zig -lc --test-filter "sensor compatibility"
        \\```
        \\
        \\Event types and field names are the same whichever sensor a host uses, so no rule needs an edit when the
        \\sensor changes. What changes is which fields are filled. The two WESP columns are a plan: Tawny has no WESP
        \\sensor, and the field list comes from Microsoft's public API reference, not from a running client.
        \\Its driver event covers boot-start drivers only, so the driver rule would still miss drivers loaded later.
        \\
        \\- `full`: every field the rule reads is there.
        \\- `partial`: the rule can fire, but a field it reads is missing.
        \\- `blind`: the rule can never fire.
        \\
        \\For the rules in your own tenant, call `GET /api/alert-rules/sensor-fit`.
        \\
        \\## Built-in rules
        \\
        \\| Rule | With Sysmon | Without Sysmon | WESP alone (planned) | WESP plus agent lookups (planned) |
        \\| --- | --- | --- | --- | --- |
        \\
    );
    for (builtin.files) |f| {
        const c = try tawny_rule.compile(a, env.map, f.text);
        try testing.expect(c.ok);
        try w.print("| {s} |", .{c.title});
        for (columns) |col| {
            const r = try env.cat.assess(a, env.cat.profile(col.profile).?, c.rule, col.enriched);
            // A built-in that cannot work with Sysmon is a mistake in the rule
            // or in the field map.
            if (std.mem.eql(u8, col.profile, "windows_sysmon")) testing.expectEqual(Fit.full, r.fit) catch |err| {
                std.debug.print("{s} is {s} with Sysmon, missing {s}\n", .{ f.name, @tagName(r.fit), r.missing[0] });
                return err;
            };
            try w.print(" {s}", .{@tagName(r.fit)});
            if (r.missing.len > 0) {
                try w.writeAll(" (no ");
                for (r.missing, 0..) |m, i| try w.print("{s}`{s}`", .{ if (i > 0) ", " else "", m });
                try w.writeAll(")");
            }
            try w.writeAll(" |");
        }
        try w.writeAll("\n");
    }

    var dir = std.Io.Dir.cwd().openDir(io, sigma_dir, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return, // not run from server/
        else => return err,
    };
    defer dir.close(io);
    var counts: [columns.len]std.EnumArray(Fit, u32) = @splat(.initFill(0));
    var noisy: [columns.len]u32 = @splat(0);
    var gaps: [columns.len]std.StringArrayHashMapUnmanaged(u32) = @splat(.empty);
    var total: u32 = 0;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.name, ".yml")) continue;
        const text = try dir.readFileAlloc(io, entry.name, a, .limited(1 << 20));
        const c = try sigma.compile(a, env.map, text);
        if (c.status == .rejected) continue;
        total += 1;
        for (columns, 0..) |col, i| {
            const r = try env.cat.assess(a, env.cat.profile(col.profile).?, .{ .atomic = .{ .event_type = c.event_type.?, .expr = c.expr } }, col.enriched);
            counts[i].getPtr(r.fit).* += 1;
            if (r.exclusions_lost) noisy[i] += 1;
            for (r.missing) |m| {
                const g = try gaps[i].getOrPut(a, m);
                if (!g.found_existing) g.value_ptr.* = 0;
                g.value_ptr.* += 1;
            }
        }
    }
    try w.print(
        \\
        \\## SigmaHQ process creation rules
        \\
        \\The {d} rules of the pinned SigmaHQ snapshot that compile (`docs/sigma-compatibility.md`).
        \\
        \\| | With Sysmon | Without Sysmon | WESP alone (planned) | WESP plus agent lookups (planned) |
        \\| --- | ---: | ---: | ---: | ---: |
        \\
    , .{total});
    inline for (.{ Fit.full, Fit.partial, Fit.blind }) |f| {
        try w.print("| {s} |", .{@tagName(f)});
        for (0..columns.len) |i| try w.print(" {d} |", .{counts[i].get(f)});
        try w.writeAll("\n");
    }
    try w.writeAll("| can fire, but an exclusion lost a field |");
    for (noisy) |n| try w.print(" {d} |", .{n});
    try w.writeAll("\n\nMissing fields, by number of rules that read them:\n\n| Field |");
    for (columns) |c| try w.print(" {s} |", .{c.head});
    try w.writeAll("\n| --- | ---: | ---: | ---: | ---: |\n");
    var names: std.StringArrayHashMapUnmanaged(u32) = .empty;
    for (gaps) |g| for (g.keys(), g.values()) |k, v| {
        const e = try names.getOrPut(a, k);
        e.value_ptr.* = if (e.found_existing) @max(e.value_ptr.*, v) else v;
    };
    const Row = struct { name: []const u8, n: u32 };
    var rows: std.ArrayList(Row) = .empty;
    for (names.keys(), names.values()) |k, v| try rows.append(a, .{ .name = k, .n = v });
    std.mem.sort(Row, rows.items, {}, struct {
        fn lt(_: void, x: Row, y: Row) bool {
            return if (x.n != y.n) x.n > y.n else std.mem.lessThan(u8, x.name, y.name);
        }
    }.lt);
    for (rows.items) |r| {
        try w.print("| `{s}` |", .{r.name});
        for (gaps) |g| try w.print(" {d} |", .{g.get(r.name) orelse 0});
        try w.writeAll("\n");
    }

    if (testing.environ.getPosix("TAWNY_SIGMA_COMPAT_WRITE")) |flag| if (std.mem.eql(u8, flag, "1")) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = report_path, .data = out.written() });
        return;
    };
    const have = std.Io.Dir.cwd().readFileAlloc(io, report_path, a, .limited(1 << 20)) catch "";
    if (!std.mem.eql(u8, have, out.written())) {
        std.debug.print("{s} is out of date; see its first lines for the refresh command\n", .{report_path});
        return error.ReportOutOfDate;
    }
}
