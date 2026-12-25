//! Test-only: payloads against schemas/events/sensors.json, the list of fields
//! each sensor fills. The server uses the same list to say which detection
//! rules work on which sensor, so a wrong entry there is a wrong promise.
const std = @import("std");
const schema_check = @import("schema_check.zig");

const path = schema_check.schema_dir ++ "/sensors.json";

/// Envelope fields every sensor may write.
const envelope = [_][]const u8{ "sensor", "channel", "event_id", "record_id", "ts" };

/// Field paths seen so far, as `sensor|event_type|path`.
pub const Seen = struct {
    arena: std.heap.ArenaAllocator,
    paths: std.StringArrayHashMapUnmanaged(void) = .empty,

    pub fn init(gpa: std.mem.Allocator) Seen {
        return .{ .arena = std.heap.ArenaAllocator.init(gpa) };
    }

    pub fn deinit(self: *Seen) void {
        self.arena.deinit();
    }

    pub fn note(self: *Seen, event_type: []const u8, payload: []const u8) !void {
        const a = self.arena.allocator();
        const v = try std.json.parseFromSliceLeaky(std.json.Value, a, payload, .{ .allocate = .alloc_always });
        const sensor = (v.object.get("sensor") orelse return error.NoSensor).string;
        try self.walk(try std.fmt.allocPrint(a, "{s}|{s}|", .{ sensor, event_type }), "", v);
    }

    fn walk(self: *Seen, prefix: []const u8, at: []const u8, v: std.json.Value) !void {
        const a = self.arena.allocator();
        if (v != .object) {
            for (envelope) |e| if (std.mem.eql(u8, e, at)) return;
            try self.paths.put(a, try std.mem.concat(a, u8, &.{ prefix, at }), {});
            return;
        }
        var it = v.object.iterator();
        while (it.next()) |kv| {
            const next = if (at.len == 0) kv.key_ptr.* else try std.mem.concat(a, u8, &.{ at, ".", kv.key_ptr.* });
            try self.walk(prefix, next, kv.value_ptr.*);
        }
    }

    /// Every field seen from `sensor` is listed.
    pub fn expectListed(self: *Seen, sensor: []const u8) !void {
        const events = try self.load(sensor);
        const a = self.arena.allocator();
        const mine = try std.mem.concat(a, u8, &.{ sensor, "|" });
        var bad = false;
        for (self.paths.keys()) |k| {
            if (!std.mem.startsWith(u8, k, mine)) continue;
            var it = std.mem.splitScalar(u8, k[mine.len..], '|');
            const t = it.next().?;
            const field = it.next().?;
            if (!listed(events, t, field)) {
                std.debug.print("{s} {s} sends {s}, not in sensors.json\n", .{ sensor, t, field });
                bad = true;
            }
        }
        if (bad) return error.FieldNotListed;
    }

    /// As `expectListed`, and every listed field was seen. Entity ids need an
    /// earlier process start and `rule_name` a named rule, so those two are
    /// not required.
    pub fn expectAll(self: *Seen, sensor: []const u8) !void {
        try self.expectListed(sensor);
        const a = self.arena.allocator();
        var bad = false;
        var it = (try self.load(sensor)).iterator();
        while (it.next()) |kv| for (kv.value_ptr.array.items) |f| {
            if (std.mem.endsWith(u8, f.string, "entity_id") or std.mem.eql(u8, f.string, "rule_name")) continue;
            const key = try std.fmt.allocPrint(a, "{s}|{s}|{s}", .{ sensor, kv.key_ptr.*, f.string });
            if (self.paths.contains(key)) continue;
            std.debug.print("sensors.json lists {s} {s} {s}, but no fixture sends it\n", .{ sensor, kv.key_ptr.*, f.string });
            bad = true;
        };
        if (bad) return error.FieldNeverSent;
    }

    fn load(self: *Seen, sensor: []const u8) !std.json.ObjectMap {
        const a = self.arena.allocator();
        const text = std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, a, .limited(1 << 20)) catch return error.SkipZigTest;
        const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{});
        for (doc.object.get("sensors").?.array.items) |s| {
            if (std.mem.eql(u8, s.object.get("id").?.string, sensor)) return s.object.get("events").?.object;
        }
        std.debug.print("sensor {s} is not in sensors.json\n", .{sensor});
        return error.SensorNotListed;
    }

    fn listed(events: std.json.ObjectMap, event_type: []const u8, field: []const u8) bool {
        const list = events.get(event_type) orelse return false;
        for (list.array.items) |f| if (std.mem.eql(u8, f.string, field)) return true;
        return false;
    }
};

/// Check one payload from a sensor that has no fixture set.
pub fn expectListed(gpa: std.mem.Allocator, sensor: []const u8, event_type: []const u8, payload: []const u8) !void {
    var seen = Seen.init(gpa);
    defer seen.deinit();
    try seen.note(event_type, payload);
    try seen.expectListed(sensor);
}
