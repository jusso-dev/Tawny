//! Fleet views built from what agents report about themselves.
//!
//!   GET /api/fleet/wesp          which endpoints could run a WESP client, and
//!                                which sensor reports process starts today
//!   GET /api/agents/:id/sensors  delivery state of each sensor on one agent
//!   GET /api/alert-rules/sensor-fit  which rules work on which kind of host
const std = @import("std");
const pg = @import("../db/pg/conn.zig");
const util = @import("../http/util.zig");
const auth = @import("../http/auth.zig");
const wesp = @import("../wesp.zig");
const sensor_fit = @import("../detect/sensor_fit.zig");
const tawny_rule = @import("../detect/tawny_rule.zig");
const ast = @import("../detect/ast.zig");

/// Route permissions, enforced by http/permissions.zig before the handler runs.
pub const routes = [_]@import("../http/permissions.zig").Route{
    .{ .method = .GET, .path = "/api/fleet/wesp", .perm = .read },
    .{ .method = .GET, .path = "/api/agents/:id/sensors", .perm = .read },
    .{ .method = .GET, .path = "/api/alert-rules/sensor-fit", .perm = .read },
};

/// Where a Windows agent gets process starts now. `security` is the fallback
/// (Security 4688) while Sysmon is missing, stopped or silent. It needs the
/// process creation audit policy, which Windows has off by default: a Security
/// log that delivers logons says nothing about process starts.
pub const ProcessSensor = enum { sysmon, security, none, unknown };

pub fn processSensor(sysmon_state: ?[]const u8, security_state: ?[]const u8, auditing: ?bool) ProcessSensor {
    if (sysmon_state == null and security_state == null) return .unknown;
    if (sysmon_state) |s| if (std.mem.eql(u8, s, "running")) return .sysmon;
    if (security_state) |s| if (std.mem.eql(u8, s, "running") or std.mem.eql(u8, s, "silent")) {
        const on = auditing orelse return .unknown;
        return if (on) .security else .none;
    };
    return .none;
}

fn boolText(v: ?[]const u8) ?bool {
    const t = v orelse return null;
    return std.mem.eql(u8, t, "true") or std.mem.eql(u8, t, "t");
}

pub fn wespReadiness(allocator: std.mem.Allocator, conn: *pg.Conn, request: *std.http.Server.Request, web: auth.WebUser) !void {
    _ = util.readBody(allocator, request, 1024) catch {};
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const rows = try conn.exec(arena,
        \\SELECT ag.id::text, ag.hostname, ag.operating_system, ag.os_version, ag.os_product_type, ag.wesp_runtime::text,
        \\  ag.platform_reported_at::text, sy.state, se.state, ag.status,
        \\  ag.process_auditing::text, ag.process_command_lines::text
        \\FROM agents ag
        \\LEFT JOIN sensor_status sy ON sy.tenant_id = ag.tenant_id AND sy.agent_id = ag.id AND sy.sensor = 'Microsoft-Windows-Sysmon/Operational'
        \\LEFT JOIN sensor_status se ON se.tenant_id = ag.tenant_id AND se.agent_id = ag.id AND se.sensor = 'Security'
        \\WHERE ag.tenant_id = $1::uuid AND ag.revoked_at IS NULL AND ag.operating_system = 'windows'
        \\ORDER BY ag.hostname, ag.id
    , &.{.{ .text = web.tenant_id }});

    const Row = struct {
        id: []const u8,
        hostname: []const u8,
        status: []const u8,
        os_version: []const u8,
        product_type: ?[]const u8,
        wesp_runtime: ?bool,
        platform_reported_at: ?[]const u8,
        state: []const u8,
        reason: []const u8,
        process_sensor: []const u8,
        process_auditing: ?bool,
        process_command_lines: ?bool,
    };
    var list: std.ArrayList(Row) = .empty;
    var states: std.EnumArray(wesp.State, u32) = .initFill(0);
    // Online agents only: what an offline host last said is not coverage.
    var sensors: std.EnumArray(ProcessSensor, u32) = .initFill(0);
    var not_online: u32 = 0;
    for (rows) |r| {
        const verdict = wesp.classify(.{
            .os = r.cols[2] orelse "",
            .os_version = r.cols[3] orelse "",
            .product_type = r.cols[4],
            .runtime = boolText(r.cols[5]),
        });
        const ps = processSensor(r.cols[7], r.cols[8], boolText(r.cols[10]));
        states.getPtr(verdict.state).* += 1;
        if (std.mem.eql(u8, r.cols[9] orelse "", "online")) sensors.getPtr(ps).* += 1 else not_online += 1;
        try list.append(arena, .{
            .id = r.cols[0] orelse "",
            .hostname = r.cols[1] orelse "",
            .status = r.cols[9] orelse "unknown",
            .os_version = r.cols[3] orelse "",
            .product_type = r.cols[4],
            .wesp_runtime = boolText(r.cols[5]),
            .platform_reported_at = r.cols[6],
            .state = @tagName(verdict.state),
            .reason = verdict.reason,
            .process_sensor = @tagName(ps),
            .process_auditing = boolText(r.cols[10]),
            .process_command_lines = boolText(r.cols[11]),
        });
    }
    var minimum: [wesp.floors.len]struct { release: []const u8, build: []const u8 } = undefined;
    for (wesp.floors, 0..) |f, i| minimum[i] = .{
        .release = f.release,
        .build = try std.fmt.allocPrint(arena, "10.0.{d}.{d}", .{ f.build, f.revision }),
    };
    try util.respondJson(request, .ok, try std.json.Stringify.valueAlloc(arena, .{
        // The sensor itself is not built: see docs/wesp-readiness-2026.md.
        .tawny_sensor = "planned",
        .minimum_builds = minimum,
        .windows_agents = list.items.len,
        .states = .{
            .capable = states.get(.capable),
            .update_required = states.get(.update_required),
            .upgrade_required = states.get(.upgrade_required),
            .not_supported = states.get(.not_supported),
            .unknown = states.get(.unknown),
        },
        .process_sensors = .{
            .sysmon = sensors.get(.sysmon),
            .security = sensors.get(.security),
            .none = sensors.get(.none),
            .unknown = sensors.get(.unknown),
            .not_online = not_online,
        },
        .agents = list.items,
    }, .{}));
}

pub fn agentSensors(allocator: std.mem.Allocator, conn: *pg.Conn, request: *std.http.Server.Request, web: auth.WebUser, id: []const u8) !void {
    _ = util.readBody(allocator, request, 1024) catch {};
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    if (!@import("../ingest/entity.zig").isUuid(id)) return util.problem(request, allocator, .not_found, "Agent not found.");
    const found = try conn.exec(arena, "SELECT 1 FROM agents WHERE id = $1::uuid AND tenant_id = $2::uuid", &.{ .{ .text = id }, .{ .text = web.tenant_id } });
    if (found.len == 0) return util.problem(request, allocator, .not_found, "Agent not found.");
    const rows = try conn.exec(arena,
        \\SELECT sensor, source, state, continuous::text, state_since::text, last_event_at::text, events_dropped::text, updated_at::text,
        \\  open_alert_id::text, reported_state
        \\FROM sensor_status WHERE tenant_id = $1::uuid AND agent_id = $2::uuid ORDER BY sensor
    , &.{ .{ .text = web.tenant_id }, .{ .text = id } });
    const Row = struct {
        sensor: []const u8,
        source: ?[]const u8,
        /// running, silent, stopped or unknown: what alerts are raised on.
        state: []const u8,
        /// The agent's own word: missing, access_denied, failed, degraded, ...
        reported_state: ?[]const u8,
        /// Silence is news for these; the others are often quiet for hours.
        continuous: bool,
        state_since: ?[]const u8,
        last_event_at: ?[]const u8,
        events_dropped: i64,
        updated_at: ?[]const u8,
        open_alert_id: ?[]const u8,
    };
    const out = try arena.alloc(Row, rows.len);
    for (rows, out) |r, *o| o.* = .{
        .sensor = r.cols[0] orelse "",
        .source = r.cols[1],
        .state = r.cols[2] orelse "unknown",
        .reported_state = r.cols[9],
        .continuous = boolText(r.cols[3]) orelse false,
        .state_since = r.cols[4],
        .last_event_at = r.cols[5],
        .events_dropped = std.fmt.parseInt(i64, r.cols[6] orelse "0", 10) catch 0,
        .updated_at = r.cols[7],
        .open_alert_id = r.cols[8],
    };
    try util.respondJson(request, .ok, try std.json.Stringify.valueAlloc(arena, out, .{}));
}

/// A stored rule in the form the detect job runs, or null when it is not a
/// field match (package rules).
fn storedRule(arena: std.mem.Allocator, format: []const u8, event_type: ?[]const u8, compiled: ?[]const u8, path: ?[]const u8) !?tawny_rule.Rule {
    if (std.mem.eql(u8, format, "sequence") or std.mem.eql(u8, format, "threshold")) {
        return tawny_rule.load(arena, compiled orelse return null) catch return null;
    }
    const et = event_type orelse return null;
    if (compiled) |text| {
        const v = std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{}) catch return null;
        return .{ .atomic = .{ .event_type = et, .expr = ast.parseExpr(arena, v) catch return null } };
    }
    const p = path orelse return null;
    if (p.len == 0) return null;
    return .{ .atomic = .{ .event_type = et, .expr = .{ .pred = .{ .field = .{ .path = p }, .op = .exists } } } };
}

fn knowsRule(cat: sensor_fit.Catalog, rule: tawny_rule.Rule) bool {
    return switch (rule) {
        .atomic => |r| cat.knows(r.event_type),
        .threshold => |r| cat.knows(r.event_type),
        .sequence => |r| for (r.steps) |s| {
            if (!cat.knows(s.event_type)) break false;
        } else true,
    };
}

pub fn sensorFit(allocator: std.mem.Allocator, conn: *pg.Conn, request: *std.http.Server.Request, web: auth.WebUser, target: []const u8) !void {
    _ = util.readBody(allocator, request, 1024) catch {};
    const platform = util.queryParam(target, "platform") orelse "windows";
    if (util.parseOs(platform) == null) return util.problem(request, allocator, .bad_request, "platform must be windows, linux or macos.");
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cat = try sensor_fit.Catalog.load(arena);
    const rows = try conn.exec(arena,
        \\SELECT id::text, name, format, event_type, compiled_expression_json::text, payload_path, is_enabled::text
        \\FROM alert_rules
        \\WHERE tenant_id = $1::uuid AND coalesce(external_id, '') NOT LIKE 'tawny-system:%'
        \\ORDER BY name, id
    , &.{.{ .text = web.tenant_id }});

    var out: std.Io.Writer.Allocating = .init(arena);
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    var counts = try arena.alloc(std.EnumArray(sensor_fit.Fit, u32), cat.profiles.len);
    for (counts) |*c| c.* = .initFill(0);
    // Threat-intel indicators are counted apart. A feed adds hundreds, and
    // listing them would bury the rules.
    var indicators = try arena.alloc(struct { can_match: u32 = 0, cannot_match: u32 = 0 }, cat.profiles.len);
    for (indicators) |*c| c.* = .{};
    var unassessed: u32 = 0;
    try jw.beginObject();
    try jw.objectField("platform");
    try jw.write(platform);
    try jw.objectField("rules");
    try jw.beginArray();
    for (rows) |r| {
        const enabled = boolText(r.cols[6]) orelse false;
        const rule = (try storedRule(arena, r.cols[2] orelse "", r.cols[3], r.cols[4], r.cols[5])) orelse {
            unassessed += 1;
            continue;
        };
        if (!knowsRule(cat, rule)) {
            unassessed += 1;
            continue;
        }
        if (std.mem.eql(u8, r.cols[2] orelse "", "ioc")) {
            if (enabled) for (cat.profiles, 0..) |p, i| {
                if ((try cat.assess(arena, p, rule, true)).fit == .blind) indicators[i].cannot_match += 1 else indicators[i].can_match += 1;
            };
            continue;
        }
        try jw.beginObject();
        try jw.objectField("id");
        try jw.write(r.cols[0]);
        try jw.objectField("name");
        try jw.write(r.cols[1]);
        try jw.objectField("event_type");
        try jw.write(r.cols[3]);
        try jw.objectField("is_enabled");
        try jw.write(enabled);
        try jw.objectField("profiles");
        try jw.beginObject();
        for (cat.profiles, 0..) |p, i| {
            if (!std.mem.eql(u8, p.platform, platform)) continue;
            const res = try cat.assess(arena, p, rule, true);
            if (enabled) counts[i].getPtr(res.fit).* += 1;
            try jw.objectField(p.id);
            try jw.write(res);
        }
        try jw.endObject();
        try jw.endObject();
    }
    try jw.endArray();
    // Package rules, and rules on an event type no sensor or collector sends.
    try jw.objectField("unassessed");
    try jw.write(unassessed);
    try jw.objectField("profiles");
    try jw.beginArray();
    for (cat.profiles, 0..) |p, i| {
        if (!std.mem.eql(u8, p.platform, platform)) continue;
        try jw.write(.{
            .id = p.id,
            .label = p.label,
            .status = p.status,
            .enabled_rules = .{ .full = counts[i].get(.full), .partial = counts[i].get(.partial), .blind = counts[i].get(.blind) },
            .enabled_indicators = indicators[i],
        });
    }
    try jw.endArray();
    try jw.endObject();
    try util.respondJson(request, .ok, out.written());
}

test "process sensor prefers a running Sysmon and needs auditing to fall back" {
    try std.testing.expectEqual(ProcessSensor.sysmon, processSensor("running", "running", false));
    try std.testing.expectEqual(ProcessSensor.security, processSensor("stopped", "running", true));
    try std.testing.expectEqual(ProcessSensor.security, processSensor("silent", "silent", true));
    // Logons arrive, process starts do not.
    try std.testing.expectEqual(ProcessSensor.none, processSensor("stopped", "running", false));
    try std.testing.expectEqual(ProcessSensor.unknown, processSensor("stopped", "running", null));
    try std.testing.expectEqual(ProcessSensor.none, processSensor("stopped", "stopped", true));
    try std.testing.expectEqual(ProcessSensor.none, processSensor("stopped", null, true));
    try std.testing.expectEqual(ProcessSensor.unknown, processSensor(null, null, null));
}
