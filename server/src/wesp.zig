//! Can an endpoint run a Windows endpoint security platform (WESP) client?
//!
//! Decided from facts the agent reports. `capable` is about the operating
//! system only. Tawny has no WESP sensor yet
//! (docs/windows-endpoint-security-platform.md).
//!
//! Source: Microsoft Learn, "Windows endpoint security platform requirements,
//! signing, and enrollment", 2026-11-17.
const std = @import("std");

pub const Floor = struct { release: []const u8, build: u32, revision: u32 };

/// First supported update of each release Microsoft lists.
pub const floors = [_]Floor{
    .{ .release = "25H2", .build = 26200, .revision = 9818 },
    .{ .release = "26H2", .build = 26300, .revision = 9818 },
};

pub const State = enum {
    /// Supported release at or above its floor.
    capable,
    /// Supported release, but an older update.
    update_required,
    /// Windows 11, but a release without WESP.
    upgrade_required,
    /// Windows 10, Windows Server.
    not_supported,
    /// The agent has not reported enough, or Microsoft's list does not say.
    unknown,
    /// macOS and Linux.
    not_applicable,
};

pub const Verdict = struct { state: State, reason: []const u8 };

pub const Facts = struct {
    os: []const u8,
    os_version: []const u8,
    product_type: ?[]const u8 = null,
    runtime: ?bool = null,
};

const Version = struct { major: u32, build: u32, revision: ?u32 };

fn parseVersion(text: []const u8) ?Version {
    var parts: [4]?u32 = @splat(null);
    var it = std.mem.splitScalar(u8, text, '.');
    var n: usize = 0;
    while (it.next()) |p| : (n += 1) {
        if (n == parts.len) return null;
        parts[n] = std.fmt.parseInt(u32, p, 10) catch return null;
    }
    if (n < 3) return null;
    return .{ .major = parts[0].?, .build = parts[2].?, .revision = parts[3] };
}

const windows_11_first_build = 22000;
/// Windows 11 24H2 and Windows Server 2025.
const shared_build = 26100;

pub fn classify(f: Facts) Verdict {
    if (!std.ascii.eqlIgnoreCase(f.os, "windows")) return .{ .state = .not_applicable, .reason = "WESP is a Windows 11 feature." };
    if (f.product_type) |t| if (!std.mem.eql(u8, t, "workstation")) {
        return .{ .state = .not_supported, .reason = "Windows Server. Microsoft lists Windows 11 client releases only." };
    };
    const v = parseVersion(f.os_version) orelse return .{ .state = .unknown, .reason = "The agent has not reported a Windows build." };
    if (v.major != 10 or v.build < windows_11_first_build) return .{ .state = .not_supported, .reason = "WESP needs Windows 11." };
    for (floors) |floor| {
        if (v.build != floor.build) continue;
        const rev = v.revision orelse return .{ .state = .unknown, .reason = "The release has WESP, but the agent did not report the update level. Update the agent." };
        if (rev < floor.revision) return .{ .state = .update_required, .reason = "This Windows release supports WESP from the October 2026 update onwards." };
        if (f.runtime == false) return .{ .state = .unknown, .reason = "The build has WESP, but espclient.dll or wesp.sys was not found. Check the endpoint." };
        return .{ .state = .capable, .reason = "This Windows 11 build supports WESP." };
    }
    if (v.build == shared_build and f.product_type == null) {
        return .{ .state = .unknown, .reason = "Build 26100 is Windows 11 24H2 or Windows Server 2025. Update the agent to tell them apart." };
    }
    if (v.build < floors[0].build) return .{ .state = .upgrade_required, .reason = "WESP needs Windows 11 25H2 or 26H2." };
    return .{ .state = .unknown, .reason = "This build is not on Microsoft's list of supported releases." };
}

test "wesp eligibility follows Microsoft's published floors" {
    const Case = struct { f: Facts, want: State };
    const cases = [_]Case{
        .{ .f = .{ .os = "windows", .os_version = "10.0.26200.9818", .product_type = "workstation", .runtime = true }, .want = .capable },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26300.9900", .product_type = "workstation", .runtime = true }, .want = .capable },
        // One revision short, on both releases.
        .{ .f = .{ .os = "windows", .os_version = "10.0.26200.9817", .product_type = "workstation" }, .want = .update_required },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26300.1", .product_type = "workstation" }, .want = .update_required },
        // Enrolled by an agent that did not send the revision.
        .{ .f = .{ .os = "windows", .os_version = "10.0.26200" }, .want = .unknown },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26200.9818", .product_type = "workstation", .runtime = false }, .want = .unknown },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26100.7000", .product_type = "workstation" }, .want = .upgrade_required },
        .{ .f = .{ .os = "windows", .os_version = "10.0.22631.1", .product_type = "workstation" }, .want = .upgrade_required },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26100.7000", .product_type = "server" }, .want = .not_supported },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26100.7000", .product_type = "domain_controller" }, .want = .not_supported },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26100" }, .want = .unknown },
        .{ .f = .{ .os = "windows", .os_version = "10.0.19045.1", .product_type = "workstation" }, .want = .not_supported },
        // Newer than the list: say so, do not guess.
        .{ .f = .{ .os = "windows", .os_version = "10.0.28000.1", .product_type = "workstation", .runtime = true }, .want = .unknown },
        .{ .f = .{ .os = "windows", .os_version = "unknown" }, .want = .unknown },
        .{ .f = .{ .os = "windows", .os_version = "10.0.26200.9818.1" }, .want = .unknown },
        .{ .f = .{ .os = "linux", .os_version = "6.12" }, .want = .not_applicable },
        .{ .f = .{ .os = "macos", .os_version = "27.2" }, .want = .not_applicable },
    };
    for (cases) |c| {
        const got = classify(c.f);
        std.testing.expectEqual(c.want, got.state) catch |err| {
            std.debug.print("{s} {s}: {s}\n", .{ c.f.os_version, c.f.product_type orelse "-", got.reason });
            return err;
        };
        try std.testing.expect(got.reason.len > 0);
    }
}
