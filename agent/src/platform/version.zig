//! Real OS version reporting for enrollment.
//!
//! The server stores `agents.os_version` from the enroll request, and
//! every agent used to enroll with the literal "unknown", hiding the
//! fleet's OS build distribution — the fact Windows endpoint security
//! platform (WESP) eligibility on Windows 11 depends on
//! (docs/windows-endpoint-security-platform.md).
//!
//! - Windows: `RtlGetVersion` plus the update revision (`UBR`), formatted
//!   `major.minor.build.revision` (e.g. `10.0.26200.9818`). `RtlGetVersion`
//!   is not manifest-faked like `GetVersionExW`; Windows 11 still reports
//!   10.0 with build >= 22000, so the build number is the distinguishing
//!   fact. The revision matters because Microsoft's floor for WESP is an
//!   update level (26200.9818 and 26300.9818), not a build. Without a
//!   readable revision the version is `major.minor.build`.
//! - Linux: kernel release from `/proc/sys/kernel/osrelease`.
//! - macOS: product version via `kern.osproductversion` (e.g. `15.7.1`),
//!   falling back to the Darwin kernel release.
const std = @import("std");
const builtin = @import("builtin");
const iox = @import("../io_compat.zig");

/// Client or server Windows. Build 26100 is both Windows 11 24H2 and Windows
/// Server 2025, so the build number alone does not say which.
pub const ProductType = enum { workstation, domain_controller, server };

/// Host facts sent in `agent_health.platform` with every heartbeat, so the
/// server follows OS updates instead of keeping the version from enrolment.
pub const PlatformInfo = struct {
    os_version: []const u8,
    /// Windows only.
    product_type: ?ProductType = null,
    /// Windows only: both files of the Windows endpoint security platform
    /// are on disk (`espclient.dll`, the client library, and `wesp.sys`, the
    /// driver). It says the OS ships WESP, not that Tawny uses it.
    wesp_runtime: ?bool = null,
    /// Windows only: the audit policy records successful process starts
    /// (Security 4688). Off by default, and without Sysmon the only source.
    /// Null when the policy can't be read.
    process_auditing: ?bool = null,
    /// Windows only: 4688 includes the command line.
    process_command_lines: ?bool = null,

    pub fn deinit(self: PlatformInfo, alloc: std.mem.Allocator) void {
        alloc.free(self.os_version);
    }
};

pub fn platformInfo(alloc: std.mem.Allocator) !PlatformInfo {
    var info: PlatformInfo = .{ .os_version = try osVersion(alloc) };
    if (builtin.target.os.tag == .windows) {
        info.product_type = windowsProductType();
        info.wesp_runtime = wespRuntimePresent();
        info.process_auditing = processAuditing();
        info.process_command_lines = (registryDword(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
        ) orelse 0) == 1;
    }
    return info;
}

/// `tawny-agent --platform-info`: print the facts as one JSON line.
pub fn dumpCommand(alloc: std.mem.Allocator) !void {
    const info = try platformInfo(alloc);
    defer info.deinit(alloc);
    const text = try std.json.Stringify.valueAlloc(alloc, info, .{ .emit_null_optional_fields = false });
    defer alloc.free(text);
    std.debug.print("PLATFORM\t{s}\n", .{text});
}

/// Returns an allocated version string for the host OS. On error the
/// caller is free to fall back; enrollment sends "unknown".
pub fn osVersion(alloc: std.mem.Allocator) ![]u8 {
    return switch (builtin.target.os.tag) {
        .windows => windowsVersion(alloc),
        .macos => macosVersion(alloc),
        .linux => linuxVersion(alloc),
        else => error.OsVersionUnavailable,
    };
}

// ---------------------------------------------------------------- Windows

const RTL_OSVERSIONINFOEXW = extern struct {
    dwOSVersionInfoSize: u32,
    dwMajorVersion: u32,
    dwMinorVersion: u32,
    dwBuildNumber: u32,
    dwPlatformId: u32,
    szCSDVersion: [128]u16,
    wServicePackMajor: u16,
    wServicePackMinor: u16,
    wSuiteMask: u16,
    wProductType: u8,
    wReserved: u8,
};

const GUID = extern struct { a: u32, b: u16, c: u16, d: [8]u8 };

const AUDIT_POLICY_INFORMATION = extern struct {
    AuditSubCategoryGuid: GUID,
    AuditingInformation: u32,
    AuditCategoryGuid: GUID,
};

/// `Audit_DetailedTracking_ProcessCreation` in ntsecapi.h.
const process_creation_guid: GUID = .{ .a = 0x0cce922b, .b = 0x69ae, .c = 0x11d9, .d = .{ 0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
const POLICY_AUDIT_EVENT_SUCCESS: u32 = 0x1;

const WINAPI: std.lang.CallingConvention = .winapi;
const HKEY_LOCAL_MACHINE: usize = 0x80000002;
const RRF_RT_REG_DWORD: u32 = 0x00000010;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFFFFFF;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

extern "ntdll" fn RtlGetVersion(lpVersionInformation: *RTL_OSVERSIONINFOEXW) callconv(.c) i32;
extern "advapi32" fn RegGetValueW(hkey: usize, subkey: [*:0]const u16, value: [*:0]const u16, flags: u32, kind: ?*u32, data: ?*anyopaque, size: ?*u32) callconv(WINAPI) i32;
extern "advapi32" fn AuditQuerySystemPolicy(subcategories: *const GUID, count: u32, policy: *?*AUDIT_POLICY_INFORMATION) callconv(WINAPI) u8;
extern "advapi32" fn AuditFree(buffer: *anyopaque) callconv(WINAPI) void;
extern "kernel32" fn GetSystemDirectoryW(buffer: [*]u16, size: u32) callconv(WINAPI) u32;
extern "kernel32" fn GetFileAttributesW(name: [*:0]const u16) callconv(WINAPI) u32;

fn rtlVersion() ?RTL_OSVERSIONINFOEXW {
    var version = std.mem.zeroes(RTL_OSVERSIONINFOEXW);
    version.dwOSVersionInfoSize = @sizeOf(RTL_OSVERSIONINFOEXW);
    if (RtlGetVersion(&version) != 0) return null;
    return version;
}

fn windowsVersion(alloc: std.mem.Allocator) ![]u8 {
    const v = rtlVersion() orelse return error.OsVersionUnavailable;
    return formatWindowsVersion(alloc, v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, updateRevision());
}

/// `UBR`: the part after the build in `winver`. Null when it can't be read.
fn updateRevision() ?u32 {
    return registryDword("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "UBR");
}

fn registryDword(comptime key: []const u8, comptime name: []const u8) ?u32 {
    var value: u32 = 0;
    var size: u32 = @sizeOf(u32);
    const rc = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        std.unicode.utf8ToUtf16LeStringLiteral(key),
        std.unicode.utf8ToUtf16LeStringLiteral(name),
        RRF_RT_REG_DWORD,
        null,
        &value,
        &size,
    );
    return if (rc == 0) value else null;
}

/// Needs an administrator or LocalSystem, which the service runs as.
fn processAuditing() ?bool {
    var policy: ?*AUDIT_POLICY_INFORMATION = null;
    if (AuditQuerySystemPolicy(&process_creation_guid, 1, &policy) == 0) return null;
    const p = policy orelse return null;
    defer AuditFree(p);
    return p.AuditingInformation & POLICY_AUDIT_EVENT_SUCCESS != 0;
}

fn windowsProductType() ?ProductType {
    const v = rtlVersion() orelse return null;
    return productTypeFrom(v.wProductType);
}

/// `VER_NT_WORKSTATION`, `VER_NT_DOMAIN_CONTROLLER`, `VER_NT_SERVER`.
pub fn productTypeFrom(value: u8) ?ProductType {
    return switch (value) {
        1 => .workstation,
        2 => .domain_controller,
        3 => .server,
        else => null,
    };
}

/// Looks for the files only. Nothing is loaded and no WESP function is
/// called: that needs a signed, approved client
/// (docs/windows-endpoint-security-platform.md).
fn wespRuntimePresent() ?bool {
    var dir: [260]u16 = undefined;
    const n = GetSystemDirectoryW(&dir, dir.len);
    if (n == 0 or n >= dir.len) return null;
    return systemFileExists(dir[0..n], "\\espclient.dll") and systemFileExists(dir[0..n], "\\drivers\\wesp.sys");
}

fn systemFileExists(system_dir: []const u16, comptime tail: []const u8) bool {
    const tail_w = std.unicode.utf8ToUtf16LeStringLiteral(tail);
    var path: [260 + tail.len + 1]u16 = undefined;
    @memcpy(path[0..system_dir.len], system_dir);
    @memcpy(path[system_dir.len..][0..tail.len], tail_w);
    path[system_dir.len + tail.len] = 0;
    const attrs = GetFileAttributesW(path[0 .. system_dir.len + tail.len :0]);
    return attrs != INVALID_FILE_ATTRIBUTES and attrs & FILE_ATTRIBUTE_DIRECTORY == 0;
}

/// Pure formatting helper so the wire shape is unit-testable on every
/// platform, not just Windows runners.
pub fn formatWindowsVersion(alloc: std.mem.Allocator, major: u32, minor: u32, build: u32, revision: ?u32) ![]u8 {
    if (revision) |r| return alloc.print("{d}.{d}.{d}.{d}", .{ major, minor, build, r });
    return alloc.print("{d}.{d}.{d}", .{ major, minor, build });
}

// ------------------------------------------------------------------- macOS

fn macosVersion(alloc: std.mem.Allocator) ![]u8 {
    if (sysctlString(alloc, "kern.osproductversion")) |product| {
        if (product.len > 0) return product;
        alloc.free(product);
    } else |_| {}
    const release = try sysctlString(alloc, "kern.osrelease");
    if (release.len == 0) return error.OsVersionUnavailable;
    return release;
}

fn sysctlString(alloc: std.mem.Allocator, name: [:0]const u8) ![]u8 {
    // @cImport was removed in Zig 0.17; std.c declares sysctlbyname.
    var len: usize = 0;
    if (std.c.sysctlbyname(name.ptr, null, &len, null, 0) != 0 or len == 0) {
        return error.OsVersionUnavailable;
    }
    var buf = try alloc.alloc(u8, len);
    defer alloc.free(buf);
    if (std.c.sysctlbyname(name.ptr, buf.ptr, &len, null, 0) != 0) {
        return error.OsVersionUnavailable;
    }
    return alloc.dupe(u8, std.mem.sliceTo(buf[0..len], 0));
}

// ------------------------------------------------------------------- Linux

fn linuxVersion(alloc: std.mem.Allocator) ![]u8 {
    const raw = try readFileAbsoluteAlloc(alloc, "/proc/sys/kernel/osrelease", 256);
    defer alloc.free(raw);
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.OsVersionUnavailable;
    return alloc.dupe(u8, trimmed);
}

fn readFileAbsoluteAlloc(alloc: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    const io = iox.current();
    var file = try std.Io.Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    return iox.readToEndAlloc(file, alloc, max_bytes);
}

// ------------------------------------------------------------------- tests

test "windows version format carries the update revision when known" {
    const alloc = std.testing.allocator;
    const v = try formatWindowsVersion(alloc, 10, 0, 26200, 9818);
    defer alloc.free(v);
    try std.testing.expectEqualStrings("10.0.26200.9818", v);
    const short = try formatWindowsVersion(alloc, 10, 0, 26100, null);
    defer alloc.free(short);
    try std.testing.expectEqualStrings("10.0.26100", short);
}

test "product type values match winnt.h" {
    try std.testing.expectEqual(ProductType.workstation, productTypeFrom(1).?);
    try std.testing.expectEqual(ProductType.domain_controller, productTypeFrom(2).?);
    try std.testing.expectEqual(ProductType.server, productTypeFrom(3).?);
    try std.testing.expect(productTypeFrom(0) == null);
    try std.testing.expectEqual(@as(usize, 284), @sizeOf(RTL_OSVERSIONINFOEXW));
    try std.testing.expectEqual(@as(usize, 36), @sizeOf(AUDIT_POLICY_INFORMATION));
}

test "platform info carries Windows facts on Windows only" {
    const alloc = std.testing.allocator;
    const info = try platformInfo(alloc);
    defer info.deinit(alloc);
    try std.testing.expect(info.os_version.len > 0);
    const windows = builtin.target.os.tag == .windows;
    try std.testing.expectEqual(windows, info.product_type != null);
    try std.testing.expectEqual(windows, info.wesp_runtime != null);
    try std.testing.expectEqual(windows, info.process_command_lines != null);
    if (!windows) try std.testing.expect(info.process_auditing == null);
}

test "osVersion reports a real macOS product version" {
    if (builtin.target.os.tag != .macos) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const v = try osVersion(alloc);
    defer alloc.free(v);
    try std.testing.expect(std.ascii.isDigit(v[0]));
    try std.testing.expect(std.mem.indexOfScalar(u8, v, '.') != null);
}

test "osVersion reports the kernel release on Linux" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const v = try osVersion(alloc);
    defer alloc.free(v);
    try std.testing.expect(std.ascii.isDigit(v[0]));
}

test "osVersion reports major.minor.build.revision on Windows" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    const v = try osVersion(alloc);
    defer alloc.free(v);
    // The build number (>= 22000 => Windows 11) is the WESP-relevant fact.
    try std.testing.expect(std.mem.startsWith(u8, v, "10."));
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, v, "."));
}
