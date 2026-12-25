//! Each built-in added for the WESP readiness review, on an event it must
//! catch and on near misses it must not. Payloads have the shape the agent's
//! mappers send (agent/src/platform/windows/testdata). The database-backed
//! rules are in correlation_test.zig.
const std = @import("std");
const ast = @import("ast.zig");
const sigma = @import("sigma.zig");
const tawny_rule = @import("tawny_rule.zig");
const builtin = @import("builtin.zig");

const Case = struct { rule: []const u8, event_type: []const u8, hits: []const []const u8, misses: []const []const u8 };

const cases = [_]Case{
    .{
        .rule = "lsass-memory-access",
        .event_type = "process_access",
        .hits = &.{
            \\{"process":{"image":"C:\\Users\\a\\AppData\\Local\\Temp\\inject.exe"},"target":{"image":"C:\\Windows\\system32\\lsass.exe"},"granted_access":"0x1010"}
            ,
            // comsvcs.dll MiniDump runs from System32, so the folder is no excuse.
            \\{"process":{"image":"C:\\Windows\\System32\\rundll32.exe"},"target":{"image":"C:\\Windows\\system32\\lsass.exe"},"granted_access":"0x1FFFFF"}
        },
        .misses = &.{
            \\{"process":{"image":"C:\\t\\a.exe"},"target":{"image":"C:\\Windows\\system32\\lsass.exe"},"granted_access":"0x1000"}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\wininit.exe"},"target":{"image":"C:\\Windows\\system32\\lsass.exe"},"granted_access":"0x1fffff"}
            ,
            \\{"process":{"image":"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26100.3-0\\MsMpEng.exe"},"target":{"image":"C:\\Windows\\system32\\lsass.exe"},"granted_access":"0x1410"}
            ,
            \\{"process":{"image":"C:\\t\\a.exe"},"target":{"image":"C:\\t\\notlsass.exe"},"granted_access":"0x1010"}
        },
    },
    .{
        .rule = "remote-thread-injection",
        .event_type = "remote_thread",
        .hits = &.{
            \\{"process":{"image":"C:\\Users\\a\\Downloads\\x.exe"},"target":{"image":"C:\\Windows\\explorer.exe"}}
            ,
            \\{"process":{"image":"C:\\Program Files\\x\\x.exe"},"target":{"image":"C:\\Windows\\System32\\lsass.exe"}}
        },
        .misses = &.{
            \\{"process":{"image":"C:\\Program Files\\x\\x.exe"},"target":{"image":"C:\\Program Files\\x\\y.exe"}}
        },
    },
    .{
        .rule = "process-image-replaced",
        .event_type = "process_tamper",
        .hits = &.{
            \\{"process":{"pid":1},"tamper":{"type":"Image is replaced"}}
        },
        .misses = &.{
            \\{"process":{"pid":1},"tamper":{"type":"Image is locked for access"}}
        },
    },
    .{
        .rule = "untrusted-driver-loaded",
        .event_type = "driver_load",
        .hits = &.{
            \\{"file":{"path":"C:\\Windows\\System32\\drivers\\a.sys","signature":{"signed":true,"status":"Revoked","signer":"X"}}}
            ,
            \\{"file":{"path":"C:\\Windows\\System32\\drivers\\a.sys","signature":{"signed":false}}}
            ,
            \\{"file":{"path":"C:\\Users\\a\\AppData\\Local\\Temp\\rtcore64.sys","signature":{"signed":true,"status":"Valid"}}}
        },
        .misses = &.{
            \\{"file":{"path":"C:\\Windows\\System32\\drivers\\a.sys","signature":{"signed":true,"status":"Valid","signer":"X"}}}
            ,
            // Defender loads its own from ProgramData.
            \\{"file":{"path":"C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{1}\\MpKslDrv.sys","signature":{"signed":true,"status":"Valid"}}}
        },
    },
    .{
        .rule = "driver-blocked",
        .event_type = "code_integrity_block",
        .hits = &.{
            \\{"file":{"name":"rtcore64.sys"},"block":{"driver":true}}
        },
        .misses = &.{
            \\{"file":{"name":"tool.exe"},"block":{"driver":false}}
        },
    },
    .{
        .rule = "defender-protection-off",
        .event_type = "security_product_change",
        .hits = &.{
            \\{"product":{"change":"real_time_protection_disabled","protection_reduced":true}}
        },
        .misses = &.{
            \\{"product":{"change":"change_blocked_by_tamper_protection","protection_reduced":false}}
        },
    },
    .{
        .rule = "event-log-cleared",
        .event_type = "log_cleared",
        .hits = &.{
            \\{"log":{"name":"Security"}}
            ,
            \\{"log":{"name":"Microsoft-Windows-Sysmon/Operational"}}
        },
        .misses = &.{
            \\{"log":{"name":"Microsoft-Windows-PrintService/Operational"}}
        },
    },
    .{
        .rule = "process-auditing-off",
        .event_type = "audit_policy_change",
        .hits = &.{
            \\{"audit":{"subcategory":"process_creation","success_removed":true,"failure_removed":false}}
        },
        .misses = &.{
            // What install.ps1 does: auditing switched on.
            \\{"audit":{"subcategory":"process_creation","success_removed":false,"failure_removed":false}}
            ,
            \\{"audit":{"subcategory_guid":"{0cce9240-69ae-11d9-bed3-505054503030}","success_removed":true,"failure_removed":false}}
        },
    },
    .{
        .rule = "sysmon-reconfigured",
        .event_type = "sensor_change",
        .hits = &.{
            \\{"sensor":"sysmon","change":{"kind":"configuration","configuration":"C:\\Users\\Public\\empty.xml"}}
        },
        .misses = &.{
            \\{"sensor":"sysmon","change":{"kind":"service_state","state":"Started"}}
        },
    },
    .{
        .rule = "system-recovery-disabled",
        .event_type = "process_start",
        .hits = &.{
            \\{"process":{"image":"C:\\Windows\\System32\\vssadmin.exe","command_line":"vssadmin.exe Delete Shadows /All /Quiet"}}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\wbem\\WMIC.exe","command_line":"wmic shadowcopy delete"}}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\bcdedit.exe","command_line":"bcdedit /set {default} recoveryenabled No"}}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\wbadmin.exe","command_line":"wbadmin delete catalog -quiet"}}
        },
        .misses = &.{
            \\{"process":{"image":"C:\\Windows\\System32\\vssadmin.exe","command_line":"vssadmin list shadows"}}
            ,
            \\{"process":{"image":"C:\\t\\notes.exe","command_line":"notes delete shadows"}}
        },
    },
    .{
        .rule = "boot-protection-weakened",
        .event_type = "process_start",
        .hits = &.{
            \\{"process":{"image":"C:\\Windows\\System32\\bcdedit.exe","command_line":"bcdedit /set testsigning on"}}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\bcdedit.exe","command_line":"bcdedit /set {current} safeboot minimal"}}
        },
        .misses = &.{
            \\{"process":{"image":"C:\\Windows\\System32\\bcdedit.exe","command_line":"bcdedit /set testsigning off"}}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\bcdedit.exe","command_line":"bcdedit /deletevalue {current} safeboot"}}
            ,
            \\{"process":{"image":"C:\\Windows\\System32\\bcdedit.exe","command_line":"bcdedit /enum"}}
        },
    },
    .{
        .rule = "wmi-consumer-created",
        .event_type = "wmi_event",
        .hits = &.{
            \\{"wmi":{"kind":"WmiConsumerEvent","operation":"Created","type":"Command Line","destination":"powershell.exe"}}
        },
        .misses = &.{
            \\{"wmi":{"kind":"WmiConsumerEvent","operation":"Deleted","type":"Command Line"}}
            ,
            \\{"wmi":{"kind":"WmiConsumerEvent","operation":"Created","type":"Log File"}}
            ,
            \\{"wmi":{"kind":"WmiFilterEvent","operation":"Created"}}
        },
    },
    .{
        .rule = "wesp-debug-permission",
        .event_type = "registry_set",
        .hits = &.{
            \\{"registry":{"key":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\evil.exe","value_name":"WespPermissions","data":"DWORD (0x00000001)"}}
        },
        .misses = &.{
            \\{"registry":{"key":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\a.exe","value_name":"MitigationOptions"}}
        },
    },
};

test "new built-in rules catch their event and leave near misses alone" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const map = try arena.create(sigma.FieldMap);
    map.* = try sigma.FieldMap.load(arena);
    for (cases) |c| {
        const text = for (builtin.files) |f| {
            if (std.mem.eql(u8, f.name[0 .. f.name.len - 4], c.rule)) break f.text;
        } else return error.NoSuchRule;
        const compiled = try tawny_rule.compile(arena, map, text);
        if (!compiled.ok) std.debug.print("{s}: {s}\n", .{ c.rule, compiled.reason });
        try std.testing.expect(compiled.ok);
        try std.testing.expectEqualStrings(c.event_type, compiled.rule.atomic.event_type);
        // As the detect job sees it: through the stored JSON.
        const stored = try std.json.parseFromSliceLeaky(std.json.Value, arena, compiled.json, .{});
        const expr = try ast.parseExpr(arena, stored);
        for (c.hits) |p| try expectMatch(arena, c.rule, expr, p, true);
        for (c.misses) |p| try expectMatch(arena, c.rule, expr, p, false);
    }
}

fn expectMatch(arena: std.mem.Allocator, rule: []const u8, expr: ast.Node, payload: []const u8, want: bool) !void {
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena, payload, .{});
    if (ast.eval(.{ .allocator = arena }, expr, v) != want) {
        std.debug.print("{s}: expected {s} for {s}\n", .{ rule, if (want) "a match" else "no match", payload });
        return error.TestUnexpectedResult;
    }
}
