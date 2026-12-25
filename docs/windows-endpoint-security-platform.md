# Windows endpoint security platform (WESP): adoption plan

Status: **waiting on access**. First written 19 November 2026, corrected 26 December 2026 against Microsoft's published API documentation. Tawny has no WESP sensor. What that means for customers is in [wesp-readiness-2026.md](wesp-readiness-2026.md).

## What WESP is

WESP is part of Windows 11. It gives security products a user-mode API to watch activity and to block it. The products use a driver that Windows supplies (`wesp.sys`), through a client library (`espclient.dll`), and need no driver of their own.

For Tawny this supports the founding constraint: no kernel hooks, no driver signing. It would also add the one thing the current sensors cannot do, which is to block an action before it happens.

Microsoft announced general availability on 17 November 2026. Its API documentation of the same date still says preview, and says the API can change.

## What Tawny needs before it can use WESP

In this order. Source: Microsoft's requirements page.

1. **Microsoft Virus Initiative (MVI) membership.** Required in the first release. Members need a commercially available product with real-time malware protection, and a certificate from a listed test lab every year. Microsoft says later updates will open some features to non-members.
2. **An Artifact Signing certificate profile** of the type "Windows endpoint security platform", Public Trust. Australian organisations are eligible.
3. **A signed agent executable**, with the signature embedded and the file linked with `/integritycheck`. Whether Zig's linker can set that flag has not been checked.
4. **Microsoft's approval of the profile.** It reaches endpoints as a Code Integrity policy through Windows updates. Microsoft gives no lead time. An endpoint that does not get Windows updates may never recognise the agent.
5. **A supported Windows build:** Windows 11 25H2 from 26200.9818 or 26H2 from 26300.9818. No Windows 10 or Windows Server release is listed.

Development can start without steps 1, 2 and 4. Microsoft documents a test mode for an isolated machine, with test signing on and Secure Boot and memory integrity off. It uses a `WespPermissions` value under Image File Execution Options. Tawny alerts when that value appears, because it does not belong on a production host.

## What it would report

One source per event type on each host. WESP would replace Sysmon only where the table says so.

| Tawny event type | WESP event | Notes |
| --- | --- | --- |
| `process_start`, `process_exit` | `PROCESS_CREATE`, `PROCESS_TERMINATE` | No file hash, version information, working directory or logon id. The user is a SID, not a name. |
| `image_load` | `PROCESS_LOAD_IMAGE` | No hash or signer. |
| `remote_thread` | `THREAD_CREATE` with the remote flag | |
| `process_access` | `OB_CREATE_HANDLE`, `OB_DUPLICATE_HANDLE` | No call trace. |
| `file_create`, `file_delete` | `FO_CREATE`, `FS_SET_FILE_INFORMATION` | `FO_WRITE` would also show files being encrypted in place, which Tawny cannot see today. |
| `registry_*` | `REG_CREATE_KEY`, `REG_SET_VALUE_KEY` and related | |
| `driver_load` | `BOOT_LOAD_DRIVER` | Boot-start drivers only. |

WESP has no events for DNS, network connections, PowerShell, logons, services, WMI or process tampering. Sysmon and the event logs stay the source for those.

The November version of this plan said WESP did not cover image loads. It does, along with threads, handles and boot-start drivers.

**The agent has to fill the gaps.** Used as it comes, WESP would make detection worse: 64 of 1,192 SigmaHQ process rules could never fire, and 604 would lose a field. If the agent looks up hashes, version information and user names itself, 1,182 work fully ([sensor-rule-compatibility.md](sensor-rule-compatibility.md)). That work belongs in the first version.

The `sensor` value will be `wesp`. It goes in the event payload and not the batch envelope, because the device signature covers only the payload.

## What it would block

| Response | With WESP | Without WESP (today) |
| --- | --- | --- |
| Block a file by path or hash | Rule with `ESP_RULE_ACTION_BLOCK` on process create. WESP does not supply hashes, so hash rules need the agent to resolve them to files first. | Kill after launch, then quarantine |
| Protect the agent's files, registry keys and process | Block rules on file, registry and handle events | Detect and alert |
| Protect the agent process from administrators | Protected Process Light, which WESP offers without an early-launch driver | Not available |
| Isolate a host | No change | Windows Filtering Platform |

The capabilities a client gets depend on the tier Microsoft gives it. `EspGetEventCapabilities` reports them at run time, and the agent must ask instead of assuming.

## Rules for building it

1. **No blocking rule outlives its purpose.** Use `ESP_RULE_LIFETIME_CLIENT_SESSION` or `ESP_RULE_LIFETIME_BOOT_SESSION`. Do not use the two persisted lifetimes for blocking: those rules keep applying across restarts, even when the agent is not running.
2. **Observe first.** Start with blocking off, and turn it on only after a successful heartbeat.
3. **Every blocking rule has an expiry** (24 hours by default) in the action journal, enforced on the endpoint without the server. Isolation already works this way.
4. **Reconcile at start.** Compare WESP's rules with the journal, and remove any the journal does not know.
5. **Fall back in the same pass.** If the client disconnects or the platform fails, Sysmon and the event logs take over at once, as Security 4688 now does when Sysmon stops.
6. **Report loss.** A full event queue drops new events. Add the count to `events_dropped`, and send `sensor_health` when the queue-full callback fires.
7. **Register once.** `EspRegisterClient` belongs in the installer and `EspUnregisterClient` in the uninstaller, not at service start.
8. **Do not code against guessed shapes.** Use `espclient.h` and `esptypes.h` from the Windows SDK for the build being targeted.

## Driver Quality Initiative

Microsoft's measures map to Tawny as follows.

| Measure | Tawny today |
| --- | --- |
| Installation failures | The installer checks SHA-256 and GitHub provenance and stops on a mismatch. Failed installs are not counted. |
| Startup failures | An unexpected stop raises `Agent tamper`. Time to first heartbeat is not measured. |
| Functional reliability | Each sensor's state, last event and lost events go out with every heartbeat. |
| Performance | Targets are in [architecture/target-edr.md](architecture/target-edr.md). They are not measured in CI. |

## What is in place

- The agent reports the Windows version with its update level, client or server, and whether the two WESP files are present. It checks at every heartbeat and never loads the library.
- `GET /api/fleet/wesp` and the Agents page show which hosts could run WESP.
- The rule check already has a planned WESP column, so the effect of any field is known before code is written.

## Still unknown

- When Microsoft will open WESP to non-members, and for which events.
- Whether process creation can be blocked by the tier Tawny would get.
- How Windows recovers when a client or rule breaks startup. Microsoft says it does, and gives no detail.
- Whether later Windows releases keep the same floor. The server reports builds that are not on Microsoft's list as "not known".
