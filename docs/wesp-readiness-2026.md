# WESP readiness, December 2026

Reviewed 26 December 2026 against the Windows endpoint security platform (WESP) checklist that security teams are now sending to EDR vendors. The adoption plan is in [windows-endpoint-security-platform.md](windows-endpoint-security-platform.md).

## Verdict

**Tawny is ready for the questions, but it does not use WESP.** Nothing changes for customers when their Windows 11 hosts get WESP. Tawny ships no Windows driver, so there is no driver to retire.

- **Ready:** telemetry labelled by sensor, sensor failure detection, response actions that work without any sensor, a view of which hosts could run WESP, and a tested list of which rules work on which sensor.
- **Not ready:** Tawny cannot block a program before it starts. WESP could add that.
- **What stops us using WESP:** Microsoft admits only members of the Microsoft Virus Initiative (MVI). Membership needs a commercially available product with real-time malware protection and a yearly certificate from an independent test lab. Tawny has neither.

Status words below: **Ready**, **Partial**, **Gap**.

## 1. Questions for the vendor

| Question | Answer | Status |
| --- | --- | --- |
| Which version supports WESP, and when? | None, and there is no date. Access depends on MVI membership or on Microsoft opening WESP to non-members, which it says it will do for some features. | Gap |
| What changes from the old kernel driver? | Nothing. Tawny has never had a Windows driver. On Windows it reads Sysmon and the Windows event logs. Sysmon is optional and has its own Microsoft-signed driver. | Ready |
| How do detection and prevention differ? | Today: no difference between hosts with and without WESP. A future WESP sensor would add blocking before launch. It would not replace Sysmon for DNS, network, WMI or process tampering events. | Ready |
| What telemetry changes? | Event types and field names stay the same for every sensor. Which fields are filled does change. See [sensor-rule-compatibility.md](sensor-rule-compatibility.md). | Ready |
| Which operating systems? | Tawny runs on Windows 10, Windows 11, Windows Server, macOS and Linux. WESP itself needs Windows 11 25H2 (26200.9818) or 26H2 (26300.9818) or later. Microsoft lists no Windows Server or Windows 10 release. | Ready |
| When does the old method end? | It does not. Sysmon and event logs stay the only source for Windows 10 and Server. | Ready |
| Can we roll back? | There is nothing to roll back today. The plan keeps the current sensor on every host as the fallback. | Ready |

## 2. Detection and prevention

Tawny detects and responds. It does not block a program, driver or registry change before it happens. Response actions (kill, suspend, quarantine, isolate) run after detection.

This table is for a host with Sysmon. The last column is what is left without it.

**A host without Sysmon may record no process starts at all.** The fallback needs Windows process auditing, which is off by default. The installer does not turn it on. The Agents page marks these hosts "Not recorded", and [production-agent-hardening.md](production-agent-hardening.md) has the commands.

| Threat | ATT&CK | Built-in detection | Status | Without Sysmon |
| --- | --- | --- | --- | --- |
| Ransomware | T1486, T1490 | Shadow copies, backups or recovery removed. One process deleting 200 or more documents in a minute. | Partial: encryption in place, without deletion, is not seen. | Recovery rule, with process auditing |
| Fileless malware | T1059.001, T1546.003 | Encoded PowerShell followed by a connection. WMI consumers that run commands. PowerShell script blocks are collected for hunting. | Partial: no memory scanning. | PowerShell script blocks only |
| Process injection | T1055, T1055.012 | Threads started in other processes. A process whose image was replaced. | Partial: no rule for injection that starts no new thread. | None |
| Credential theft | T1003.001 | A process opening LSASS with memory read rights. | Partial: theft from the SAM or NTDS files relies on imported Sigma rules. | None |
| Vulnerable drivers (BYOVD) | T1068 | Drivers that are unsigned, expired, revoked or in user folders. Drivers that Windows refused to load. | Partial: a validly signed vulnerable driver needs a hash rule. The SigmaHQ "Vulnerable Driver Load" rule now imports, but you have to add it. | Refused drivers only |
| Disabling or tampering with the EDR | T1685 | Agent stopped or silent, files changed, Sysmon stopped or reconfigured, Defender switched off, logs cleared, auditing switched off, WESP test access granted. | Ready | All except the Sysmon and WESP test access rules |
| Boot-time threats | T1542.003 | `bcdedit` turning on test signing, turning off integrity checks or forcing safe mode. | Gap: no view of what loads before the agent, and no bootkit detection. | Same, with process auditing |

How far this has been tested:

- Every built-in rule has a test with an event that must match, and near misses that must not.
- No rule has been run against live malware, and no attack simulation has been run on a Windows host. Detection rates are unknown.
- Detection time has not been measured. By default the agent reads the Windows logs every 5 seconds and uploads on its next one-second pass. Alerts are raised by a server job after that.

The ATT&CK page shows telemetry, rules and response for each technique in your own fleet.

## 3. SOC and SIEM

| Item | Position | Status |
| --- | --- | --- |
| Which sensor saw an event | `sensor` is in every event that more than one sensor can produce, inside the signed part. Hunt with `sensor:sysmon` or `sensor:security`. Wazuh alerts carry `telemetry_sensor`. | Ready |
| Event fields and detail | [`schemas/events/sensors.json`](../schemas/events/sensors.json) lists the fields each sensor fills. Agent tests compare it with what the agent sends. | Ready |
| Existing rules | No rule needs editing when the sensor changes, but some stop working. Of 1,192 SigmaHQ process rules, 82 can never fire without Sysmon, even with process auditing and command lines on. `GET /api/alert-rules/sensor-fit` and the Detections page show this for your own rules. | Ready |
| Threat indicators | On Windows, domain indicators need Sysmon, because it is the only DNS source. WESP does not report DNS either. | Partial |
| Hunting queries | Same event types and field names on every sensor. | Ready |
| Forensic evidence | Process tree, command lines, hashes, script blocks and logons are kept for 30 days by default, and longer when an alert refers to them. There is no memory capture and no disk image. | Partial |
| Sensor failure | A stopped Sysmon service is noticed on the next read, 5 seconds by default. A sensor that goes quiet is noticed after 15 minutes. An agent that goes quiet raises `Agent silent`. | Ready |
| Lost events | Counted per sensor and shown on the agent page. There is no alert for them. | Partial |
| Isolation and other responses | Isolation uses the Windows Filtering Platform. Kill, suspend and quarantine use ordinary Windows calls. None depends on Sysmon or WESP. | Ready |
| Microsoft Sentinel | The code that formats a Sentinel record exists, but nothing sends it. [production.md](production.md) describes settings that have no effect. | Gap |

## 4. Migration and failure

| Item | Position | Status |
| --- | --- | --- |
| Lab evaluation | Not possible yet. It needs a Windows 11 machine at a supported build with Secure Boot and memory integrity off. See "What could not be done here". | Gap |
| Staged rollout | Release rings exist (canary, internal, 10, 50, 100 per cent). Self-update is off until a release signing key exists, so agents are updated through the installer or your deployment tool. | Partial |
| Mixed sensors | Each event type has one source per host. The Agents page shows which sensor each Windows host uses. During a switch, a process can appear twice. The agent prefers a duplicate to a gap. | Ready |
| Rollback | Self-update rolls back when the new agent fails its health check. It is tested, but off for the reason above. | Partial |
| WESP fails or has a vulnerability | No effect on Tawny today, so Tawny can watch a host whose other security product relies on WESP. A future WESP sensor must fall back to Sysmon and the event logs, as Sysmon now falls back to the Security log. | Ready |
| Who is responsible | See below. | Ready |

**Responsibility split**

| Part | Owner |
| --- | --- |
| WESP driver (`wesp.sys`), client library, Code Integrity policy, recovery at startup | Microsoft |
| Sysmon and its driver | Microsoft |
| Tawny agent, server, rules, and falling back when a sensor fails | Tawny |
| Installing Sysmon, Windows updates, suppressions, response decisions | You |

## 5. What this review changed

Faults found and fixed:

- The Windows agent never reported its event log channels in its heartbeat. The server's check for quiet sensors could not work, and the agent reported a process collector as running that does nothing on Windows.
- When Sysmon stopped, process starts were lost for up to 15 minutes. The agent now switches to the Security log in the same pass.
- Sysmon on ARM64 has a different service name, so tamper detection never saw it stop.
- The bundled Sysmon configuration recorded driver loads, process tampering and WMI activity, but the agent did not collect them.
- ATT&CK coverage counted telemetry from stopped sensors.
- Sigma rules on LSASS access, injection and image loads were refused on import, because their fields had no mapping. The SigmaHQ vulnerable driver rule was also too large to import. Rules on `Product` and `FileVersion` were accepted but could never match.
- Nothing showed when a Windows host had neither Sysmon nor process auditing, and so recorded no process starts.
- The OS version was fixed at enrolment and had no update level, so WESP eligibility could not be worked out. The agents table did not show the version, although the plan said it did.

Added: 14 built-in rules, the sensor catalogue and rule check, the WESP eligibility view, sensor status for each agent, and Windows CI checks against real event logs.

After you upgrade, the new rules are on for every tenant. Expect alerts from other security products that read LSASS, and from planned Sysmon configuration changes. Suppress the ones you recognise.

## 6. What could not be done here

- **A WESP sensor.** Registering needs MVI membership, an Artifact Signing profile of the WESP type, and a Code Integrity policy that Microsoft delivers through Windows updates. No stub was written.
- **Testing on Windows 11.** The Windows CI runner is Windows Server, which has no WESP and no Sysmon. These parts are tested only with constructed events: Sysmon 4, 6, 16, 19 to 21 and 25, Defender 5001, and Code Integrity 3023 and 3077. The Code Integrity field names could not be confirmed in Microsoft's documentation, so the agent accepts several and keeps the event if none match.
- **Checking the WESP field list.** It comes from Microsoft's API reference, which is still marked preview.

## 7. Decisions needed

1. **Pursue MVI or wait?** MVI means building real-time malware protection and paying for yearly lab certification. Waiting for Microsoft to open WESP to non-members costs nothing. Recommendation: wait, and check Microsoft's requirements page each quarter.
2. **A Windows 11 test machine.** A virtual machine at 26200.9818 or later would let us test the Sysmon rules properly, and try WESP in Microsoft's documented test mode without membership.
3. **Process auditing.** Should the installer turn it on, with command lines? It would close the largest gap on hosts without Sysmon. It also changes the customer's audit policy, fills the Security log faster, and can record passwords typed on command lines. Recommendation: add it as an installer option, off by default.
4. **Code signing.** Artifact Signing now accepts Australian organisations. It is needed for WESP and useful without it. See [code-signing.md](code-signing.md).

## Sources

All read 26 December 2026.

- Microsoft: [WESP overview](https://learn.microsoft.com/en-us/windows/win32/wesp/windows-endpoint-security-platform-portal), [requirements, signing and enrolment](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-requirements), [API overview](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-overview), [API reference](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-reference), [testing guide](https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-debug-process-tagging)
- Microsoft: [MVI criteria](https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria), [Artifact Signing quickstart](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart), [App Control event IDs](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)
- Microsoft: [What's next: Windows endpoint security platform and driver quality](https://techcommunity.microsoft.com/blog/windows-itpro-blog/whats-next-windows-endpoint-security-platform-and-driver-quality/4572663)
- The checklist: [post by @connect24h](https://x.com/connect24h/status/2136466699285311574) (Japanese), and the article it links, [securityonline.info](https://securityonline.info/windows-11-wesp-antivirus-user-mode/)
