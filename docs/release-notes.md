# Release notes

Decisions that change or freeze behavior relative to the .NET server.

- Sequence rule `group_by` stays ignored, matching `SequenceRuleEvaluator`. Progress is stored in `sequence_state`, so a partial sequence survives a process restart.
- Detection does not run inside ingest. Ingest validates, stores, enqueues, and returns 202. A worker creates alerts and enqueues sink delivery.
- `GET /api/releases/latest?platform=` is served for a session or a `twny_` API token. The .NET server documented this path and did not implement it. Agent JWTs do not call it; heartbeat still carries the latest build for that agent.
- Hunt queries accept a leading `AND` or `OR` after a consumed directive (`event_type:`, `last:`, `from:`, `to:`, `agent:`, `agent_id:`), a `/...` value such as `path:/etc/`, and a dotted name inside a list (`cmd.exe`) as one value. Those are the starter queries in the hunt page.
- Compose is PostgreSQL, `tawny-server`, and Caddy. Caddy terminates TLS. The optional agent profile uses HTTP on the compose network with `allow_insecure_http`. WAN agents still require HTTPS.
- Agents report their OS version at enrolment and again with every heartbeat, on Windows with the update revision. The value used to be fixed at enrolment. The Agents page shows it, with the sensor each Windows host uses and whether its Windows could run the Windows endpoint security platform ([wesp-readiness-2026.md](wesp-readiness-2026.md)).
- The agent reports whether Windows process auditing is on. A host with neither Sysmon nor process auditing shows as "Not recorded" on the Agents page. Windows has process auditing off by default and the installer does not change it.
- Fourteen built-in rules are new and are on for every tenant: LSASS access, remote threads, replaced process images, untrusted and refused drivers, Defender switched off, logs cleared, auditing switched off, Sysmon reconfigured, recovery disabled, boot protection weakened, WMI consumers, WESP test access and mass document deletion. Other security products that read LSASS, and planned Sysmon changes, will raise alerts. Suppress the ones you recognise.
- When the Sysmon service stops, the agent takes process starts from the Security log in the same pass. It used to wait for 15 minutes of silence. A process can appear twice during the switch.
- ATT&CK coverage leaves out telemetry from sensors that have stopped. Techniques that looked covered may no longer be.
- Sigma rules for process access, remote threads, image and driver loads, process tampering, WMI, Defender and Code Integrity now compile. Import again any that were refused.
- Migration 0009 adds columns to `agents` and `sensor_status`. It changes no existing data.
