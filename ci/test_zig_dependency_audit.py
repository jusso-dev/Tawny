#!/usr/bin/env python3
"""Unit tests for ci/zig_dependency_audit.py."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import zig_dependency_audit as audit  # noqa: E402

SAMPLE_PINNED_SHA = "6d47342e825e59f5d8f20874d0778332bcec83a6"
SAMPLE_NEWER_SHA = "1111111111111111111111111111111111111111"

SAMPLE_AGENT_ZON = f""".{{
    .name = .tawny_agent,
    .version = "0.1.0",
    .dependencies = .{{
        // libyara 4.6.0 (BSD-3-Clause), only fetched with -Dyara=true.
        .yara = .{{
            .lazy = true,
            .url = "https://github.com/VirusTotal/yara/archive/{SAMPLE_PINNED_SHA}.tar.gz",
            .hash = "N-V-__8AAGBmyQAlCDTQySvbjlAxtWVmZ5kulDPUU0qJmlqV",
        }},
    }},
}}
"""

SAMPLE_EMPTY_ZON = """.{
    .name = .tawny_server,
    .version = "0.1.0",
    .dependencies = .{},
}
"""


class ParseZonTests(unittest.TestCase):
    def test_empty_dependencies(self) -> None:
        self.assertEqual(audit.parse_zon_dependencies(SAMPLE_EMPTY_ZON), [])

    def test_single_pinned_dependency(self) -> None:
        deps = audit.parse_zon_dependencies(SAMPLE_AGENT_ZON)
        self.assertEqual(len(deps), 1)
        dep = deps[0]
        self.assertEqual(dep.name, "yara")
        self.assertTrue(dep.lazy)
        self.assertEqual(dep.hash, "N-V-__8AAGBmyQAlCDTQySvbjlAxtWVmZ5kulDPUU0qJmlqV")
        self.assertEqual(dep.github_pin, ("VirusTotal", "yara", SAMPLE_PINNED_SHA))

    def test_comment_with_braces_and_quoted_name(self) -> None:
        zon = """.{
    // .dependencies = .{ .fake = .{} }
    .dependencies = .{
        .@"my-dep" = .{
            .url = "https://example.com/pkg//not-a-comment.tar.gz",
            .hash = "abc123",
        },
    },
}
"""
        deps = audit.parse_zon_dependencies(zon)
        self.assertEqual(len(deps), 1)
        self.assertEqual(deps[0].name, "my-dep")
        self.assertEqual(deps[0].url, "https://example.com/pkg//not-a-comment.tar.gz")
        self.assertEqual(deps[0].hash, "abc123")

    def test_missing_dependencies_block_raises(self) -> None:
        with self.assertRaises(audit.ZonParseError):
            audit.parse_zon_dependencies('.{ .name = .broken }')


class PinningCheckTests(unittest.TestCase):
    def test_valid_github_commit_pin_has_no_findings(self) -> None:
        dep = audit.ZigDependency(
            name="yara",
            url=f"https://github.com/VirusTotal/yara/archive/{SAMPLE_PINNED_SHA}.tar.gz",
            hash="N-V-__8AAGBmyQAlCDTQySvbjlAxtWVmZ5kulDPUU0qJmlqV",
            lazy=True,
        )
        self.assertEqual(audit.check_dependency_pinning(dep), [])

    def test_mutable_github_ref_flagged(self) -> None:
        dep = audit.ZigDependency(
            name="yara",
            url="https://github.com/VirusTotal/yara/archive/refs/tags/v4.6.0.tar.gz",
            hash="abc",
        )
        findings = audit.check_dependency_pinning(dep)
        self.assertEqual(len(findings), 1)
        self.assertIn("immutable 40-char commit SHA", findings[0])

    def test_missing_hash_and_http_url_flagged(self) -> None:
        dep = audit.ZigDependency(
            name="insecure",
            url="http://example.com/pkg.tar.gz",
            hash=None,
        )
        findings = audit.check_dependency_pinning(dep)
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("non-HTTPS" in f for f in findings))
        self.assertTrue(any("missing `.hash`" in f for f in findings))

    def test_local_path_dependency_flagged(self) -> None:
        dep = audit.ZigDependency(name="local", path="../vendor/foo")
        findings = audit.check_dependency_pinning(dep)
        self.assertEqual(len(findings), 1)
        self.assertIn("local `.path`", findings[0])


class OnlineAuditTests(unittest.TestCase):
    def _dep(self) -> audit.ZigDependency:
        return audit.ZigDependency(
            name="yara",
            url=f"https://github.com/VirusTotal/yara/archive/{SAMPLE_PINNED_SHA}.tar.gz",
            hash="N-V-__8AAGBmyQAlCDTQySvbjlAxtWVmZ5kulDPUU0qJmlqV",
            lazy=True,
        )

    def test_clean_up_to_date_dep_reports_no_findings(self) -> None:
        def fake_http(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if method == "HEAD":
                return 200, b""
            if url == "https://api.osv.dev/v1/query":
                return 200, b"{}"
            if url.endswith("/releases/latest"):
                return 200, json.dumps({"tag_name": "v4.6.0"}).encode()
            if url.endswith("/commits/v4.6.0"):
                return 200, json.dumps({"sha": SAMPLE_PINNED_SHA}).encode()
            raise AssertionError(f"unexpected request: {method} {url}")

        findings, notes = audit.check_dependency_online(self._dep(), http_fn=fake_http)
        self.assertEqual(findings, [])
        self.assertTrue(any("0 known vulnerabilities" in n for n in notes))
        self.assertTrue(any("up to date with latest release v4.6.0" in n for n in notes))

    def test_osv_vulnerability_and_newer_release_flagged(self) -> None:
        def fake_http(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if method == "HEAD":
                return 200, b""
            if url == "https://api.osv.dev/v1/query":
                payload = {
                    "vulns": [
                        {
                            "id": "GHSA-xxxx-yyyy-zzzz",
                            "aliases": ["CVE-2026-99999"],
                            "summary": "Stack overflow in rule parser",
                        }
                    ]
                }
                return 200, json.dumps(payload).encode()
            if url.endswith("/releases/latest"):
                return 200, json.dumps({"tag_name": "v4.7.0"}).encode()
            if url.endswith("/commits/v4.7.0"):
                return 200, json.dumps({"sha": SAMPLE_NEWER_SHA}).encode()
            if "/compare/" in url:
                return 200, json.dumps({"status": "ahead", "ahead_by": 3}).encode()
            raise AssertionError(f"unexpected request: {method} {url}")

        findings, _ = audit.check_dependency_online(self._dep(), http_fn=fake_http)
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("CVE-2026-99999" in f for f in findings))
        self.assertTrue(any("newer release `v4.7.0`" in f for f in findings))

    def test_unavailable_archive_flagged(self) -> None:
        def fake_http(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if method == "HEAD":
                return 404, b""
            if url == "https://api.osv.dev/v1/query":
                return 200, b"{}"
            if url.endswith("/releases/latest"):
                return 404, b""
            raise AssertionError(f"unexpected request: {method} {url}")

        findings, _ = audit.check_dependency_online(self._dep(), http_fn=fake_http)
        self.assertEqual(len(findings), 1)
        self.assertIn("HTTP 404", findings[0])

    def test_transient_api_error_raises_network_error(self) -> None:
        def fake_http(url: str, *, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if method == "HEAD":
                return 200, b""
            return 503, b"service unavailable"

        with self.assertRaises(audit.AuditNetworkError):
            audit.check_dependency_online(self._dep(), http_fn=fake_http)


class IssueDeduplicationTests(unittest.TestCase):
    def test_create_when_findings_and_no_open_issue(self) -> None:
        action, num = audit.decide_issue_action([], found=True, fingerprint="abcdef0123456789")
        self.assertEqual((action, num), ("create", None))

    def test_noop_when_open_issue_has_same_fingerprint(self) -> None:
        fp = "abcdef0123456789"
        open_issues = [
            {
                "number": 80,
                "title": audit.ISSUE_TITLE,
                "body": f"{audit.AUDIT_MARKER}\n{audit.FINGERPRINT_PREFIX}{fp}{audit.FINGERPRINT_SUFFIX}\n",
            }
        ]
        action, num = audit.decide_issue_action(open_issues, found=True, fingerprint=fp)
        self.assertEqual((action, num), ("noop", 80))

    def test_update_when_open_issue_has_different_fingerprint(self) -> None:
        open_issues = [
            {
                "number": 80,
                "title": "Weekly dependency audit findings - 2026-12-15",
                "body": "old body",
            }
        ]
        action, num = audit.decide_issue_action(open_issues, found=True, fingerprint="newfp")
        self.assertEqual((action, num), ("update", 80))

    def test_close_managed_issue_when_clean(self) -> None:
        open_issues = [
            {
                "number": 81,
                "title": audit.ISSUE_TITLE,
                "body": f"{audit.AUDIT_MARKER}\nold findings",
            }
        ]
        action, num = audit.decide_issue_action(open_issues, found=False, fingerprint="0000")
        self.assertEqual((action, num), ("close", 81))

    def test_do_not_auto_close_unmarked_issue_when_clean(self) -> None:
        open_issues = [
            {
                "number": 61,
                "title": "Epic: good enough to replace a paid EDR",
                "body": "manual epic",
            }
        ]
        action, num = audit.decide_issue_action(open_issues, found=False, fingerprint="0000")
        self.assertEqual((action, num), ("noop", None))

    def test_sync_github_issue_noop_makes_only_list_call(self) -> None:
        fp = "deadbeef12345678"
        calls: list[list[str]] = []

        def fake_gh(args: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            issues = [
                {
                    "number": 90,
                    "title": audit.ISSUE_TITLE,
                    "body": f"{audit.AUDIT_MARKER}\n{audit.FINGERPRINT_PREFIX}{fp}{audit.FINGERPRINT_SUFFIX}",
                }
            ]
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(issues), stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            body_file = Path(tmp) / "audit.md"
            body_file.write_text("report", encoding="utf-8")
            msg = audit.sync_github_issue(found=True, fingerprint=fp, body_file=body_file, run_gh=fake_gh)

        self.assertIn("skipped", msg)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:2], ["issue", "list"])


class CliIntegrationTests(unittest.TestCase):
    def test_repo_manifests_pass_offline(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        agent_zon = repo_root / "agent" / "build.zig.zon"
        server_zon = repo_root / "server" / "build.zig.zon"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = audit.main(["--offline", "--fail-on-findings", str(agent_zon), str(server_zon)])
        self.assertEqual(rc, 0)
        self.assertIn("passed with no actionable findings", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
