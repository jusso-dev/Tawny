#!/usr/bin/env python3
"""Audit Zig build.zig.zon dependencies for pinning, reachability, releases, and CVEs.

Stdlib only. Used by .github/workflows/security-audit.yml (online weekly audit)
and .github/workflows/ci.yml (offline manifest pinning check).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

AUDIT_MARKER = "<!-- tawny-zig-dependency-audit -->"
FINGERPRINT_PREFIX = "<!-- audit-fingerprint: "
FINGERPRINT_SUFFIX = " -->"
ISSUE_TITLE = "Weekly dependency audit findings"
DEFAULT_MANIFESTS = ("agent/build.zig.zon", "server/build.zig.zon")

GITHUB_ARCHIVE_SHA_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/archive/"
    r"(?P<sha>[0-9a-fA-F]{40})\.(?:tar\.gz|zip)$"
)
GITHUB_HOST_RE = re.compile(r"^https?://(?:www\.)?github\.com/", re.IGNORECASE)
FIELD_STRING_RE = re.compile(r'\.(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"(?P<val>(?:\\.|[^"\\])*)"')
FIELD_BOOL_RE = re.compile(r"\.(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<val>true|false)\b")


class ZonParseError(ValueError):
    """Raised when a build.zig.zon manifest cannot be parsed."""


class AuditNetworkError(RuntimeError):
    """Raised on transient upstream HTTP/API errors during online checks."""


@dataclass(frozen=True)
class ZigDependency:
    name: str
    url: str | None = None
    hash: str | None = None
    path: str | None = None
    lazy: bool = False

    @property
    def github_pin(self) -> tuple[str, str, str] | None:
        if not self.url:
            return None
        match = GITHUB_ARCHIVE_SHA_RE.match(self.url)
        if not match:
            return None
        return match.group("owner"), match.group("repo"), match.group("sha").lower()


@dataclass
class ManifestResult:
    manifest: str
    dependencies: list[ZigDependency] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def strip_zon_comments(text: str) -> str:
    """Strip // line comments outside string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_brace(text: str, open_idx: int) -> int:
    if open_idx >= len(text) or text[open_idx] != "{":
        raise ZonParseError("expected '{' when parsing ZON struct")
    depth = 0
    i = open_idx
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ZonParseError("unclosed '{' in ZON struct")


def _unescape_zon_string(raw: str) -> str:
    return bytes(raw, "utf-8").decode("unicode_escape")


def parse_zon_dependencies(text: str) -> list[ZigDependency]:
    """Parse top-level entries inside `.dependencies = .{ ... }`."""
    cleaned = strip_zon_comments(text)
    dep_match = re.search(r"\.dependencies\s*=\s*\.\{", cleaned)
    if not dep_match:
        raise ZonParseError("missing `.dependencies = .{ ... }` block")

    open_idx = dep_match.end() - 1
    close_idx = _find_matching_brace(cleaned, open_idx)
    body = cleaned[open_idx + 1 : close_idx]

    deps: list[ZigDependency] = []
    pos = 0
    length = len(body)
    entry_re = re.compile(
        r'\s*\.(?:@"(?P<quoted>(?:\\.|[^"\\])+)"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*))\s*=\s*\.\{'
    )
    while pos < length:
        rest = body[pos:]
        if not rest.strip(" \t\r\n,"):
            break
        match = entry_re.match(body, pos)
        if not match:
            snippet = rest.strip()[:40]
            raise ZonParseError(f"unexpected token in .dependencies block near: {snippet!r}")
        name = (
            _unescape_zon_string(match.group("quoted"))
            if match.group("quoted") is not None
            else match.group("ident")
        )
        entry_open = match.end() - 1
        entry_close = _find_matching_brace(body, entry_open)
        entry_body = body[entry_open + 1 : entry_close]

        strings = {
            m.group("key"): _unescape_zon_string(m.group("val"))
            for m in FIELD_STRING_RE.finditer(entry_body)
        }
        bools = {
            m.group("key"): (m.group("val") == "true")
            for m in FIELD_BOOL_RE.finditer(entry_body)
        }
        deps.append(
            ZigDependency(
                name=name,
                url=strings.get("url"),
                hash=strings.get("hash"),
                path=strings.get("path"),
                lazy=bools.get("lazy", False),
            )
        )
        pos = entry_close + 1
        while pos < length and body[pos] in " \t\r\n,":
            pos += 1

    return deps


def check_dependency_pinning(dep: ZigDependency) -> list[str]:
    """Validate offline transport and pinning invariants for a Zig dependency."""
    findings: list[str] = []
    if dep.path is not None:
        findings.append(
            f"`{dep.name}` uses a local `.path` dependency ({dep.path}) without remote hash pinning; review manually"
        )
        return findings

    if not dep.url:
        findings.append(f"`{dep.name}` is missing `.url`")
    else:
        if not dep.url.startswith("https://"):
            findings.append(f"`{dep.name}` uses a non-HTTPS URL: {dep.url}")
        elif GITHUB_HOST_RE.match(dep.url) and dep.github_pin is None:
            findings.append(
                f"`{dep.name}` GitHub URL is not pinned to an immutable 40-char commit SHA archive: {dep.url}"
            )

    if not dep.hash:
        findings.append(f"`{dep.name}` is missing `.hash` (unpinned content)")

    return findings


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 20,
) -> tuple[int, bytes]:
    req_headers = {"User-Agent": "tawny-dependency-audit"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        raise AuditNetworkError(f"network error requesting {url}: {err.reason}") from err


def _github_headers() -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def check_dependency_online(
    dep: ZigDependency,
    *,
    http_fn: Callable[..., tuple[int, bytes]] = _http_request,
) -> tuple[list[str], list[str]]:
    """Run reachability, OSV CVE, and GitHub release checks for a dependency."""
    findings: list[str] = []
    notes: list[str] = []

    if dep.url and dep.url.startswith("https://"):
        status, _ = http_fn(dep.url, method="HEAD")
        if status == 405:
            status, _ = http_fn(dep.url, method="GET", headers={"Range": "bytes=0-0"})
        if status in (404, 410):
            findings.append(f"`{dep.name}` archive URL is unavailable (HTTP {status}): {dep.url}")
        elif status >= 500 or status not in (200, 206):
            raise AuditNetworkError(f"unexpected HTTP {status} checking archive URL {dep.url}")

    gh_pin = dep.github_pin
    if gh_pin is None:
        notes.append("non-GitHub URL; OSV/release checks skipped")
        return findings, notes

    owner, repo, pinned_sha = gh_pin

    # 1. Check OSV.dev by exact git commit SHA.
    osv_status, osv_body = http_fn(
        "https://api.osv.dev/v1/query",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"commit": pinned_sha}).encode("utf-8"),
    )
    if osv_status != 200:
        raise AuditNetworkError(f"OSV query failed with HTTP {osv_status} for {dep.name}@{pinned_sha[:12]}")
    osv_data = json.loads(osv_body.decode("utf-8"))
    vulns = osv_data.get("vulns") or []
    if vulns:
        for vuln in vulns:
            vid = vuln.get("id", "UNKNOWN")
            aliases = vuln.get("aliases") or []
            cve_alias = next((a for a in aliases if str(a).startswith("CVE-")), None)
            label = f"{vid} ({cve_alias})" if cve_alias and cve_alias != vid else str(vid)
            summary = (vuln.get("summary") or "no summary").strip()
            findings.append(f"`{dep.name}` ({owner}/{repo}@{pinned_sha[:12]}): {label} - {summary}")
    else:
        notes.append(f"OSV: 0 known vulnerabilities for {pinned_sha[:12]}")

    # 2. Check latest stable GitHub release against the pinned commit.
    gh_headers = _github_headers()
    rel_url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
    rel_status, rel_body = http_fn(rel_url, method="GET", headers=gh_headers)
    if rel_status == 404:
        notes.append(f"GitHub: no published releases for {owner}/{repo}")
    elif rel_status != 200:
        raise AuditNetworkError(f"GitHub latest release lookup failed (HTTP {rel_status}) for {owner}/{repo}")
    else:
        rel_data = json.loads(rel_body.decode("utf-8"))
        tag_name = rel_data.get("tag_name") or ""
        if tag_name:
            tag_quoted = urllib.parse.quote(tag_name, safe="")
            commit_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{tag_quoted}"
            commit_status, commit_body = http_fn(commit_url, method="GET", headers=gh_headers)
            if commit_status != 200:
                raise AuditNetworkError(
                    f"GitHub commit lookup failed (HTTP {commit_status}) for {owner}/{repo}@{tag_name}"
                )
            latest_sha = (json.loads(commit_body.decode("utf-8")).get("sha") or "").lower()
            if latest_sha == pinned_sha:
                notes.append(f"GitHub: up to date with latest release {tag_name}")
            elif latest_sha:
                cmp_url = f"https://api.github.com/repos/{owner}/{repo}/compare/{pinned_sha}...{latest_sha}"
                cmp_status, cmp_body = http_fn(cmp_url, method="GET", headers=gh_headers)
                if cmp_status != 200:
                    raise AuditNetworkError(
                        f"GitHub compare failed (HTTP {cmp_status}) for {owner}/{repo}"
                    )
                cmp_data = json.loads(cmp_body.decode("utf-8"))
                status_str = cmp_data.get("status", "")
                if status_str in ("ahead", "diverged"):
                    findings.append(
                        f"`{dep.name}` ({owner}/{repo}) has a newer release `{tag_name}` "
                        f"(pinned `{pinned_sha[:12]}`, latest `{latest_sha[:12]}`)"
                    )
                else:
                    notes.append(f"GitHub: pinned commit is at or ahead of latest release {tag_name}")

    return findings, notes


def audit_manifest(
    path: Path,
    *,
    offline: bool = False,
    http_fn: Callable[..., tuple[int, bytes]] = _http_request,
) -> ManifestResult:
    result = ManifestResult(manifest=str(path))
    if not path.is_file():
        result.findings.append(f"manifest not found: {path}")
        return result

    try:
        deps = parse_zon_dependencies(path.read_text(encoding="utf-8"))
    except ZonParseError as err:
        result.findings.append(f"failed to parse manifest: {err}")
        return result

    result.dependencies = deps
    if not deps:
        result.notes.append("no third-party Zig dependencies")
        return result

    for dep in deps:
        pin_findings = check_dependency_pinning(dep)
        result.findings.extend(pin_findings)

        mode = "lazy" if dep.lazy else "eager"
        gh_pin = dep.github_pin
        if gh_pin is not None:
            owner, repo, sha = gh_pin
            dep_desc = f"`{dep.name}` ({owner}/{repo}@{sha[:12]}, {mode}, hash pinned)"
        elif dep.path is not None:
            dep_desc = f"`{dep.name}` (path={dep.path}, {mode})"
        else:
            dep_desc = f"`{dep.name}` ({dep.url or 'no url'}, {mode})"

        if offline:
            result.notes.append(f"{dep_desc} — offline pinning check only")
            continue

        online_findings, online_notes = check_dependency_online(dep, http_fn=http_fn)
        result.findings.extend(online_findings)
        suffix = f" ({'; '.join(online_notes)})" if online_notes else ""
        result.notes.append(f"{dep_desc}{suffix}")

    return result


def compute_fingerprint(results: list[ManifestResult]) -> str:
    canonical_lines = sorted(
        f"{res.manifest}: {finding}"
        for res in results
        for finding in res.findings
    )
    payload = "\n".join(canonical_lines).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def render_markdown(results: list[ManifestResult], *, fingerprint: str) -> str:
    all_findings = [
        (res.manifest, finding)
        for res in results
        for finding in res.findings
    ]
    lines: list[str] = [
        AUDIT_MARKER,
        f"{FINGERPRINT_PREFIX}{fingerprint}{FINGERPRINT_SUFFIX}",
        "",
    ]
    if all_findings:
        lines.append("Weekly dependency audit found actionable items.")
        lines.append("")
        lines.append("## Findings")
        for manifest, finding in all_findings:
            lines.append(f"- `{manifest}`: {finding}")
    else:
        lines.append("Weekly dependency audit passed with no actionable findings.")

    lines.append("")
    lines.append("## Audited Zig Manifests")
    for res in results:
        if res.notes:
            for note in res.notes:
                lines.append(f"- `{res.manifest}`: {note}")
        elif not res.findings:
            lines.append(f"- `{res.manifest}`: ok")
    lines.append("")
    return "\n".join(lines)


def decide_issue_action(
    open_issues: list[dict[str, object]],
    *,
    found: bool,
    fingerprint: str,
) -> tuple[str, int | None]:
    """Decide whether to create, update, close, or skip GitHub audit issues.

    Returns (action, issue_number) where action is one of:
    'create', 'update', 'close', 'noop'.
    """
    matching = [
        issue
        for issue in open_issues
        if AUDIT_MARKER in str(issue.get("body") or "")
        or str(issue.get("title") or "").startswith(ISSUE_TITLE)
    ]
    matching.sort(key=lambda issue: int(issue["number"]))

    if found:
        if not matching:
            return "create", None
        existing = matching[0]
        num = int(existing["number"])
        body = str(existing.get("body") or "")
        expected_tag = f"{FINGERPRINT_PREFIX}{fingerprint}{FINGERPRINT_SUFFIX}"
        if expected_tag in body:
            return "noop", num
        return "update", num

    # Only auto-close issues created/managed by this automated audit marker.
    managed = [
        issue
        for issue in open_issues
        if AUDIT_MARKER in str(issue.get("body") or "")
    ]
    managed.sort(key=lambda issue: int(issue["number"]))
    if managed:
        return "close", int(managed[0]["number"])
    return "noop", None


def sync_github_issue(
    *,
    found: bool,
    fingerprint: str,
    body_file: Path,
    run_gh: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Create, update, or close the deduplicated weekly dependency audit issue."""

    def _default_run_gh(args: list[str]) -> subprocess.CompletedProcess[str]:
        repo = os.environ.get("GITHUB_REPOSITORY")
        full_args = ["gh", *args]
        if repo:
            full_args.extend(["--repo", repo])
        return subprocess.run(full_args, check=True, text=True, capture_output=True)

    runner = run_gh or _default_run_gh
    listed = runner(["issue", "list", "--state", "open", "--limit", "100", "--json", "number,title,body"])
    open_issues = json.loads(listed.stdout)
    action, issue_num = decide_issue_action(open_issues, found=found, fingerprint=fingerprint)

    if action == "create":
        runner(["issue", "create", "--title", ISSUE_TITLE, "--body-file", str(body_file)])
        return "created new audit issue"
    if action == "update" and issue_num is not None:
        runner(["issue", "edit", str(issue_num), "--title", ISSUE_TITLE, "--body-file", str(body_file)])
        runner(["issue", "comment", str(issue_num), "--body", "Updated weekly dependency audit findings."])
        return f"updated existing audit issue #{issue_num}"
    if action == "close" and issue_num is not None:
        runner(
            [
                "issue",
                "close",
                str(issue_num),
                "--comment",
                "Weekly dependency audit is now clean; closing automatically.",
            ]
        )
        return f"closed resolved audit issue #{issue_num}"
    if issue_num is not None:
        return f"existing audit issue #{issue_num} already tracks these findings; skipped"
    return "no findings and no open audit issue; nothing to do"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Zig build.zig.zon dependencies.")
    parser.add_argument(
        "manifests",
        nargs="*",
        default=list(DEFAULT_MANIFESTS),
        help="Paths to build.zig.zon manifests to audit.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip online OSV/GitHub/reachability checks; validate parsing and pinning only.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the rendered markdown report to this file.",
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=None,
        help="Append the rendered markdown report to this file (e.g. GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Append found and fingerprint outputs for GitHub Actions.",
    )
    parser.add_argument(
        "--sync-issue",
        action="store_true",
        help="Create, update, or close the deduplicated GitHub audit issue via gh CLI.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when actionable findings are detected.",
    )
    args = parser.parse_args(argv)

    try:
        results = [audit_manifest(Path(m), offline=args.offline) for m in args.manifests]
    except AuditNetworkError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 2

    found = any(res.findings for res in results)
    fingerprint = compute_fingerprint(results)
    markdown = render_markdown(results, fingerprint=fingerprint)

    print(markdown)

    if args.output is not None:
        args.output.write_text(markdown, encoding="utf-8")

    if args.summary is not None:
        with args.summary.open("a", encoding="utf-8") as fh:
            fh.write(markdown)
            if not markdown.endswith("\n"):
                fh.write("\n")

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"found={'true' if found else 'false'}\n")
            fh.write(f"fingerprint={fingerprint}\n")

    if args.sync_issue:
        body_path = args.output
        if body_path is None:
            body_path = Path("audit-issue.md")
            body_path.write_text(markdown, encoding="utf-8")
        status_msg = sync_github_issue(found=found, fingerprint=fingerprint, body_file=body_path)
        print(f"Issue sync: {status_msg}")

    if found and args.fail_on_findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
