"""
Scanner: GitHub Actions Security
Description: Detects insecure workflow configurations and supply chain risks.

Checks for common GitHub Actions security anti-patterns like
unpinned actions, dangerous permissions, and script injection risks.
"""

import os
import re
from typing import Any, Dict, List

import yaml

from shieldmyrepo.scanner_registry import Finding, ScannerBase, Severity

_USES_LINE_RE = re.compile(
    r"""^\s*(?:-\s+)?uses:\s*(?:"([^"]*)"|'([^']*)'|([^#\s]\S*))"""
    r"""(?:\s+#.*|\s*)$"""
)
_COMMIT_SHA_RE = re.compile(r"^[a-f0-9]{40}$")
_DOCKER_DIGEST_RE = re.compile(
    r"^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$"
)


class GitHubActionsScanner(ScannerBase):
    """Audits GitHub Actions workflows for security misconfigurations."""

    name = "GitHub Actions"
    description = "Checks workflow files for security misconfigurations"

    def scan(self, repo_path: str) -> List[Finding]:
        findings: List[Finding] = []
        self._scanned_files_count = 0

        workflows_dir: str = os.path.join(repo_path, ".github", "workflows")
        if not os.path.isdir(workflows_dir):
            return findings

        for filename in os.listdir(workflows_dir):
            if not (filename.endswith(".yml") or filename.endswith(".yaml")):
                continue

            filepath: str = os.path.join(workflows_dir, filename)
            rel_path: str = os.path.relpath(filepath, repo_path)
            self._scanned_files_count += 1

            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
                    workflow = yaml.safe_load(content)
            except (IOError, yaml.YAMLError):
                continue

            if not isinstance(workflow, dict):
                continue

            # Check for dangerous permissions
            findings.extend(self._check_permissions(workflow, rel_path))

            # Check for unpinned actions
            findings.extend(self._check_unpinned_actions(content, rel_path))

            # Check for script injection
            findings.extend(self._check_script_injection(content, rel_path))

            # Check for pull_request_target
            findings.extend(self._check_pr_target(workflow, rel_path))

        return findings

    def _check_permissions(self, workflow: Dict[str, Any], rel_path: str) -> List[Finding]:
        """Check for overly permissive workflow permissions."""
        findings: List[Finding] = []

        perms = workflow.get("permissions")
        if perms == "write-all":
            findings.append(Finding(
                severity=Severity.HIGH,
                message="Workflow has 'write-all' permissions",
                file=rel_path,
                recommendation="Use least-privilege permissions. Specify only needed permissions explicitly.",
            ))

        # Check if no permissions are set (defaults to write for some events)
        if "permissions" not in workflow:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                message="No explicit permissions set — may default to write access",
                file=rel_path,
                recommendation="Add 'permissions: read-all' at the workflow level and grant write only where needed.",
            ))

        return findings

    @staticmethod
    def _is_pinned_docker_action(uses_ref: str) -> bool:
        """Return True if a docker:// reference is pinned to a valid digest."""
        image_ref: str = uses_ref[len("docker://"):]
        image_part, sep, digest = image_ref.partition("@")
        if not sep or not image_part:
            return False

        if re.search(r"\s", image_part):
            return False
        if image_part.startswith((":", "/")) or image_part.endswith(
            (":", "/")
        ):
            return False

        segments: List[str] = image_part.split("/")
        if any(not seg for seg in segments):
            return False

        last_segment: str = segments[-1]
        if ":" in last_segment:
            name_part, _, tag_part = last_segment.partition(":")
            if not name_part or not tag_part or ":" in tag_part:
                return False

        return bool(_DOCKER_DIGEST_RE.match(digest))

    def _check_unpinned_actions(
        self, content: str, rel_path: str
    ) -> List[Finding]:
        """Check for actions using tags instead of SHA/digest pinning."""
        findings: List[Finding] = []

        for line_num, raw_line in enumerate(content.split("\n"), 1):
            line: str = raw_line.rstrip("\r")
            match = _USES_LINE_RE.match(line)
            if not match:
                continue

            uses_ref: str = next(g for g in match.groups() if g is not None)
            if not uses_ref:
                continue

            # Skip local actions
            if uses_ref.startswith("./"):
                continue

            # Handle docker:// references separately from GitHub action refs
            if uses_ref.lower().startswith("docker://"):
                if self._is_pinned_docker_action(uses_ref):
                    continue

                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    message=f"Unpinned action: {uses_ref}",
                    file=rel_path,
                    line=line_num,
                    recommendation=(
                        f"Pin {uses_ref} to an immutable image digest "
                        "(e.g., docker://image@sha256:<64-hex-chars>) "
                        "to prevent supply chain attacks."
                    ),
                ))
                continue

            if "@" not in uses_ref:
                continue

            action, ref = uses_ref.split("@", 1)
            if not action or not ref:
                continue

            # Skip if it's a SHA (40 hex chars)
            if _COMMIT_SHA_RE.match(ref):
                continue

            findings.append(Finding(
                severity=Severity.MEDIUM,
                message=f"Unpinned action: {action}@{ref}",
                file=rel_path,
                line=line_num,
                recommendation=(
                    f"Pin {action} to a full SHA hash instead of tag '{ref}' "
                    "to prevent supply chain attacks."
                ),
            ))

        return findings

    def _check_script_injection(self, content: str, rel_path: str) -> List[Finding]:
        """Check for potential script injection via untrusted inputs."""
        findings: List[Finding] = []

        dangerous_contexts: List[str] = [
            "github.event.issue.title",
            "github.event.issue.body",
            "github.event.pull_request.title",
            "github.event.pull_request.body",
            "github.event.comment.body",
            "github.event.review.body",
            "github.head_ref",
        ]

        for line_num, line in enumerate(content.split("\n"), 1):
            for ctx in dangerous_contexts:
                if ctx in line and ("run:" in line or "${{" in line):
                    findings.append(Finding(
                        severity=Severity.HIGH,
                        message=f"Potential script injection: '{ctx}' used in run step",
                        file=rel_path,
                        line=line_num,
                        recommendation="Use an intermediate environment variable instead of inline expressions with untrusted input.",
                    ))

        return findings

    def _check_pr_target(self, workflow: Dict[str, Any], rel_path: str) -> List[Finding]:
        """Check for dangerous pull_request_target usage."""
        findings: List[Finding] = []

        trigger = workflow.get("on", workflow.get(True, {}))
        if isinstance(trigger, dict) and "pull_request_target" in trigger:
            findings.append(Finding(
                severity=Severity.HIGH,
                message="Workflow uses 'pull_request_target' trigger",
                file=rel_path,
                recommendation="pull_request_target runs with write permissions on forked PRs. "
                               "Ensure you're not checking out or running code from the PR head.",
            ))

        return findings
