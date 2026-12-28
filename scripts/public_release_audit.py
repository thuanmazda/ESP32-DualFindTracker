#!/usr/bin/env python3
"""Public open-source release hygiene & secret-leak audit for GoogleFindMyTools-main.

Works both inside and outside a git repository by parsing `.gitignore` directly.

Usage:
    python scripts/public_release_audit.py
    python scripts/public_release_audit.py --ci
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parent.parent

# Secret / personal / binary files that MUST be gitignored and never committed
SENSITIVE_FILE_PATTERNS = (
    "Auth/secrets.json",
    "Auth/secrets.json.*",
    "Auth/rotating_trackers.json",
    "*.prov.json",
    "*.keys",
    "*.apple.json",
    "locations.json",
    ".env",
    ".env.*",
    "ChromeSetup.exe",
    "*.zip",
)

SENSITIVE_FILE_ALLOWLIST = (
    ".env.example",
)

REQUIRED_GITIGNORE_PROBES = (
    "Auth/secrets.json",
    "Auth/secrets.json.bak",
    "Auth/rotating_trackers.json",
    "tracker.prov.json",
    "sample.keys",
    "sample.apple.json",
    "locations.json",
    ".env",
)

# Directories always skipped during recursive traversal
SKIP_WALK_DIRS = {
    ".git",
    "__pycache__",
}

# Content leak regexes (applied to non-ignored text files)
FIREBASE_URL_RE = re.compile(
    r"https?://[^\s'\"`<>)]+(?:firebasedatabase\.app|firebaseio\.com)[^\s'\"`<>)]*",
    re.IGNORECASE,
)
PRIVATE_IP_RE = re.compile(
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.0\.\d{1,3}\.\d{1,3})\b"
)
PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
AAS_TOKEN_RE = re.compile(r"\baas_et/[0-9A-Za-z\-_]{20,}\b")
LEGACY_EID_ASSIGN_RE = re.compile(r'eid_string\s*=\s*"([0-9a-fA-F]{40})"')

# Known non-secret placeholders / documentation tokens
PLACEHOLDER_URL_MARKERS = (
    "your_project",
    "your-project",
    "<project",
    "<your",
    "example",
)

LEGACY_EID_PLACEHOLDERS = {
    "0" * 40,
    "f" * 40,
    "0123456789abcdef0123456789abcdef01234567",
}

# SHA-256 of upstream public client identifier in Auth/fcm_receiver.py (Google Find My Device Android APK).
# Stored as a hash so this audit script does not duplicate the literal key string.
KNOWN_UPSTREAM_PUBLIC_KEY_SHA256 = {
    ("Auth/fcm_receiver.py", "581277660223e29c55daeea6eba32cc4a2da0cf00c78cc852679b7c33d2e7b35"),
}

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024


class GitIgnoreMatcher:
    """Minimal pure-Python `.gitignore` matcher (supports /, trailing /, *, **, !)."""

    def __init__(self, gitignore_path: Path):
        self.rules: list[tuple[bool, bool, bool, str]] = []
        if not gitignore_path.is_file():
            return
        for raw_line in gitignore_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:]
            if not line:
                continue
            dir_only = line.endswith("/")
            if dir_only:
                line = line.rstrip("/")
            anchored = line.startswith("/")
            if anchored:
                line = line.lstrip("/")
            if not line:
                continue
            self.rules.append((negated, anchored, dir_only, line))

    @staticmethod
    def _match_rule(rel_posix: str, is_dir: bool, anchored: bool, dir_only: bool, pattern: str) -> bool:
        parts = rel_posix.split("/")
        if dir_only:
            # Matches the directory itself OR any file inside that directory
            check_prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + (1 if is_dir else 0))]
            if anchored or "/" in pattern:
                return any(fnmatch.fnmatchcase(prefix, pattern) for prefix in check_prefixes)
            return any(fnmatch.fnmatchcase(seg, pattern) for seg in (parts if is_dir else parts[:-1]))

        if anchored or "/" in pattern:
            if fnmatch.fnmatchcase(rel_posix, pattern):
                return True
            # Also ignore children of a matched directory path
            for i in range(1, len(parts)):
                if fnmatch.fnmatchcase("/".join(parts[:i]), pattern):
                    return True
            return False

        # Basename match (or any parent directory segment matches e.g. __pycache__)
        return any(fnmatch.fnmatchcase(seg, pattern) for seg in parts)

    def is_ignored(self, rel_posix: str, is_dir: bool = False) -> bool:
        rel_posix = rel_posix.replace("\\", "/")
        while rel_posix.startswith("./"):
            rel_posix = rel_posix[2:]
        rel_posix = rel_posix.lstrip("/")
        if not rel_posix:
            return False
        ignored = False
        for negated, anchored, dir_only, pattern in self.rules:
            if self._match_rule(rel_posix, is_dir, anchored, dir_only, pattern):
                ignored = not negated
        return ignored


def _matches_sensitive_file(rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    if rel_posix in SENSITIVE_FILE_ALLOWLIST or name in SENSITIVE_FILE_ALLOWLIST:
        return False
    for pat in SENSITIVE_FILE_PATTERNS:
        if "/" in pat:
            if fnmatch.fnmatchcase(rel_posix, pat):
                return True
        else:
            if fnmatch.fnmatchcase(name, pat):
                return True
    return False


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _is_placeholder_firebase_url(url: str) -> bool:
    lower = url.lower()
    return any(marker in lower for marker in PLACEHOLDER_URL_MARKERS)


def _scan_text_file(rel_posix: str, full_path: Path) -> list[str]:
    findings: list[str] = []
    try:
        if full_path.stat().st_size > MAX_TEXT_FILE_BYTES:
            return findings
        raw = full_path.read_bytes()
    except OSError:
        return findings

    if _is_binary_bytes(raw[:4096]):
        return findings

    text = raw.decode("utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), 1):
        for match in FIREBASE_URL_RE.finditer(line):
            url = match.group(0)
            if not _is_placeholder_firebase_url(url):
                findings.append(
                    f"{rel_posix}:{lineno}: Hardcoded Firebase RTDB URL detected (move to FIREBASE_RTDB_URL env var)"
                )

        if PRIVATE_IP_RE.search(line):
            findings.append(
                f"{rel_posix}:{lineno}: Hardcoded private LAN IP address detected (use placeholder or config)"
            )

        if PRIVATE_KEY_HEADER_RE.search(line):
            findings.append(
                f"{rel_posix}:{lineno}: Private key material ('BEGIN ... PRIVATE KEY') detected"
            )

        for key_match in GOOGLE_API_KEY_RE.finditer(line):
            key_hash = hashlib.sha256(key_match.group(0).encode("utf-8")).hexdigest()
            if (rel_posix, key_hash) not in KNOWN_UPSTREAM_PUBLIC_KEY_SHA256:
                findings.append(
                    f"{rel_posix}:{lineno}: Possible hardcoded Google API key detected"
                )

        if AAS_TOKEN_RE.search(line):
            findings.append(
                f"{rel_posix}:{lineno}: Possible hardcoded Google AAS token detected"
            )

        eid_match = LEGACY_EID_ASSIGN_RE.search(line)
        if eid_match:
            eid_hex = eid_match.group(1).lower()
            if eid_hex not in LEGACY_EID_PLACEHOLDERS:
                findings.append(
                    f"{rel_posix}:{lineno}: Hardcoded 40-hex tracker EID detected (replace with placeholder before public push)"
                )

    return findings


def audit_repo(root: Path | str = DEFAULT_ROOT, ci: bool = False) -> dict:
    """Audit a repository root for public open-source release readiness."""
    root_path = Path(root).resolve()
    gitignore_path = root_path / ".gitignore"
    matcher = GitIgnoreMatcher(gitignore_path)

    errors: list[str] = []
    warnings: list[str] = []
    ignored_sensitive: list[str] = []
    scanned_files = 0

    # 1. Verify .gitignore exists and protects essential secret files
    if not gitignore_path.is_file():
        errors.append(".gitignore is missing")
    else:
        for probe in REQUIRED_GITIGNORE_PROBES:
            if not matcher.is_ignored(probe, is_dir=False):
                errors.append(f".gitignore does not ignore required sensitive path: {probe}")

    # 2. Verify GPL-3.0 LICENSE and upstream attribution in README.md
    license_path = root_path / "LICENSE"
    if not license_path.is_file():
        errors.append("LICENSE file is missing")
    else:
        lic_text = license_path.read_text(encoding="utf-8", errors="ignore")
        if "GNU GENERAL PUBLIC LICENSE" not in lic_text or "Version 3" not in lic_text:
            errors.append("LICENSE does not appear to be GNU General Public License v3 (GPL-3.0)")

    readme_path = root_path / "README.md"
    if not readme_path.is_file():
        errors.append("README.md is missing")
    else:
        readme_text = readme_path.read_text(encoding="utf-8", errors="ignore")
        if "leonboe1/GoogleFindMyTools" not in readme_text and "Leon Böttger" not in readme_text:
            errors.append("README.md is missing upstream attribution (Leon Böttger / leonboe1/GoogleFindMyTools)")

    # 3. Walk workspace: check sensitive files & scan non-ignored tracked-candidate files
    self_rel = "scripts/public_release_audit.py"
    for dirpath, dirnames, filenames in os.walk(root_path):
        rel_dir = Path(dirpath).relative_to(root_path)
        rel_dir_posix = "" if str(rel_dir) == "." else rel_dir.as_posix()

        # Prune ignored directories and VCS/cache dirs (never read inside ignored build/gradle dirs)
        kept_dirs = []
        for d in sorted(dirnames):
            if d in SKIP_WALK_DIRS:
                continue
            d_rel = f"{rel_dir_posix}/{d}" if rel_dir_posix else d
            if matcher.is_ignored(d_rel, is_dir=True):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            rel_posix = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
            full_path = Path(dirpath) / fname
            is_ignored = matcher.is_ignored(rel_posix, is_dir=False)

            if _matches_sensitive_file(rel_posix):
                if is_ignored:
                    ignored_sensitive.append(rel_posix)
                else:
                    errors.append(f"Sensitive/unwanted file is NOT gitignored: {rel_posix}")
                continue

            if is_ignored:
                continue

            if rel_posix == self_rel:
                continue

            scanned_files += 1
            file_findings = _scan_text_file(rel_posix, full_path)
            errors.extend(file_findings)

    return {
        "ok": len(errors) == 0,
        "ci_mode": ci,
        "root": str(root_path),
        "scanned_files": scanned_files,
        "ignored_sensitive_files": ignored_sensitive,
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit GoogleFindMyTools-main for public release hygiene.")
    parser.add_argument(
        "--ci",
        action="store_true",
        help="CI mode: only fail on un-ignored tracked-candidate files (exit 0 when clean, 1 on leaks)",
    )
    parser.add_argument(
        "--root",
        default=str(DEFAULT_ROOT),
        help="Repository root directory to scan (default: repo root)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON report",
    )
    args = parser.parse_args(argv)

    result = audit_repo(root=Path(args.root), ci=args.ci)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[ReleaseAudit] Root: {result['root']}")
        print(f"[ReleaseAudit] Scanned non-ignored files: {result['scanned_files']}")
        if result["ignored_sensitive_files"]:
            print("[ReleaseAudit] Properly gitignored sensitive files present locally:")
            for path in result["ignored_sensitive_files"]:
                print(f"  [IGNORED] {path}")
        if result["warnings"]:
            print("[ReleaseAudit] Warnings:")
            for w in result["warnings"]:
                print(f"  [WARN] {w}")
        if result["errors"]:
            print("[ReleaseAudit] Failures:")
            for err in result["errors"]:
                print(f"  [FAIL] {err}")
            print(f"[ReleaseAudit] FAILED with {len(result['errors'])} issue(s).")
        else:
            print("[ReleaseAudit] PASS: repository is clean for public open-source release.")

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
