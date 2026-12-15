# SPDX-License-Identifier: GPL-3.0-or-later
"""Scan release sources without printing values that match secret patterns."""

import argparse
from fnmatch import fnmatch
import os
from pathlib import Path
import re
import subprocess
import sys


PRIVATE_FILES = (
    "client.local.json*",
    ".env",
    ".env.local",
    "*.dpapi",
    "*.netbridge",
    "*.pem",
    "*.key",
    "*.crt",
    "*.pfx",
    "*.p12",
    "*.exe",
    "*.dll",
    "*.zip",
    "*.tar.gz",
    "*.syso",
    "*.bak",
    "*.log",
    "*.tmp",
    "*.pyc",
    "AUDIT_REPORT.md",
    "FINAL_VERIFICATION_REPORT.md",
    "NetBridge.sig",
    "NetBridge.digest",
    "client.json",
    "dist/*",
    "server/smartdns/routes.json",
    "server/smartdns/doh-token",
    "server/smartdns/proxy-auth*",
    "server/smartdns/client-cidrs",
)

ALLOWED_EXAMPLE_JSON = {
    "server/hysteria.config.example.json",
    "server/hysteria-discord.config.example.json",
}

SKIP_DIRS = {".git", "__pycache__", "dist", "tools"}

PATTERNS = (
    ("GitHub credential", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("private key PEM", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("NetBridge access key", re.compile(r"netbridge://v1/[A-Za-z0-9_-]{40,}")),
    ("local Windows user path", re.compile(r"[A-Z]:[\\/]+Users[\\/]+[\w.-]+[\\/]", re.I)),
    ("64-hex DoH token path", re.compile(r"/[0-9a-f]{64}/dns-query", re.I)),
    ("authenticated proxy URL", re.compile(
        r"(?:https?|socks5h?)://[^/\s:@\[\]]+:[^/\s@\[\]]+@"
        r"(?!(?:[a-z0-9-]+\.)*(?:example\.(?:com|net|org)|example|invalid|test)(?::|/|\s|\"|'|$)|"
        r"192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1|localhost)"
        r"(?=[a-z0-9]|\[[a-f0-9:])",
        re.I,
    )),
)


def is_forbidden_path(rel_posix):
    name = Path(rel_posix).name
    if rel_posix in ALLOWED_EXAMPLE_JSON:
        return False
    if fnmatch(rel_posix, "server/hysteria*.json"):
        return True
    for pattern in PRIVATE_FILES:
        if "/" in pattern:
            if fnmatch(rel_posix, pattern):
                return True
        else:
            if fnmatch(name, pattern) or fnmatch(rel_posix, pattern):
                return True
    return False


def collect_files(root, all_files):
    if not all_files and (root / ".git").exists():
        try:
            tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
            return [name for name in os.fsdecode(tracked).split("\0") if name]
        except (OSError, subprocess.CalledProcessError):
            pass
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            rel = (Path(dirpath) / filename).relative_to(root).as_posix()
            files.append(rel)
    return files


def main():
    parser = argparse.ArgumentParser(description="Scan repository files for secrets and forbidden artifacts.")
    parser.add_argument("--all-files", action="store_true", help="Walk workspace files instead of using git ls-files")
    parser.add_argument("--ignore", action="append", default=[], help="Exact relative path to ignore (for active locked files)")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    ignored = {p.replace("\\", "/") for p in args.ignore}
    files = collect_files(root, args.all_files)
    markers = tuple(
        value.strip().casefold()
        for value in os.environ.get("NETBRIDGE_PRIVATE_MARKERS", "").splitlines()
        if value.strip()
    )
    findings = []
    for rel in files:
        if rel in ignored:
            continue
        path = Path(rel)
        if is_forbidden_path(rel):
            findings.append(f"{rel}: forbidden or private artifact")
            continue
        if path.suffix.lower() in {".ico", ".png"}:
            continue
        if rel == "scripts/check_release_tree.py":
            continue
        full = root / path
        if not full.is_file():
            continue
        for number, line in enumerate(full.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            for label, pattern in PATTERNS:
                if pattern.search(line):
                    findings.append(f"{rel}:{number}: {label}")
            if any(marker in line.casefold() for marker in markers):
                findings.append(f"{rel}:{number}: private infrastructure marker")
    if findings:
        print("\n".join(findings), file=sys.stderr)
        return 1
    print(f"Release source scan passed ({len(files)} files checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
