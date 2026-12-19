"""Core integrity checks: version detection and comparison against official checksums."""
from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Optional, Tuple

from .models import Finding, ScanResult

CHECKSUM_API = "https://api.wordpress.org/core/checksums/1.0/?version={version}&locale={locale}"

# Core locations that should only contain files shipped by WordPress itself.
CORE_DIRS = ("wp-admin", "wp-includes")
# Root files that are expected but not part of the official checksum list.
ROOT_ALLOWLIST = {
    "wp-config.php", ".htaccess", "robots.txt", "favicon.ico", ".user.ini",
    "php.ini", "web.config", "sitemap.xml", "ads.txt", "error_log",
}
# Files servers and operating systems drop into folders on their own.
# .htaccess, .user.ini and php.ini are NOT listed: their contents are checked by the
# heuristics because they are a common persistence trick (auto_prepend_file, handlers).
HARMLESS_NAMES = {"error_log", ".DS_Store", "Thumbs.db"}


def is_wordpress_root(root: Path) -> bool:
    return (root / "wp-includes" / "version.php").is_file() and (root / "wp-admin").is_dir()


def detect_version(root: Path) -> Optional[str]:
    version_file = root / "wp-includes" / "version.php"
    try:
        text = version_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]", text)
    return m.group(1) if m else None


def md5_file(path: Path) -> str:
    # WordPress publishes MD5 checksums, so MD5 is required here. It is used for
    # comparison with the official list, not for any security decision on its own.
    h = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_checksums(version: str, locale: str = "en_US", timeout: int = 20) -> Dict[str, str]:
    url = CHECKSUM_API.format(version=version, locale=locale)
    req = urllib.request.Request(url, headers={"User-Agent": "wp-integrity-scanner"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    checksums = data.get("checksums")
    # The API returns either {"version": {...}} or a flat mapping depending on the query.
    if isinstance(checksums, dict) and version in checksums and isinstance(checksums[version], dict):
        checksums = checksums[version]
    if not isinstance(checksums, dict) or not checksums:
        raise ValueError(f"No checksums published for WordPress {version} ({locale}).")
    return checksums


def load_checksums_file(path: Path) -> Dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if "checksums" in data:
        data = data["checksums"]
    if not isinstance(data, dict):
        raise ValueError("Checksum file must be a JSON object of {path: md5}.")
    return data


def get_checksums(version: str, locale: str, checksums_file: Optional[Path]) -> Tuple[Dict[str, str], str]:
    if checksums_file:
        return load_checksums_file(checksums_file), f"file:{checksums_file}"
    return fetch_checksums(version, locale), "api.wordpress.org"


def check_core_integrity(root: Path, checksums: Dict[str, str], result: ScanResult) -> None:
    """Compare core files with the official list and look for unexpected files in core dirs."""
    for rel, expected in checksums.items():
        # wp-content is user-managed and changes legitimately (themes, plugins, uploads).
        if rel.startswith("wp-content/"):
            continue
        path = root / rel
        if not path.is_file():
            result.add(Finding("medium", "core-integrity", rel, "Core file missing",
                               "This file ships with WordPress but was not found."))
            continue
        try:
            actual = md5_file(path)
        except OSError as exc:
            result.errors.append(f"{rel}: {exc}")
            continue
        if actual != expected:
            result.add(Finding("high", "core-integrity", rel, "Core file modified",
                               f"MD5 {actual} does not match official {expected}."))

    known = set(checksums)
    for core_dir in CORE_DIRS:
        base = root / core_dir
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel not in known:
                if path.name in HARMLESS_NAMES:
                    continue
                sev = "high" if path.suffix.lower() in {".php", ".phtml", ".phar"} else "medium"
                result.add(Finding(sev, "core-integrity", rel, "Unexpected file in core directory",
                                   "Not part of the official WordPress release. Common place to hide backdoors."))

    for path in root.iterdir():
        if not path.is_file():
            continue
        rel = path.name
        if rel in known or rel in ROOT_ALLOWLIST:
            continue
        if path.suffix.lower() in {".php", ".phtml", ".phar"}:
            result.add(Finding("high", "core-integrity", rel, "Unexpected PHP file in site root",
                               "Not part of WordPress core. Verify it was added on purpose."))
