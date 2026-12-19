"""Heuristic checks: suspicious code patterns, risky file locations and wp-config hygiene.

These are triage signals, not verdicts. Legitimate plugins sometimes use the same
functions, so every hit should be reviewed by a person.
"""
from __future__ import annotations

import os
import re
import stat
import time
from pathlib import Path
from typing import Iterable, List, Pattern, Tuple

from .models import Finding, ScanResult

PHP_EXTENSIONS = {".php", ".phtml", ".php5", ".php7", ".phar", ".inc", ".suspected"}
JS_EXTENSIONS = {".js", ".mjs"}
IMAGE_EXTENSIONS = {".ico", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg"}
EXECUTABLE_EXTENSIONS = {".php", ".phtml", ".php5", ".php7", ".phar"}
MAX_FILE_BYTES = 5 * 1024 * 1024
# Lines longer than this (minified bundles) only get the cheap, linear patterns.
LONG_LINE = 20_000
# Only version-control folders are skipped. Folders such as "cache" are scanned on
# purpose, because attackers name folders like that to avoid scanners.
SKIP_DIRS = {".git", ".svn", ".hg"}

# (severity, title, regex, applies_to, safe_on_long_lines)
SIGNATURES: List[Tuple[str, str, Pattern[str], str, bool]] = [
    ("critical", "eval of decoded payload",
     re.compile(r"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(", re.I), "php", True),
    ("critical", "Code execution from request input",
     re.compile(r"(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(?:@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER))", re.I), "php", True),
    ("critical", "Known web shell marker",
     re.compile(r"(?:FilesMan|WSO\s*\d|c99shell|r57shell|b374k|IndoXploit|Alfa\s*Shell)", re.I), "php", True),
    ("high", "preg_replace with /e modifier",
     re.compile(r"preg_replace\s*\(\s*['\"](.)[^'\"]{0,300}?\1[a-z]*e[a-z]*['\"]", re.I), "php", False),
    ("high", "Dynamic function call from request input",
     re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,100}\]\s*\(", re.I), "php", True),
    ("high", "create_function usage",
     re.compile(r"create_function\s*\(", re.I), "php", True),
    ("high", "Layered decoding chain",
     re.compile(r"(?:base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress|strrev)\s*\(", re.I), "php", True),
    ("medium", "Shell command function",
     re.compile(r"\b(?:shell_exec|passthru|proc_open|popen)\s*\(", re.I), "php", True),
    ("medium", "Remote file fetched and written",
     re.compile(r"file_put_contents\s*\([^;]{0,300}(?:file_get_contents|curl_exec)\s*\(\s*['\"]https?://", re.I), "php", False),
    ("medium", "Heavily hex-escaped string",
     re.compile(r"(?:\\x[0-9a-f]{2}){20,}", re.I), "any", True),
    ("medium", "Very long base64 blob",
     re.compile(r"['\"][A-Za-z0-9+/]{800,}={0,2}['\"]"), "php", False),
    ("medium", "JavaScript injected redirect or loader",
     re.compile(r"(?:String\.fromCharCode\(\s*\d+(?:\s*,\s*\d+){30,}|document\.write\s*\(\s*unescape\s*\()", re.I), "js", True),
    ("high", "JavaScript eval of decoded payload",
     re.compile(r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(", re.I), "js", True),
]


def iter_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def _language(path: Path) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if suffix in PHP_EXTENSIONS or name.endswith(".php.suspected"):
        return "php"
    if suffix in JS_EXTENSIONS:
        return "js"
    if suffix in IMAGE_EXTENSIONS:
        return "image"
    return ""


def scan_image(path: Path, rel: str, result: ScanResult) -> None:
    """Images are binary, so only look for an embedded PHP opening tag."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return
        data = path.read_bytes()
    except OSError as exc:
        result.errors.append(f"{rel}: {exc}")
        return
    if b"<?php" in data or re.search(rb"<\?=\s*\$", data):
        result.add(Finding("critical", "malware-heuristic", rel, "PHP code inside image file",
                           "Image files should never contain PHP. Often included by a loader elsewhere."))


def scan_content(path: Path, rel: str, result: ScanResult, lang: str) -> None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            result.add(Finding("info", "malware-heuristic", rel, "File too large to scan",
                               f"Skipped content scan (over {MAX_FILE_BYTES // (1024 * 1024)} MB). Review manually."))
            return
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.errors.append(f"{rel}: {exc}")
        return

    signatures = [s for s in SIGNATURES if s[3] in (lang, "any")]
    seen = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        long_line = len(line) > LONG_LINE
        for severity, title, pattern, _scope, long_ok in signatures:
            if title in seen or (long_line and not long_ok):
                continue
            if pattern.search(line):
                seen.add(title)
                snippet = line.strip()
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
                result.add(Finding(severity, "malware-heuristic", rel, title, snippet, lineno))


SERVER_CONFIG_NAMES = {".htaccess", ".user.ini", "php.ini"}
SERVER_CONFIG_RULES: List[Tuple[str, str, Pattern[str]]] = [
    ("high", "Auto-prepended or appended PHP file",
     re.compile(r"auto_(?:prepend|append)_file\s*=?\s*\S+", re.I)),
    ("high", "Non-PHP extension executed as PHP",
     re.compile(r"(?:AddHandler|AddType|SetHandler)\s+[^\n]*(?:php|x-httpd)[^\n]*\.(?:jpe?g|png|gif|ico|txt|svg|css|js)\b"
                r"|<FilesMatch[^>]*\.(?:jpe?g|png|gif|ico|txt)[^>]*>\s*\n?\s*SetHandler[^\n]*php", re.I)),
    ("medium", "Redirect to an external site",
     re.compile(r"RewriteRule\s+\S+\s+https?://(?!(?:www\.)?wordpress\.org)", re.I)),
]


def check_server_config(path: Path, rel: str, result: ScanResult) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:MAX_FILE_BYTES]
    except OSError as exc:
        result.errors.append(f"{rel}: {exc}")
        return
    for severity, title, pattern in SERVER_CONFIG_RULES:
        m = pattern.search(text)
        if m:
            lineno = text.count("\n", 0, m.start()) + 1
            snippet = m.group(0).strip().replace("\n", " ")[:160]
            result.add(Finding(severity, "suspicious-file", rel, title, snippet, lineno))


def check_locations(path: Path, rel: str, result: ScanResult, recent_cutoff: float) -> None:
    suffix = path.suffix.lower()
    parts = rel.split("/")

    if rel.startswith("wp-content/uploads/") and suffix in EXECUTABLE_EXTENSIONS:
        result.add(Finding("high", "suspicious-file", rel, "Executable PHP in uploads folder",
                           "The uploads folder should only hold media. PHP here is a classic backdoor."))

    if any(p.startswith(".") and p not in {".", ".."} and p not in {".htaccess", ".well-known", ".user.ini"} for p in parts) \
            and suffix in EXECUTABLE_EXTENSIONS:
        result.add(Finding("high", "suspicious-file", rel, "Hidden PHP file",
                           "PHP files in hidden locations are rarely legitimate."))

    if re.search(r"\.(?:php|phtml)\.(?:jpg|png|gif|txt|suspected)$|\.(?:jpg|png|gif)\.php$", rel, re.I):
        result.add(Finding("high", "suspicious-file", rel, "Double extension file name",
                           "Double extensions are used to sneak scripts past upload filters."))

    if recent_cutoff and suffix in EXECUTABLE_EXTENSIONS:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return
        if mtime >= recent_cutoff:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))
            result.add(Finding("info", "suspicious-file", rel, "Recently modified PHP file",
                               f"Modified {when}. Compare with your last update or deploy."))


def check_wp_config(root: Path, result: ScanResult) -> None:
    config = root / "wp-config.php"
    if not config.is_file():
        config = root.parent / "wp-config.php"
        if not config.is_file():
            result.add(Finding("info", "config", "wp-config.php", "wp-config.php not found",
                               "Could not review configuration."))
            return
    try:
        text = config.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.errors.append(f"wp-config.php: {exc}")
        return

    rel = os.path.relpath(config, root).replace(os.sep, "/")
    if re.search(r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true", text, re.I):
        result.add(Finding("low", "config", rel, "WP_DEBUG is enabled",
                           "Debug output can leak paths and errors on a live site."))
    if re.search(r"\$table_prefix\s*=\s*['\"]wp_['\"]", text):
        result.add(Finding("info", "config", rel, "Default table prefix 'wp_'",
                           "Not a vulnerability by itself, but makes automated SQL injection easier."))
    if not re.search(r"define\s*\(\s*['\"]DISALLOW_FILE_EDIT['\"]\s*,\s*true", text, re.I):
        result.add(Finding("low", "config", rel, "Dashboard file editor is enabled",
                           "Add define('DISALLOW_FILE_EDIT', true); so a stolen admin login cannot edit PHP."))
    if re.search(r"put your unique phrase here", text, re.I):
        result.add(Finding("high", "config", rel, "Default security keys",
                           "Authentication keys and salts were never set. Generate new ones."))

    if os.name == "posix":
        try:
            mode = config.stat().st_mode
            if mode & stat.S_IWOTH:
                result.add(Finding("high", "config", rel, "wp-config.php is world-writable",
                                   "Any local user or process can change it. Use 640 or 600."))
            elif mode & stat.S_IROTH:
                result.add(Finding("low", "config", rel, "wp-config.php is world-readable",
                                   "Database credentials are readable by other users. Consider 640."))
        except OSError:
            pass


def run_heuristics(root: Path, result: ScanResult, recent_days: int = 0) -> None:
    recent_cutoff = time.time() - recent_days * 86400 if recent_days > 0 else 0.0
    for path in iter_files(root):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        result.files_scanned += 1
        check_locations(path, rel, result, recent_cutoff)
        if path.name in SERVER_CONFIG_NAMES:
            check_server_config(path, rel, result)
        lang = _language(path)
        if lang == "image":
            scan_image(path, rel, result)
        elif lang:
            scan_content(path, rel, result, lang)
    check_wp_config(root, result)
