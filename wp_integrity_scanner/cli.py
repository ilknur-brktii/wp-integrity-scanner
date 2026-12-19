"""Command-line entry point."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import check_core_integrity, detect_version, get_checksums, is_wordpress_root
from .heuristics import run_heuristics
from .models import ScanResult, SEVERITY_ORDER
from .report import print_console, write_html, write_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wp-integrity-scan",
        description="Read-only integrity and malware triage for a WordPress install you own or are authorized to audit.",
    )
    p.add_argument("path", help="Path to the WordPress root (the folder that contains wp-includes)")
    p.add_argument("--locale", default="en_US", help="Locale of the install, used for official checksums (default: en_US)")
    p.add_argument("--checksums", type=Path, help="Use a local checksum JSON file instead of api.wordpress.org (offline mode)")
    p.add_argument("--skip-core", action="store_true", help="Skip comparison with official core checksums")
    p.add_argument("--recent", type=int, default=0, metavar="DAYS", help="Flag PHP files modified in the last N days")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info", help="Lowest severity to print")
    p.add_argument("--json", type=Path, metavar="FILE", help="Write a JSON report")
    p.add_argument("--html", type=Path, metavar="FILE", help="Write an HTML report for the site owner")
    p.add_argument("--no-color", action="store_true", help="Disable colored output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def scan(root: Path, locale: str = "en_US", checksums_file: Optional[Path] = None,
         skip_core: bool = False, recent_days: int = 0) -> ScanResult:
    result = ScanResult(root=str(root))
    result.wp_version = detect_version(root)

    if not skip_core:
        if not result.wp_version:
            result.errors.append("Could not detect WordPress version; core checksum comparison skipped.")
        else:
            try:
                checksums, source = get_checksums(result.wp_version, locale, checksums_file)
                result.checksums_source = source
                check_core_integrity(root, checksums, result)
            except Exception as exc:  # network or API problems should not stop the heuristic scan
                result.errors.append(f"Core checksum comparison skipped: {exc}")

    run_heuristics(root, result, recent_days=recent_days)
    return result


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    if not is_wordpress_root(root):
        print(f"error: {root} does not look like a WordPress root (wp-includes/version.php not found)", file=sys.stderr)
        return 2

    result = scan(root, args.locale, args.checksums, args.skip_core, args.recent)
    print_console(result, color=not args.no_color, min_severity=args.min_severity)
    if args.json:
        write_json(result, args.json)
        print(f"JSON report: {args.json}")
    if args.html:
        write_html(result, args.html)
        print(f"HTML report: {args.html}")

    counts = result.counts()
    # Exit codes make the tool usable in cron jobs and CI: 0 clean, 1 needs attention.
    return 1 if counts["critical"] or counts["high"] else 0


if __name__ == "__main__":
    sys.exit(main())
